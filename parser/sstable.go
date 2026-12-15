package parser

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/golang/snappy"
)

const (
	sstFooterSize              = 48
	sstBlockTrailerSize        = 5
	sstTableMagic       uint64 = 0xdb4775248b80fb57
	rocksDBTableMagic   uint64 = 0x88e241b785f4cff7

	sstCompressionNone   = 0x00
	sstCompressionSnappy = 0x01
)

type blockHandle struct {
	offset uint64
	size   uint64
}

func decodeBlockHandle(data []byte, pos, limit int) (blockHandle, int, bool) {
	off, p1, ok := readUvarintBounded(data, pos, limit)
	if !ok {
		return blockHandle{}, pos, false
	}
	sz, p2, ok := readUvarintBounded(data, p1, limit)
	if !ok {
		return blockHandle{}, pos, false
	}
	return blockHandle{offset: off, size: sz}, p2, true
}

func decodeValidatedFooterHandles(size int64, footer []byte, opts Options) (metaH, indexH blockHandle, ok bool) {
	if size < sstFooterSize || len(footer) < sstFooterSize {
		return blockHandle{}, blockHandle{}, false
	}
	mH, pos, ok1 := decodeBlockHandle(footer[:40], 0, 40)
	if !ok1 {
		return blockHandle{}, blockHandle{}, false
	}
	iH, endPos, ok2 := decodeBlockHandle(footer[:40], pos, 40)
	if !ok2 {
		return blockHandle{}, blockHandle{}, false
	}
	for _, b := range footer[endPos:40] {
		if b != 0 {
			return blockHandle{}, blockHandle{}, false
		}
	}
	dataArea := uint64(size - sstFooterSize)
	if dataArea < sstBlockTrailerSize {
		return blockHandle{}, blockHandle{}, false
	}
	handleFits := func(h blockHandle) bool {
		return h.size <= uint64(opts.MaxBlockBytes) &&
			h.size <= dataArea-sstBlockTrailerSize &&
			h.offset <= dataArea-sstBlockTrailerSize-h.size
	}
	if !handleFits(mH) || !handleFits(iH) {
		return blockHandle{}, blockHandle{}, false
	}
	return mH, iH, true
}

func hasValidSSTableFooterAndIndex(r io.ReaderAt, size int64, footer []byte, opts Options) bool {
	_, indexH, ok := decodeValidatedFooterHandles(size, footer, opts)
	if !ok {
		return false
	}
	noopWarn := &warningTracker{}
	indexBlock, indexCRCValid, ok := readSSTBlock(r, size, indexH, opts, noopWarn)
	if !ok || (!opts.SkipChecksums && !indexCRCValid) {
		return false
	}
	_, _, ok = parseRestartArray(indexBlock, int64(indexH.offset), noopWarn)
	return ok
}

// ParseSSTable parses a single LevelDB .ldb or .sst table file sequentially
// without requiring any comparator knowledge (fully safe for Chromium idb_cmp1).
func ParseSSTable(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	fileName string,
	opts Options,
	emit func(Record) error,
) error {
	opts = opts.withDefaults()
	fileNum, _ := parseNumericPrefix(fileName)
	fileType := "ldb"
	if len(fileName) >= 4 && strings.EqualFold(fileName[len(fileName)-4:], ".sst") {
		fileType = "sst"
	}
	warn := newWarningTracker(fileName, opts, nil)
	return parseSSTableInternal(ctx, r, size, fileName, fileNum, fileType, false, -1, opts, warn, emit)
}

func parseSSTableInternal(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	fileName string,
	fileNum uint64,
	fileType string,
	inManifest bool,
	level int,
	opts Options,
	warn *warningTracker,
	emit func(Record) error,
) error {
	if size < sstFooterSize {
		warn.emit("SST_CORRUPT_FOOTER", 0, fmt.Sprintf("SSTable size %d < 48", size))
		return ErrCorruptFooter
	}
	if size > opts.MaxFileSize {
		warn.emit("FILE_TOO_LARGE", 0, fmt.Sprintf("SSTable size %d exceeds MaxFileSize %d", size, opts.MaxFileSize))
		return ErrFileTooLarge
	}

	ra := newReadAheadReader(r, size, opts.ReadAheadBytes)

	var footer [sstFooterSize]byte
	if _, err := readFullAt(ra, footer[:], size-sstFooterSize); err != nil {
		warn.emit("SST_FOOTER_READ_ERROR", size-sstFooterSize, err.Error())
		return err
	}

	magic := binary.LittleEndian.Uint64(footer[40:48])
	if magic == rocksDBTableMagic {
		warn.emit("UNSUPPORTED_ROCKSDB", size-8, "RocksDB SSTable magic 0x88e241b785f4cff7 is not supported")
		return ErrUnsupportedRocksDB
	}
	if magic != sstTableMagic {
		warn.emit("SST_BAD_MAGIC", size-8, fmt.Sprintf("invalid SSTable magic 0x%x", magic))
		return ErrBadMagic
	}

	// Skip metaIndexHandle, then decode indexHandle.
	_, pos, ok := decodeBlockHandle(footer[:40], 0, 40)
	if !ok {
		warn.emit("SST_CORRUPT_FOOTER", size-sstFooterSize, "failed to decode metaindex handle")
		return ErrCorruptFooter
	}
	indexHandle, _, ok := decodeBlockHandle(footer[:40], pos, 40)
	if !ok {
		warn.emit("SST_CORRUPT_FOOTER", size-sstFooterSize, "failed to decode index handle")
		return ErrCorruptFooter
	}

	indexBlock, indexCRCValid, ok := readSSTBlock(ra, size, indexHandle, opts, warn)
	if !ok {
		warn.emit("INDEX_BLOCK_UNREADABLE", int64(indexHandle.offset), "failed to read or decompress SSTable index block")
		return nil
	}
	if !opts.SkipChecksums && !indexCRCValid {
		warn.emit("INDEX_BLOCK_CORRUPT", int64(indexHandle.offset), "SSTable index block failed CRC32C; aborting table scan")
		return nil
	}

	handles, err := parseIndexBlockHandles(ctx, indexBlock, int64(indexHandle.offset), opts, warn)
	if err != nil {
		return err
	}
	if len(handles) == 0 {
		return nil
	}

	// Sort handles by offset and reject duplicates or overlapping intervals to
	// eliminate amplification DoS from crafted index blocks.
	sort.Slice(handles, func(i, j int) bool {
		if handles[i].offset != handles[j].offset {
			return handles[i].offset < handles[j].offset
		}
		return handles[i].size < handles[j].size
	})

	maxTotalRaw := uint64(size) * 2
	if maxCap := uint64(opts.MaxFileSize) * 2; maxTotalRaw > maxCap {
		maxTotalRaw = maxCap
	}

	var (
		lastEnd      uint64
		hasLast      bool
		totalRawRead uint64
		fileExpanded int64
	)

	for _, h := range handles {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Overflow-safe check that h fits within fileSize before interval math.
		uSize := uint64(size)
		if uSize < sstBlockTrailerSize || h.size > uint64(opts.MaxBlockBytes) || h.size > uSize-sstBlockTrailerSize || h.offset > uSize-sstBlockTrailerSize-h.size {
			warn.emit("SST_HANDLE_OUT_OF_BOUNDS", int64(h.offset), "data block handle out of file/MaxBlockBytes bounds")
			continue
		}
		span := h.size + sstBlockTrailerSize
		end := h.offset + span
		footerStart := uSize - sstFooterSize
		indexEnd := indexHandle.offset + indexHandle.size + sstBlockTrailerSize

		// Reject handles overlapping the 48-byte footer or the index block itself.
		if end > footerStart || (h.offset < indexEnd && end > indexHandle.offset) {
			warn.emit("SST_OVERLAPPING_METADATA_HANDLE", int64(h.offset), "skipping data block handle overlapping SSTable index or footer")
			continue
		}
		if hasLast && h.offset < lastEnd {
			warn.emit("SST_OVERLAPPING_BLOCK_HANDLE", int64(h.offset), "skipping duplicate or overlapping data block handle")
			continue
		}
		if span > maxTotalRaw-totalRawRead {
			warn.emit("SST_TOTAL_READ_LIMIT", int64(h.offset), "cumulative SSTable block reads exceeded safety budget")
			break
		}
		hasLast = true
		lastEnd = end
		totalRawRead += span

		block, crcValid, ok := readSSTBlock(ra, size, h, opts, warn)
		if !ok {
			continue
		}
		if err := parseDataBlock(
			ctx,
			block,
			int64(h.offset),
			fileName,
			fileNum,
			fileType,
			inManifest,
			level,
			crcValid,
			opts,
			warn,
			&fileExpanded,
			emit,
		); err != nil {
			return err
		}
		if fileExpanded >= opts.MaxFileExpandedBytes {
			break
		}
	}

	return nil
}

func readSSTBlock(
	r io.ReaderAt,
	fileSize int64,
	h blockHandle,
	opts Options,
	warn *warningTracker,
) ([]byte, bool, bool) {
	if fileSize < sstBlockTrailerSize {
		warn.emit("SST_HANDLE_OUT_OF_BOUNDS", 0, "file smaller than 5-byte block trailer")
		return nil, false, false
	}
	uFileSize := uint64(fileSize)
	if h.size > uint64(opts.MaxBlockBytes) || h.size > uFileSize-sstBlockTrailerSize || h.offset > uFileSize-sstBlockTrailerSize-h.size {
		warn.emit("SST_HANDLE_OUT_OF_BOUNDS", int64(h.offset), "block handle exceeds file size or MaxBlockBytes")
		return nil, false, false
	}

	rawBuf := make([]byte, int(h.size)+sstBlockTrailerSize)
	if _, err := readFullAt(r, rawBuf, int64(h.offset)); err != nil {
		warn.emit("SST_BLOCK_READ_ERROR", int64(h.offset), err.Error())
		return nil, false, false
	}

	raw := rawBuf[:int(h.size)]
	compType := rawBuf[int(h.size)]
	storedCRC := binary.LittleEndian.Uint32(rawBuf[int(h.size)+1:])

	crcValid := true
	if !opts.SkipChecksums {
		crcValid = verifyMaskedCRC(storedCRC, rawBuf[:int(h.size)+1])
		if !crcValid {
			warn.emit("SST_BLOCK_CRC_MISMATCH", int64(h.offset), "SSTable block Castagnoli CRC32C mismatch")
		}
	}

	switch compType {
	case sstCompressionNone:
		return raw, crcValid, true

	case sstCompressionSnappy:
		dLen, err := snappy.DecodedLen(raw)
		if err != nil {
			warn.emit("SNAPPY_CORRUPT_LENGTH", int64(h.offset), err.Error())
			return nil, crcValid, false
		}
		if int64(dLen) > opts.MaxBlockBytes {
			warn.emit("SNAPPY_DECODE_LIMIT_EXCEEDED", int64(h.offset), fmt.Sprintf("Snappy claimed %d bytes > MaxBlockBytes %d", dLen, opts.MaxBlockBytes))
			return nil, crcValid, false
		}
		dst := make([]byte, dLen)
		out, err := snappy.Decode(dst, raw)
		if err != nil {
			warn.emit("SNAPPY_DECODE_ERROR", int64(h.offset), err.Error())
			return nil, crcValid, false
		}
		return out, crcValid, true

	default:
		warn.emit("UNSUPPORTED_COMPRESSION_TYPE", int64(h.offset), fmt.Sprintf("unsupported SSTable compression byte 0x%02x", compType))
		return nil, crcValid, false
	}
}

func parseRestartArray(block []byte, blockOff int64, warn *warningTracker) (entriesEnd int, restarts []int, ok bool) {
	if len(block) < 4 {
		warn.emit("SST_BLOCK_TOO_SHORT", blockOff, fmt.Sprintf("block length %d < 4", len(block)))
		return 0, nil, false
	}
	numRestarts := binary.LittleEndian.Uint32(block[len(block)-4:])
	maxRestarts := uint64(len(block)-4) / 4
	if uint64(numRestarts) > maxRestarts {
		warn.emit("SST_BAD_RESTART_COUNT", blockOff, fmt.Sprintf("numRestarts %d exceeds block capacity %d", numRestarts, maxRestarts))
		return 0, nil, false
	}
	if numRestarts == 0 {
		if len(block) > 4 {
			warn.emit("SST_ZERO_RESTARTS", blockOff, "non-empty block has numRestarts == 0")
		}
		return 0, nil, false
	}
	entriesEnd = len(block) - 4 - int(numRestarts)*4
	if entriesEnd == 0 && numRestarts == 1 && binary.LittleEndian.Uint32(block[0:4]) == 0 {
		return 0, []int{0}, true
	}
	restarts = make([]int, 0, int(numRestarts))
	prev := -1
	rPos := entriesEnd
	for i := uint32(0); i < numRestarts; i++ {
		rOff := binary.LittleEndian.Uint32(block[rPos : rPos+4])
		rPos += 4
		if uint64(rOff) >= uint64(entriesEnd) || int(rOff) <= prev {
			warn.emit("SST_INVALID_RESTART_OFFSET", blockOff, "non-monotonic or out-of-bounds restart offset")
			continue
		}
		restarts = append(restarts, int(rOff))
		prev = int(rOff)
	}
	return entriesEnd, restarts, true
}

// parseIndexBlockHandles scans an SSTable index block without allocating or
// reconstructing separator keys (tracking prevKeyLen only), preventing index
// prefix-compression amplification bombs.
func parseIndexBlockHandles(
	ctx context.Context,
	block []byte,
	blockOff int64,
	opts Options,
	warn *warningTracker,
) ([]blockHandle, error) {
	entriesEnd, _, ok := parseRestartArray(block, blockOff, warn)
	if !ok {
		return nil, nil
	}

	handles := make([]blockHandle, 0, 64)
	pos := 0
	prevKeyLen := 0
	entries := 0

	for pos < entriesEnd {
		if entries&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return handles, err
			}
		}
		if len(handles) >= opts.MaxBlocksPerTable {
			warn.emit("SST_MAX_BLOCKS_EXCEEDED", blockOff, fmt.Sprintf("index entries exceeded MaxBlocksPerTable (%d)", opts.MaxBlocksPerTable))
			break
		}

		shared, p1, ok := readUvarintBounded(block, pos, entriesEnd)
		if !ok {
			warn.emit("SST_INDEX_CORRUPT_ENTRY", blockOff, "bad shared varint in index block")
			break
		}
		nonShared, p2, ok := readUvarintBounded(block, p1, entriesEnd)
		if !ok {
			warn.emit("SST_INDEX_CORRUPT_ENTRY", blockOff, "bad nonShared varint in index block")
			break
		}
		valLen, p3, ok := readUvarintBounded(block, p2, entriesEnd)
		if !ok {
			warn.emit("SST_INDEX_CORRUPT_ENTRY", blockOff, "bad valLen varint in index block")
			break
		}

		if shared > uint64(prevKeyLen) {
			warn.emit("SST_INDEX_BAD_SHARED", blockOff, "index entry shared prefix exceeds previous key length")
			break
		}
		if nonShared > uint64(entriesEnd-p3) {
			warn.emit("SST_INDEX_TRUNCATED", blockOff, "index entry key delta exceeds block bounds")
			break
		}
		valStart := p3 + int(nonShared)
		if valLen > uint64(entriesEnd-valStart) {
			warn.emit("SST_INDEX_TRUNCATED", blockOff, "index entry handle value exceeds block bounds")
			break
		}
		if shared+nonShared > uint64(opts.MaxKeyBytes) {
			warn.emit("SST_KEY_SIZE_LIMIT", blockOff, "index separator key exceeds MaxKeyBytes")
			break
		}
		prevKeyLen = int(shared + nonShared)

		valBytes := block[valStart : valStart+int(valLen)]
		pos = valStart + int(valLen)
		entries++

		h, _, ok := decodeBlockHandle(valBytes, 0, len(valBytes))
		if !ok {
			warn.emit("SST_INDEX_BAD_HANDLE", blockOff, "failed to decode BlockHandle in index entry")
			continue
		}
		handles = append(handles, h)
	}
	return handles, nil
}

func nextRestartAfter(restarts []int, pos int) (int, bool) {
	idx := sort.SearchInts(restarts, pos+1)
	if idx < len(restarts) {
		return restarts[idx], true
	}
	return 0, false
}

func parseDataBlock(
	ctx context.Context,
	block []byte,
	blockOff int64,
	fileName string,
	fileNum uint64,
	fileType string,
	inManifest bool,
	level int,
	crcValid bool,
	opts Options,
	warn *warningTracker,
	fileExpanded *int64,
	emit func(Record) error,
) error {
	entriesEnd, restarts, ok := parseRestartArray(block, blockOff, warn)
	if !ok {
		return nil
	}

	var (
		pos           int
		prevKey       []byte
		entries       int
		blockExpanded int64
	)

	resyncOrStop := func() bool {
		nextPos, found := nextRestartAfter(restarts, pos)
		if !found || nextPos <= pos || nextPos >= entriesEnd {
			return false
		}
		pos = nextPos
		prevKey = nil
		return true
	}

	for pos < entriesEnd {
		if entries&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if entries >= opts.MaxEntriesPerBlock {
			warn.emit("SST_MAX_ENTRIES_PER_BLOCK", blockOff, fmt.Sprintf("block exceeded MaxEntriesPerBlock (%d)", opts.MaxEntriesPerBlock))
			break
		}

		shared, p1, ok := readUvarintBounded(block, pos, entriesEnd)
		if !ok {
			warn.emit("SST_CORRUPT_ENTRY", blockOff, "failed to decode shared varint")
			if !resyncOrStop() {
				break
			}
			continue
		}
		nonShared, p2, ok := readUvarintBounded(block, p1, entriesEnd)
		if !ok {
			warn.emit("SST_CORRUPT_ENTRY", blockOff, "failed to decode nonShared varint")
			if !resyncOrStop() {
				break
			}
			continue
		}
		valLen, p3, ok := readUvarintBounded(block, p2, entriesEnd)
		if !ok {
			warn.emit("SST_CORRUPT_ENTRY", blockOff, "failed to decode valLen varint")
			if !resyncOrStop() {
				break
			}
			continue
		}

		if shared > uint64(len(prevKey)) {
			warn.emit("SST_BAD_SHARED_PREFIX", blockOff, fmt.Sprintf("shared prefix %d > prevKey len %d", shared, len(prevKey)))
			if !resyncOrStop() {
				break
			}
			continue
		}
		if nonShared > uint64(entriesEnd-p3) {
			warn.emit("SST_ENTRY_TRUNCATED", blockOff, "key delta exceeds data block bounds")
			if !resyncOrStop() {
				break
			}
			continue
		}
		valStart := p3 + int(nonShared)
		if valLen > uint64(entriesEnd-valStart) {
			warn.emit("SST_ENTRY_TRUNCATED", blockOff, "value exceeds data block bounds")
			if !resyncOrStop() {
				break
			}
			continue
		}
		if shared > uint64(opts.MaxKeyBytes) || nonShared > uint64(opts.MaxKeyBytes)-shared {
			warn.emit("SST_KEY_SIZE_LIMIT", blockOff, "reconstructed internal key exceeds MaxKeyBytes")
			if !resyncOrStop() {
				break
			}
			continue
		}

		ikeyLen := int(shared + nonShared)
		delta := block[p3:valStart]
		valRaw := block[valStart : valStart+int(valLen)]
		pos = valStart + int(valLen)
		entries++

		// Reconstruct internal key in a fresh slice so prevKey never aliases any
		// previously emitted Record.Key.
		ikey := make([]byte, ikeyLen)
		copy(ikey[:int(shared)], prevKey[:int(shared)])
		copy(ikey[int(shared):], delta)
		prevKey = ikey

		if len(ikey) < 8 {
			warn.emit("SST_SHORT_INTERNAL_KEY", blockOff, fmt.Sprintf("internal key len %d < 8", len(ikey)))
			continue
		}

		userKey := ikey[:len(ikey)-8]
		packed := binary.LittleEndian.Uint64(ikey[len(ikey)-8:])
		recType := RecordType(packed & 0xff)
		seq := packed >> 8
		seqValid := seq <= maxSequenceNumber
		if recType != RecordTypeValue && recType != RecordTypeDeletion {
			warn.emit("SST_UNKNOWN_RECORD_TYPE", blockOff, fmt.Sprintf("unknown internal key type 0x%02x", uint8(recType)))
		}

		addBytes := int64(len(userKey)) + int64(len(valRaw))
		if blockExpanded+addBytes > opts.MaxBlockExpandedBytes {
			warn.emit("SST_BLOCK_EXPANDED_LIMIT", blockOff, "prefix-expanded block output exceeded MaxBlockExpandedBytes")
			break
		}
		if *fileExpanded+addBytes > opts.MaxFileExpandedBytes {
			warn.emit("FILE_EXPANDED_LIMIT", blockOff, "SSTable expanded output exceeded MaxFileExpandedBytes")
			break
		}
		blockExpanded += addBytes
		*fileExpanded += addBytes

		var kCopy, vCopy []byte
		if recType == RecordTypeDeletion && len(valRaw) == 0 {
			kCopy, vCopy = cloneKV(userKey, nil)
		} else {
			kCopy, vCopy = cloneKV(userKey, valRaw)
		}

		if emit != nil {
			if err := emit(Record{
				File:          fileName,
				FileNumber:    fileNum,
				FileType:      fileType,
				Offset:        blockOff,
				BatchIndex:    uint32(entries - 1),
				Sequence:      seq,
				SequenceValid: seqValid,
				Type:          recType,
				Status:        StatusUnclassified,
				InManifest:    inManifest,
				Level:         level,
				Key:           kCopy,
				Value:         vCopy,
				CRCValid:      crcValid,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
