package parser

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	walBlockSize           = 32768
	walHeaderSize          = 7
	walRecyclableHeaderLen = 11

	walZeroType           = 0
	walFullType           = 1
	walFirstType          = 2
	walMiddleType         = 3
	walLastType           = 4
	walRecyclableFullType = 5
	walRecyclableFirst    = 6
	walRecyclableMiddle   = 7
	walRecyclableLast     = 8
)

type walFrameHandler func(frameOffset int64, payload []byte, crcValid bool) error

// walkWALFrames streams logical records from a LevelDB 32 KiB framed log file
// (used by both .log WAL files and MANIFEST-* files), supporting both standard
// 7-byte headers (types 1..4) and recyclable 11-byte headers (types 5..8).
func walkWALFrames(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	expectedLogNum uint64,
	hasExpectedLogNum bool,
	opts Options,
	warn *warningTracker,
	onFrame walFrameHandler,
) error {
	if size < 0 {
		return nil
	}
	if size > opts.MaxFileSize {
		warn.emit("FILE_TOO_LARGE", 0, fmt.Sprintf("WAL size %d exceeds MaxFileSize %d", size, opts.MaxFileSize))
		return ErrFileTooLarge
	}
	if size == 0 {
		return nil
	}

	ra := newReadAheadReader(r, size, opts.ReadAheadBytes)
	blockBuf := make([]byte, walBlockSize)

	var (
		inFrag       bool
		fragOffset   int64
		fragCRCValid bool
		fragBuf      []byte
		fragDropped  bool
	)

	resetFrag := func() {
		inFrag = false
		fragOffset = 0
		fragCRCValid = true
		fragBuf = fragBuf[:0]
		fragDropped = false
	}

	for blockStart := int64(0); blockStart < size; blockStart += walBlockSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		blockLen := int64(walBlockSize)
		if size-blockStart < blockLen {
			blockLen = size - blockStart
		}
		n, err := readFullAt(ra, blockBuf[:blockLen], blockStart)
		shortBlockRead := int64(n) < blockLen
		if shortBlockRead && err != nil && !errors.Is(err, io.EOF) {
			warn.emit("WAL_READ_ERROR", blockStart+int64(n), err.Error())
		}
		if n == 0 {
			break
		}
		block := blockBuf[:n]
		off := 0

		for off < len(block) {
			if err := ctx.Err(); err != nil {
				return err
			}
			rem := len(block) - off
			if rem < walHeaderSize {
				// Standard LevelDB zero-trailer padding at end of 32 KiB block.
				break
			}

			frameOff := blockStart + int64(off)
			storedCRC := binary.LittleEndian.Uint32(block[off : off+4])
			payloadLen := int(binary.LittleEndian.Uint16(block[off+4 : off+6]))
			rawType := block[off+6]

			if rawType == walZeroType {
				if storedCRC != 0 || payloadLen != 0 {
					warn.emit("WAL_ZERO_TYPE_NONZERO_HEADER", frameOff, "kZeroType with non-zero crc/length; skipping rest of 32 KiB block")
				}
				break
			}

			headerLen := walHeaderSize
			logicalType := rawType
			var logNumBytes []byte
			recyclable := false

			if rawType >= walRecyclableFullType && rawType <= walRecyclableLast {
				recyclable = true
				headerLen = walRecyclableHeaderLen
				logicalType = rawType - 4 // maps 5..8 -> 1..4
				if rem < walRecyclableHeaderLen {
					warn.emit("WAL_TRUNCATED_RECYCLABLE_HEADER", frameOff, "truncated 11-byte recyclable header")
					break
				}
				logNumBytes = block[off+7 : off+11]
			} else if rawType > walRecyclableLast {
				warn.emit("WAL_UNKNOWN_RECORD_TYPE", frameOff, fmt.Sprintf("unknown WAL record type %d; skipping rest of block", rawType))
				break
			}

			if payloadLen > len(block)-off-headerLen {
				// Truncated frame at crash tail: attempt best-effort partial payload extraction with CRCValid=false.
				avail := block[off+headerLen:]
				warn.emit("WAL_TRUNCATED_FRAME", frameOff, fmt.Sprintf("frame claims %d bytes, only %d available", payloadLen, len(avail)))
				if recyclable && hasExpectedLogNum {
					gotLogNum := uint64(binary.LittleEndian.Uint32(logNumBytes))
					if gotLogNum != expectedLogNum {
						warn.emit("WAL_RECYCLABLE_LOGNUM_MISMATCH", frameOff, fmt.Sprintf("truncated recyclable log_number %d != file %d", gotLogNum, expectedLogNum))
						break
					}
				}
				switch logicalType {
				case walFullType, walFirstType:
					if inFrag {
						warn.emit("WAL_INCOMPLETE_FRAGMENT", fragOffset, "unterminated fragmented record superseded by truncated frame")
						resetFrag()
					}
					if len(avail) > 0 && int64(len(avail)) <= opts.MaxBatchBytes {
						if cbErr := onFrame(frameOff, avail, false); cbErr != nil {
							return cbErr
						}
					}
				case walMiddleType, walLastType:
					if inFrag && !fragDropped && len(avail) > 0 && int64(len(fragBuf))+int64(len(avail)) <= opts.MaxBatchBytes {
						fragBuf = append(fragBuf, avail...)
					}
					if inFrag && !fragDropped && len(fragBuf) > 0 {
						cbErr := onFrame(fragOffset, fragBuf, false)
						resetFrag()
						if cbErr != nil {
							return cbErr
						}
					} else {
						resetFrag()
					}
				}
				break
			}

			payload := block[off+headerLen : off+headerLen+payloadLen]
			off += headerLen + payloadLen

			if recyclable && hasExpectedLogNum {
				gotLogNum := uint64(binary.LittleEndian.Uint32(logNumBytes))
				if gotLogNum != expectedLogNum {
					warn.emit("WAL_RECYCLABLE_LOGNUM_MISMATCH", frameOff, fmt.Sprintf("recyclable log_number %d != file %d", gotLogNum, expectedLogNum))
					if inFrag {
						resetFrag()
					}
					continue
				}
			}

			crcValid := true
			if !opts.SkipChecksums {
				typeByte := []byte{rawType}
				if recyclable {
					crcValid = verifyMaskedCRC(storedCRC, typeByte, logNumBytes, payload)
				} else {
					crcValid = verifyMaskedCRC(storedCRC, typeByte, payload)
				}
				if !crcValid {
					warn.emit("WAL_CRC_MISMATCH", frameOff, "WAL frame Castagnoli CRC32C mismatch")
				}
			}

			switch logicalType {
			case walFullType:
				if inFrag {
					warn.emit("WAL_INCOMPLETE_FRAGMENT", fragOffset, "unterminated fragmented record superseded by Full frame")
					resetFrag()
				}
				if int64(len(payload)) > opts.MaxBatchBytes {
					warn.emit("WAL_BATCH_SIZE_LIMIT", frameOff, "Full frame exceeds MaxBatchBytes")
					continue
				}
				if cbErr := onFrame(frameOff, payload, crcValid); cbErr != nil {
					return cbErr
				}

			case walFirstType:
				if inFrag {
					warn.emit("WAL_INCOMPLETE_FRAGMENT", fragOffset, "consecutive First frame before Last; resetting buffer")
					resetFrag()
				}
				inFrag = true
				fragOffset = frameOff
				fragCRCValid = crcValid
				if int64(len(payload)) > opts.MaxBatchBytes {
					warn.emit("WAL_BATCH_SIZE_LIMIT", frameOff, "First fragment exceeds MaxBatchBytes")
					fragDropped = true
					continue
				}
				fragBuf = append(fragBuf[:0], payload...)

			case walMiddleType:
				if !inFrag {
					warn.emit("WAL_ORPHAN_FRAGMENT", frameOff, "Middle fragment without preceding First")
					continue
				}
				if fragDropped {
					continue
				}
				if int64(len(fragBuf))+int64(len(payload)) > opts.MaxBatchBytes {
					warn.emit("WAL_BATCH_SIZE_LIMIT", frameOff, "reassembled WAL record exceeds MaxBatchBytes")
					fragDropped = true
					fragBuf = fragBuf[:0]
					continue
				}
				fragBuf = append(fragBuf, payload...)
				if !crcValid {
					fragCRCValid = false
				}

			case walLastType:
				if !inFrag {
					warn.emit("WAL_ORPHAN_FRAGMENT", frameOff, "Last fragment without preceding First")
					continue
				}
				if fragDropped {
					resetFrag()
					continue
				}
				if int64(len(fragBuf))+int64(len(payload)) > opts.MaxBatchBytes {
					warn.emit("WAL_BATCH_SIZE_LIMIT", frameOff, "reassembled WAL record exceeds MaxBatchBytes")
					resetFrag()
					continue
				}
				fragBuf = append(fragBuf, payload...)
				if !crcValid {
					fragCRCValid = false
				}
				cbErr := onFrame(fragOffset, fragBuf, fragCRCValid)
				resetFrag()
				if cbErr != nil {
					return cbErr
				}
			}
		}
		if shortBlockRead {
			if inFrag && !fragDropped && len(fragBuf) > 0 {
				warn.emit("WAL_TRUNCATED_FRAGMENT", fragOffset, "short block read interrupted fragmented WAL record; salvaging partial payload")
				cbErr := onFrame(fragOffset, fragBuf, false)
				resetFrag()
				if cbErr != nil {
					return cbErr
				}
			} else {
				resetFrag()
			}
		}
	}

	if inFrag && !fragDropped && len(fragBuf) > 0 {
		warn.emit("WAL_TRUNCATED_FRAGMENT", fragOffset, "EOF reached before Last fragment; attempting partial recovery")
		if cbErr := onFrame(fragOffset, fragBuf, false); cbErr != nil {
			return cbErr
		}
	}
	return nil
}

// ParseWAL parses a single LevelDB .log Write-Ahead Log file and invokes emit
// for every decoded WriteBatch operation.
func ParseWAL(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	fileName string,
	opts Options,
	emit func(Record) error,
) error {
	opts = opts.withDefaults()
	fileNum, hasNum := parseNumericPrefix(fileName)
	warn := newWarningTracker(fileName, opts, nil)
	return parseWALInternal(ctx, r, size, fileName, fileNum, hasNum, false, opts, warn, emit)
}

// looksLikeValidWALFrame checks whether r begins with at least one complete,
// CRC32C-verified LevelDB WAL frame, allowing ScanFile to recover WAL fragments
// even when misnamed with a .ldb or .sst extension.
func looksLikeValidWALFrame(r io.ReaderAt, size int64, expectedLogNum uint64, hasExpectedLogNum bool) bool {
	if size < walHeaderSize {
		return false
	}
	probeLen := int64(walBlockSize)
	if size < probeLen {
		probeLen = size
	}
	buf := make([]byte, int(probeLen))
	n, _ := readFullAt(r, buf, 0)
	if n < walHeaderSize {
		return false
	}
	storedCRC := binary.LittleEndian.Uint32(buf[0:4])
	payloadLen := int(binary.LittleEndian.Uint16(buf[4:6]))
	rawType := buf[6]
	if rawType < walFullType || rawType > walRecyclableLast {
		return false
	}
	headerLen := walHeaderSize
	recyclable := rawType >= walRecyclableFullType
	if recyclable {
		headerLen = walRecyclableHeaderLen
		if n < headerLen {
			return false
		}
		if hasExpectedLogNum && uint64(binary.LittleEndian.Uint32(buf[7:11])) != expectedLogNum {
			return false
		}
	}
	if payloadLen > n-headerLen {
		return false
	}
	payload := buf[headerLen : headerLen+payloadLen]
	if recyclable {
		return verifyMaskedCRC(storedCRC, buf[6:7], buf[7:11], payload)
	}
	return verifyMaskedCRC(storedCRC, buf[6:7], payload)
}

func parseWALInternal(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	fileName string,
	fileNum uint64,
	hasFileNum bool,
	inManifest bool,
	opts Options,
	warn *warningTracker,
	emit func(Record) error,
) error {
	var fileExpanded int64
	return walkWALFrames(ctx, r, size, fileNum, hasFileNum, opts, warn, func(frameOff int64, payload []byte, crcValid bool) error {
		return decodeWriteBatch(ctx, payload, frameOff, fileName, fileNum, inManifest, crcValid, opts, warn, &fileExpanded, emit)
	})
}

func decodeWriteBatch(
	ctx context.Context,
	payload []byte,
	frameOff int64,
	fileName string,
	fileNum uint64,
	inManifest bool,
	crcValid bool,
	opts Options,
	warn *warningTracker,
	fileExpanded *int64,
	emit func(Record) error,
) error {
	if len(payload) < 12 {
		warn.emit("WRITEBATCH_TOO_SHORT", frameOff, fmt.Sprintf("WriteBatch length %d < 12", len(payload)))
		return nil
	}

	baseSeq := binary.LittleEndian.Uint64(payload[0:8])
	count := binary.LittleEndian.Uint32(payload[8:12])
	pos := 12

	if count == 0 {
		if len(payload) > 12 {
			warn.emit("WRITEBATCH_TRAILING_BYTES", frameOff, fmt.Sprintf("WriteBatch count=0 but %d trailing bytes present", len(payload)-12))
		}
		return nil
	}

	var decoded uint32
	for pos < len(payload) && decoded < count {
		if decoded&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}

		tag := payload[pos]
		pos++

		seqValid := uint64(decoded) <= math.MaxUint64-baseSeq
		var seq uint64
		if seqValid {
			seq = baseSeq + uint64(decoded)
			if seq > maxSequenceNumber {
				seqValid = false
			}
		}
		if !seqValid {
			warn.emit("WRITEBATCH_INVALID_SEQUENCE", frameOff, fmt.Sprintf("sequence overflow/exceeds 56-bit max at batch index %d", decoded))
		}

		switch RecordType(tag) {
		case RecordTypeValue:
			kLen, nextPos, ok := readUvarintBounded(payload, pos, len(payload))
			if !ok || kLen > uint64(opts.MaxKeyBytes) || kLen > uint64(len(payload)-nextPos) {
				warn.emit("WRITEBATCH_TRUNCATED", frameOff, "truncated or oversized Value key in WriteBatch")
				return nil
			}
			keyRaw := payload[nextPos : nextPos+int(kLen)]
			pos = nextPos + int(kLen)

			vLen, nextPos2, ok := readUvarintBounded(payload, pos, len(payload))
			if !ok || vLen > uint64(opts.MaxBatchBytes) || vLen > uint64(len(payload)-nextPos2) {
				warn.emit("WRITEBATCH_TRUNCATED", frameOff, "truncated or oversized Value payload in WriteBatch")
				return nil
			}
			valRaw := payload[nextPos2 : nextPos2+int(vLen)]
			pos = nextPos2 + int(vLen)

			if *fileExpanded+int64(kLen)+int64(vLen) > opts.MaxFileExpandedBytes {
				warn.emit("FILE_EXPANDED_LIMIT", frameOff, "WAL expanded output exceeded MaxFileExpandedBytes")
				return nil
			}
			*fileExpanded += int64(kLen) + int64(vLen)

			kCopy, vCopy := cloneKV(keyRaw, valRaw)
			if emit != nil {
				err := emit(Record{
					File:          fileName,
					FileNumber:    fileNum,
					FileType:      "log",
					Offset:        frameOff,
					BatchIndex:    decoded,
					Sequence:      seq,
					SequenceValid: seqValid,
					Type:          RecordTypeValue,
					Status:        StatusUnclassified,
					InManifest:    inManifest,
					Level:         -1,
					Key:           kCopy,
					Value:         vCopy,
					CRCValid:      crcValid,
				})
				if err != nil {
					return err
				}
			}
			decoded++

		case RecordTypeDeletion:
			kLen, nextPos, ok := readUvarintBounded(payload, pos, len(payload))
			if !ok || kLen > uint64(opts.MaxKeyBytes) || kLen > uint64(len(payload)-nextPos) {
				warn.emit("WRITEBATCH_TRUNCATED", frameOff, "truncated or oversized Deletion key in WriteBatch")
				return nil
			}
			keyRaw := payload[nextPos : nextPos+int(kLen)]
			pos = nextPos + int(kLen)

			if *fileExpanded+int64(kLen) > opts.MaxFileExpandedBytes {
				warn.emit("FILE_EXPANDED_LIMIT", frameOff, "WAL expanded output exceeded MaxFileExpandedBytes")
				return nil
			}
			*fileExpanded += int64(kLen)

			kCopy, _ := cloneKV(keyRaw, nil)
			if emit != nil {
				err := emit(Record{
					File:          fileName,
					FileNumber:    fileNum,
					FileType:      "log",
					Offset:        frameOff,
					BatchIndex:    decoded,
					Sequence:      seq,
					SequenceValid: seqValid,
					Type:          RecordTypeDeletion,
					Status:        StatusUnclassified,
					InManifest:    inManifest,
					Level:         -1,
					Key:           kCopy,
					Value:         nil,
					CRCValid:      crcValid,
				})
				if err != nil {
					return err
				}
			}
			decoded++

		default:
			warn.emit("WRITEBATCH_UNKNOWN_TAG", frameOff, fmt.Sprintf("unsupported WriteBatch tag 0x%02x at op %d; stopping batch", tag, decoded))
			return nil
		}
	}

	if decoded < count {
		warn.emit("WRITEBATCH_COUNT_MISMATCH", frameOff, fmt.Sprintf("WriteBatch header claimed %d ops, decoded %d", count, decoded))
	}
	if pos < len(payload) {
		warn.emit("WRITEBATCH_TRAILING_BYTES", frameOff, fmt.Sprintf("%d trailing bytes after WriteBatch ops", len(payload)-pos))
	}
	return nil
}
