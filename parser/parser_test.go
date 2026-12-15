package parser

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/golang/snappy"
)

// --- In-memory test helpers ---

type memFile struct {
	data []byte
}

func (m *memFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= int64(len(m.data)) {
		return 0, errors.New("EOF")
	}
	n := copy(p, m.data[off:])
	if n < len(p) {
		return n, errors.New("EOF")
	}
	return n, nil
}

func (m *memFile) Close() error { return nil }

type memStore struct {
	files map[string][]byte
}

func (s *memStore) ListFiles() ([]FileEntry, error) {
	out := make([]FileEntry, 0, len(s.files))
	for name, data := range s.files {
		out = append(out, FileEntry{Name: name, Size: int64(len(data))})
	}
	return out, nil
}

func (s *memStore) Open(name string) (FileHandle, int64, error) {
	data, ok := s.files[name]
	if !ok {
		return nil, 0, os.ErrNotExist
	}
	return &memFile{data: data}, int64(len(data)), nil
}

func appendVarint(dst []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func appendLenPrefixed(dst, b []byte) []byte {
	dst = appendVarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func makeWALFrame(recType byte, payload []byte) []byte {
	out := make([]byte, 7+len(payload))
	crc := maskedCRC32C([]byte{recType}, payload)
	binary.LittleEndian.PutUint32(out[0:4], crc)
	binary.LittleEndian.PutUint16(out[4:6], uint16(len(payload)))
	out[6] = recType
	copy(out[7:], payload)
	return out
}

func makeRecyclableWALFrame(recType byte, logNum uint32, payload []byte) []byte {
	out := make([]byte, 11+len(payload))
	var logBytes [4]byte
	binary.LittleEndian.PutUint32(logBytes[:], logNum)
	crc := maskedCRC32C([]byte{recType}, logBytes[:], payload)
	binary.LittleEndian.PutUint32(out[0:4], crc)
	binary.LittleEndian.PutUint16(out[4:6], uint16(len(payload)))
	out[6] = recType
	copy(out[7:11], logBytes[:])
	copy(out[11:], payload)
	return out
}

type wbOp struct {
	recType RecordType
	key     []byte
	val     []byte
}

func makeWriteBatch(baseSeq uint64, ops []wbOp) []byte {
	var buf []byte
	var hdr [12]byte
	binary.LittleEndian.PutUint64(hdr[0:8], baseSeq)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(ops)))
	buf = append(buf, hdr[:]...)
	for _, op := range ops {
		buf = append(buf, byte(op.recType))
		buf = appendLenPrefixed(buf, op.key)
		if op.recType == RecordTypeValue {
			buf = appendLenPrefixed(buf, op.val)
		}
	}
	return buf
}

type sstEntry struct {
	userKey []byte
	seq     uint64
	recType RecordType
	val     []byte
}

func buildDataBlock(entries []sstEntry) []byte {
	var buf []byte
	var prev []byte
	var restarts []uint32
	for i, e := range entries {
		ikey := make([]byte, len(e.userKey)+8)
		copy(ikey, e.userKey)
		binary.LittleEndian.PutUint64(ikey[len(e.userKey):], (e.seq<<8)|uint64(e.recType))

		shared := 0
		if i%4 == 0 {
			restarts = append(restarts, uint32(len(buf)))
		} else {
			for shared < len(prev) && shared < len(ikey) && prev[shared] == ikey[shared] {
				shared++
			}
		}
		buf = appendVarint(buf, uint64(shared))
		buf = appendVarint(buf, uint64(len(ikey)-shared))
		buf = appendVarint(buf, uint64(len(e.val)))
		buf = append(buf, ikey[shared:]...)
		buf = append(buf, e.val...)
		prev = ikey
	}
	for _, r := range restarts {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], r)
		buf = append(buf, tmp[:]...)
	}
	var cnt [4]byte
	binary.LittleEndian.PutUint32(cnt[:], uint32(len(restarts)))
	buf = append(buf, cnt[:]...)
	return buf
}

func appendFramedBlock(dst, rawBlock []byte, compType byte) ([]byte, blockHandle) {
	off := uint64(len(dst))
	payload := rawBlock
	if compType == sstCompressionSnappy {
		payload = snappy.Encode(nil, rawBlock)
	}
	dst = append(dst, payload...)
	dst = append(dst, compType)
	crc := maskedCRC32C(payload, []byte{compType})
	var cbuf [4]byte
	binary.LittleEndian.PutUint32(cbuf[:], crc)
	dst = append(dst, cbuf[:]...)
	return dst, blockHandle{offset: off, size: uint64(len(payload))}
}

func buildSSTable(blocks [][]sstEntry, compType byte) []byte {
	var out []byte
	var indexRaw []byte
	var restarts []uint32
	for i, blk := range blocks {
		raw := buildDataBlock(blk)
		var h blockHandle
		out, h = appendFramedBlock(out, raw, compType)

		var hBytes []byte
		hBytes = appendVarint(hBytes, h.offset)
		hBytes = appendVarint(hBytes, h.size)

		restarts = append(restarts, uint32(len(indexRaw)))
		sepKey := []byte{byte('a' + i)}
		indexRaw = appendVarint(indexRaw, 0)
		indexRaw = appendVarint(indexRaw, uint64(len(sepKey)))
		indexRaw = appendVarint(indexRaw, uint64(len(hBytes)))
		indexRaw = append(indexRaw, sepKey...)
		indexRaw = append(indexRaw, hBytes...)
	}
	for _, r := range restarts {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], r)
		indexRaw = append(indexRaw, tmp[:]...)
	}
	var cnt [4]byte
	binary.LittleEndian.PutUint32(cnt[:], uint32(len(restarts)))
	indexRaw = append(indexRaw, cnt[:]...)

	metaRaw := buildDataBlock(nil)
	var metaH, indexH blockHandle
	out, metaH = appendFramedBlock(out, metaRaw, sstCompressionNone)
	out, indexH = appendFramedBlock(out, indexRaw, sstCompressionNone)

	var footer [sstFooterSize]byte
	var fh []byte
	fh = appendVarint(fh, metaH.offset)
	fh = appendVarint(fh, metaH.size)
	fh = appendVarint(fh, indexH.offset)
	fh = appendVarint(fh, indexH.size)
	copy(footer[:], fh)
	binary.LittleEndian.PutUint64(footer[40:48], sstTableMagic)
	out = append(out, footer[:]...)
	return out
}

// --- Tests ---

func TestEndToEndIDBCmp1ManifestTag5PrevLogAndDeduplication(t *testing.T) {
	// Build a MANIFEST with:
	// - Tag 1: idb_cmp1 comparator
	// - Tag 2: LogNumber = 10
	// - Tag 3: NextFileNumber = 12
	// - Tag 4: LastSequence = 50
	// - Tag 5: CompactPointer (level=0, key="compact_ptr") -> verifies Tag 5 does not abort NewFile
	// - Tag 7: NewFile (level=0, fileNum=5) and NewFile (level=1, fileNum=6)
	// - Tag 6: DeletedFile (level=1, fileNum=6) -> file 6 becomes orphan
	// - Tag 9: PrevLogNumber = 9 -> 000009.log treated as active WAL
	var ve []byte
	ve = appendVarint(ve, veTagComparator)
	ve = appendLenPrefixed(ve, []byte("idb_cmp1"))
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, 10)
	ve = appendVarint(ve, veTagNextFileNumber)
	ve = appendVarint(ve, 12)
	ve = appendVarint(ve, veTagLastSequence)
	ve = appendVarint(ve, 50)
	ve = appendVarint(ve, veTagCompactPointer)
	ve = appendVarint(ve, 0)
	ve = appendLenPrefixed(ve, []byte("compact_ptr\x01\x00\x00\x00\x00\x00\x00\x00"))
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 0)
	ve = appendVarint(ve, 5)
	ve = appendVarint(ve, 512)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 1)
	ve = appendVarint(ve, 6)
	ve = appendVarint(ve, 512)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendVarint(ve, 1)
	ve = append(ve, 'z')
	ve = appendVarint(ve, veTagPrevLogNumber)
	ve = appendVarint(ve, 9)

	var ve2 []byte
	ve2 = appendVarint(ve2, veTagDeletedFile)
	ve2 = appendVarint(ve2, 1)
	ve2 = appendVarint(ve2, 6)

	manifestBytes := append(makeWALFrame(walFullType, ve), makeWALFrame(walFullType, ve2)...)

	// Active SSTable 000005.ldb (Snappy):
	// - k1 seq=10 v1 (superseded by 000009.log seq=15)
	// - k2 seq=20 v2 (duplicated in 000010.log seq=20 -> single StatusLive winner)
	// - k3 seq=25 v3 (deleted in 000010.log seq=30)
	sst5 := buildSSTable([][]sstEntry{{
		{userKey: []byte("k1"), seq: 10, recType: RecordTypeValue, val: []byte("v1_old")},
		{userKey: []byte("k2"), seq: 20, recType: RecordTypeValue, val: []byte("v2_flushed")},
		{userKey: []byte("k3"), seq: 25, recType: RecordTypeValue, val: []byte("v3_before_del")},
	}}, sstCompressionSnappy)

	// Orphan SSTable 000006.ldb (deleted in MANIFEST ve2)
	sst6 := buildSSTable([][]sstEntry{{
		{userKey: []byte("k_orphan"), seq: 5, recType: RecordTypeValue, val: []byte("orphan_val")},
	}}, sstCompressionNone)

	// Active PrevLogNumber WAL 000009.log: updates k1 at seq=15 (MUST win over sst5 seq=10)
	wal9 := makeWALFrame(walFullType, makeWriteBatch(15, []wbOp{
		{recType: RecordTypeValue, key: []byte("k1"), val: []byte("v1_from_prevlog")},
	}))

	// Active WAL 000010.log:
	// - seq=20 k2=v2_flushed (duplicate of sst5 -> WAL wins, sst5 becomes StatusSuperseded)
	// - seq=30 Delete(k3)
	// - seq=31..32 two updates to k4 inside one WriteBatch (exercises BatchIndex ordering)
	wal10 := append(
		makeWALFrame(walFullType, makeWriteBatch(20, []wbOp{
			{recType: RecordTypeValue, key: []byte("k2"), val: []byte("v2_flushed")},
		})),
		makeWALFrame(walFullType, makeWriteBatch(30, []wbOp{
			{recType: RecordTypeDeletion, key: []byte("k3")},
			{recType: RecordTypeValue, key: []byte("k4"), val: []byte("v4_first")},
			{recType: RecordTypeValue, key: []byte("k4"), val: []byte("v4_second")},
		}))...,
	)

	store := &memStore{files: map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestBytes,
		"000005.ldb":      sst5,
		"000006.ldb":      sst6,
		"000009.log":      wal9,
		"000010.log":      wal10,
	}}

	var recs []Record
	var warns []Warning
	summary, err := WalkStore(context.Background(), store, Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore failed: %v", err)
	}
	if summary.Comparator != "idb_cmp1" {
		t.Fatalf("expected comparator idb_cmp1, got %q", summary.Comparator)
	}
	if summary.ManifestIndeterminate {
		t.Fatalf("expected clean manifest, got indeterminate; warnings=%+v", warns)
	}
	if summary.ActiveSSTables != 1 || summary.ActiveLogs != 2 || summary.OrphanFiles != 1 {
		t.Fatalf("unexpected counts: %+v", summary)
	}

	liveByKey := make(map[string]int)
	statusOf := func(file, key string, seq uint64) LivenessStatus {
		for _, r := range recs {
			if r.File == file && string(r.Key) == key && r.Sequence == seq {
				return r.Status
			}
		}
		t.Fatalf("record not found: file=%s key=%s seq=%d", file, key, seq)
		return ""
	}
	for _, r := range recs {
		if r.Status == StatusLive {
			liveByKey[string(r.Key)]++
		}
	}

	// Exactly one Live record per surviving key.
	for _, k := range []string{"k1", "k2", "k4"} {
		if liveByKey[k] != 1 {
			t.Fatalf("key %s expected 1 Live, got %d", k, liveByKey[k])
		}
	}
	if liveByKey["k3"] != 0 {
		t.Fatalf("deleted key k3 must have 0 Live, got %d", liveByKey["k3"])
	}
	if got := statusOf("000009.log", "k1", 15); got != StatusLive {
		t.Fatalf("PrevLogNumber record k1 expected Live, got %s", got)
	}
	if got := statusOf("000005.ldb", "k1", 10); got != StatusSuperseded {
		t.Fatalf("superseded k1 expected Superseded, got %s", got)
	}
	if got := statusOf("000010.log", "k3", 30); got != StatusDeleted {
		t.Fatalf("k3 deletion tombstone expected Deleted, got %s", got)
	}
	if got := statusOf("000005.ldb", "k3", 25); got != StatusDeleted {
		t.Fatalf("k3 historical value shadowed by tombstone expected Deleted (recoverable deleted value), got %s", got)
	}
	if got := statusOf("000010.log", "k4", 31); got != StatusSuperseded {
		t.Fatalf("k4 first batch op expected Superseded, got %s", got)
	}
	if got := statusOf("000010.log", "k4", 32); got != StatusLive {
		t.Fatalf("k4 second batch op expected Live, got %s", got)
	}
	if got := statusOf("000006.ldb", "k_orphan", 5); got != StatusOrphaned {
		t.Fatalf("orphan sst6 expected Orphaned, got %s", got)
	}
}

func TestRecyclableWAL11ByteHeaderAndMismatch(t *testing.T) {
	wbOK := makeWriteBatch(100, []wbOp{{recType: RecordTypeValue, key: []byte("rk"), val: []byte("rv")}})
	wbOld := makeWriteBatch(101, []wbOp{{recType: RecordTypeValue, key: []byte("stale"), val: []byte("skip")}})

	// File 000007.log: frame 1 matches logNum=7, frame 2 has mismatched logNum=3 (recycled leftover)
	data := append(
		makeRecyclableWALFrame(walRecyclableFullType, 7, wbOK),
		makeRecyclableWALFrame(walRecyclableFullType, 3, wbOld)...,
	)

	var recs []Record
	var warns []Warning
	err := ParseWAL(context.Background(), &memFile{data: data}, int64(len(data)), "000007.log", Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseWAL failed: %v", err)
	}
	if len(recs) != 1 || string(recs[0].Key) != "rk" || !recs[0].CRCValid {
		t.Fatalf("expected 1 valid recyclable record 'rk', got %+v", recs)
	}
	foundMismatch := false
	for _, w := range warns {
		if w.Code == "WAL_RECYCLABLE_LOGNUM_MISMATCH" {
			foundMismatch = true
		}
	}
	if !foundMismatch {
		t.Fatalf("expected WAL_RECYCLABLE_LOGNUM_MISMATCH warning, got %+v", warns)
	}
}

func TestWALMultiBlockFragmentation(t *testing.T) {
	bigVal := bytes.Repeat([]byte("A"), 40000)
	wb := makeWriteBatch(42, []wbOp{{recType: RecordTypeValue, key: []byte("big"), val: bigVal}})

	// Split across 32 KiB blocks: First (20000) + Middle (15000) + Last (rest)
	f1 := makeWALFrame(walFirstType, wb[:20000])
	// Pad to 32 KiB boundary
	padLen := walBlockSize - len(f1)
	block1 := append(f1, make([]byte, padLen)...)
	f2 := makeWALFrame(walMiddleType, wb[20000:35000])
	f3 := makeWALFrame(walLastType, wb[35000:])
	full := append(block1, append(f2, f3...)...)

	var recs []Record
	err := ParseWAL(context.Background(), &memFile{data: full}, int64(len(full)), "000001.log", Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseWAL failed: %v", err)
	}
	if len(recs) != 1 || !bytes.Equal(recs[0].Value, bigVal) || !recs[0].CRCValid {
		t.Fatalf("expected 1 valid 40KB fragmented record, got count=%d len=%d crc=%v", len(recs), len(recs[0].Value), recs[0].CRCValid)
	}
}

func TestSameSeqValueBeatsDeletionAndRealSeqZero(t *testing.T) {
	var ve []byte
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, 5)
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 0)
	ve = appendVarint(ve, 4)
	ve = appendVarint(ve, 256)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))

	sst4 := buildSSTable([][]sstEntry{{
		{userKey: []byte("tie"), seq: 7, recType: RecordTypeDeletion},
		{userKey: []byte("tie"), seq: 7, recType: RecordTypeValue, val: []byte("wins")},
		{userKey: []byte("zero"), seq: 0, recType: RecordTypeValue, val: []byte("seq_zero_ok")},
	}}, sstCompressionNone)

	store := &memStore{files: map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": makeWALFrame(walFullType, ve),
		"000004.ldb":      sst4,
		"000005.log":      nil,
	}}

	var recs []Record
	_, err := WalkStore(context.Background(), store, Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore failed: %v", err)
	}

	gotValLive := false
	gotDelTomb := false
	gotZeroLive := false
	for _, r := range recs {
		if string(r.Key) == "tie" && r.Type == RecordTypeValue && r.Status == StatusLive {
			gotValLive = true
		}
		if string(r.Key) == "tie" && r.Type == RecordTypeDeletion && r.Status == StatusDeleted {
			gotDelTomb = true
		}
		if string(r.Key) == "zero" && r.Sequence == 0 && r.Status == StatusLive {
			gotZeroLive = true
		}
	}
	if !gotValLive || !gotDelTomb || !gotZeroLive {
		t.Fatalf("tie/seq0 failed: valLive=%v delTomb=%v zeroLive=%v recs=%+v", gotValLive, gotDelTomb, gotZeroLive, recs)
	}
}

func TestCorruptWALAndSeqOverflowDoNotPoisonPass1(t *testing.T) {
	var ve []byte
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, 5)
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 0)
	ve = appendVarint(ve, 4)
	ve = appendVarint(ve, 256)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))

	sst4 := buildSSTable([][]sstEntry{{
		{userKey: []byte("good"), seq: 10, recType: RecordTypeValue, val: []byte("keep")},
	}}, sstCompressionNone)

	// Corrupt WAL frame (bad CRC) + baseSeq=MaxUint64 attempting to hijack winner.
	badWB := makeWriteBatch(math.MaxUint64, []wbOp{
		{recType: RecordTypeDeletion, key: []byte("good")},
		{recType: RecordTypeValue, key: []byte("good"), val: []byte("wrap_zero")},
	})
	badFrame := makeWALFrame(walFullType, badWB)
	badFrame[0] ^= 0xff // corrupt CRC

	store := &memStore{files: map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": makeWALFrame(walFullType, ve),
		"000004.ldb":      sst4,
		"000005.log":      badFrame,
	}}

	var recs []Record
	_, err := WalkStore(context.Background(), store, Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore failed: %v", err)
	}
	for _, r := range recs {
		if r.File == "000004.ldb" && string(r.Key) == "good" {
			// Must never be flipped to Superseded by an invalid/corrupt WAL.
			if r.Status == StatusSuperseded {
				t.Fatalf("corrupt WAL poisoned good SSTable record to Superseded")
			}
		}
		if r.File == "000005.log" && r.Status == StatusLive {
			t.Fatalf("corrupt/overflow WAL record must never be Live")
		}
	}
}

func TestSnappyDecodedLenBombRejectedPreAlloc(t *testing.T) {
	// Craft a tiny Snappy buffer whose leading varint claims 1 GiB uncompressed.
	var bomb []byte
	bomb = appendVarint(bomb, 1<<30) // 1 GiB claimed DecodedLen
	bomb = append(bomb, 0x00, 0x00)

	var rawFile []byte
	var dataH blockHandle
	rawFile, dataH = appendFramedBlock(rawFile, bomb, sstCompressionNone)
	// Rewrite compression byte from 0x00 to 0x01 (Snappy) and recompute CRC.
	compIdx := int(dataH.offset + dataH.size)
	rawFile[compIdx] = sstCompressionSnappy
	crc := maskedCRC32C(rawFile[dataH.offset : dataH.offset+dataH.size+1])
	binary.LittleEndian.PutUint32(rawFile[compIdx+1:compIdx+5], crc)

	// Build minimal index pointing to dataH
	var idxRaw []byte
	var hBytes []byte
	hBytes = appendVarint(hBytes, dataH.offset)
	hBytes = appendVarint(hBytes, dataH.size)
	idxRaw = appendVarint(idxRaw, 0)
	idxRaw = appendVarint(idxRaw, 1)
	idxRaw = appendVarint(idxRaw, uint64(len(hBytes)))
	idxRaw = append(idxRaw, 'z')
	idxRaw = append(idxRaw, hBytes...)
	idxRaw = append(idxRaw, 0, 0, 0, 0, 1, 0, 0, 0) // 1 restart at 0

	var idxH blockHandle
	rawFile, idxH = appendFramedBlock(rawFile, idxRaw, sstCompressionNone)

	var footer [sstFooterSize]byte
	var fh []byte
	fh = appendVarint(fh, 0)
	fh = appendVarint(fh, 0)
	fh = appendVarint(fh, idxH.offset)
	fh = appendVarint(fh, idxH.size)
	copy(footer[:], fh)
	binary.LittleEndian.PutUint64(footer[40:48], sstTableMagic)
	rawFile = append(rawFile, footer[:]...)

	var warns []Warning
	err := ParseSSTable(context.Background(), &memFile{data: rawFile}, int64(len(rawFile)), "000001.ldb", Options{
		MaxBlockBytes: 1 << 20,
		OnWarning:     func(w Warning) { warns = append(warns, w) },
	}, nil)
	if err != nil {
		t.Fatalf("ParseSSTable returned unexpected error: %v", err)
	}
	hitLimit := false
	for _, w := range warns {
		if w.Code == "SNAPPY_DECODE_LIMIT_EXCEEDED" {
			hitLimit = true
		}
	}
	if !hitLimit {
		t.Fatalf("expected SNAPPY_DECODE_LIMIT_EXCEEDED warning, got %+v", warns)
	}
}

func TestPrefixCompressionBombCapped(t *testing.T) {
	// 100 KiB initial key + 300 deltas reusing 100 KiB shared prefix = ~30 MiB expansion;
	// cap MaxBlockExpandedBytes to 1 MiB and confirm instant graceful halt.
	bigKey := bytes.Repeat([]byte("K"), 100_000)
	entries := make([]sstEntry, 0, 301)
	for i := 0; i < 301; i++ {
		k := append([]byte(nil), bigKey...)
		k = append(k, byte(i/256), byte(i%256))
		entries = append(entries, sstEntry{userKey: k, seq: uint64(i + 1), recType: RecordTypeValue, val: []byte("x")})
	}
	sst := buildSSTable([][]sstEntry{entries}, sstCompressionSnappy)

	var warns []Warning
	var count int
	err := ParseSSTable(context.Background(), &memFile{data: sst}, int64(len(sst)), "000002.ldb", Options{
		MaxBlockExpandedBytes: 1 << 20, // 1 MiB cap
		OnWarning:             func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("ParseSSTable failed: %v", err)
	}
	if count >= 25 {
		t.Fatalf("prefix bomb was not capped early enough: emitted %d entries", count)
	}
	foundCap := false
	for _, w := range warns {
		if w.Code == "SST_BLOCK_EXPANDED_LIMIT" {
			foundCap = true
		}
	}
	if !foundCap {
		t.Fatalf("expected SST_BLOCK_EXPANDED_LIMIT warning, got %+v", warns)
	}
}

func TestOverlappingHandlesAndIntegerWraparounds(t *testing.T) {
	// Build a valid data block, then craft an index block pointing to the SAME offset + overlapping offset + wrapping offset.
	dataRaw := buildDataBlock([]sstEntry{
		{userKey: []byte("ok"), seq: 1, recType: RecordTypeValue, val: []byte("v")},
	})
	var out []byte
	var dataH blockHandle
	out, dataH = appendFramedBlock(out, dataRaw, sstCompressionNone)

	var idxRaw []byte
	var restarts []uint32
	addIdx := func(key byte, off, sz uint64) {
		var hb []byte
		hb = appendVarint(hb, off)
		hb = appendVarint(hb, sz)
		restarts = append(restarts, uint32(len(idxRaw)))
		idxRaw = appendVarint(idxRaw, 0)
		idxRaw = appendVarint(idxRaw, 1)
		idxRaw = appendVarint(idxRaw, uint64(len(hb)))
		idxRaw = append(idxRaw, key)
		idxRaw = append(idxRaw, hb...)
	}
	addIdx('a', dataH.offset, dataH.size)
	addIdx('b', dataH.offset+1, dataH.size-1) // overlapping
	addIdx('c', math.MaxUint64-2, 10)         // integer wraparound
	for _, r := range restarts {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], r)
		idxRaw = append(idxRaw, tmp[:]...)
	}
	var cnt [4]byte
	binary.LittleEndian.PutUint32(cnt[:], uint32(len(restarts)))
	idxRaw = append(idxRaw, cnt[:]...)

	var idxH blockHandle
	out, idxH = appendFramedBlock(out, idxRaw, sstCompressionNone)

	var footer [sstFooterSize]byte
	var fh []byte
	fh = appendVarint(fh, 0)
	fh = appendVarint(fh, 0)
	fh = appendVarint(fh, idxH.offset)
	fh = appendVarint(fh, idxH.size)
	copy(footer[:], fh)
	binary.LittleEndian.PutUint64(footer[40:48], sstTableMagic)
	out = append(out, footer[:]...)

	var recs []Record
	var warns []Warning
	err := ParseSSTable(context.Background(), &memFile{data: out}, int64(len(out)), "000003.ldb", Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseSSTable failed: %v", err)
	}
	if len(recs) != 1 || string(recs[0].Key) != "ok" {
		t.Fatalf("expected exactly 1 clean record, got %+v", recs)
	}
	var sawOverlap, sawOOB bool
	for _, w := range warns {
		if w.Code == "SST_OVERLAPPING_BLOCK_HANDLE" {
			sawOverlap = true
		}
		if w.Code == "SST_HANDLE_OUT_OF_BOUNDS" {
			sawOOB = true
		}
	}
	if !sawOverlap || !sawOOB {
		t.Fatalf("expected overlap & OOB warnings, got %+v", warns)
	}
}

func TestMissingCurrentMarksAllIndeterminate(t *testing.T) {
	sst := buildSSTable([][]sstEntry{{
		{userKey: []byte("k"), seq: 1, recType: RecordTypeValue, val: []byte("v")},
	}}, sstCompressionNone)
	store := &memStore{files: map[string][]byte{
		"000001.ldb": sst,
	}}
	var recs []Record
	summary, err := WalkStore(context.Background(), store, Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore failed: %v", err)
	}
	if !summary.ManifestIndeterminate {
		t.Fatalf("expected ManifestIndeterminate=true when CURRENT missing")
	}
	if len(recs) != 1 || recs[0].Status != StatusIndeterminate {
		t.Fatalf("expected Indeterminate (not Orphaned), got %+v", recs)
	}
}

func TestOSStoreSymlinkEscapeAndFilenameFilters(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid store files + hostile symlink + info logs + invalid names
	if err := os.Symlink(outside, filepath.Join(tmp, "000099.ldb")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "LOG"), []byte("info log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "LOG.old"), []byte("old info log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "CURRENT"), []byte("../escape\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wal := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{{recType: RecordTypeValue, key: []byte("ok"), val: []byte("1")}}))
	if err := os.WriteFile(filepath.Join(tmp, "000005.LOG"), wal, 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := OpenOSStore(tmp)
	if err != nil {
		t.Fatalf("OpenOSStore failed: %v", err)
	}
	defer st.Close()

	// Symlink must NOT appear in ListFiles and must NOT open.
	files, err := st.ListFiles()
	if err != nil {
		t.Fatalf("ListFiles failed: %v", err)
	}
	for _, f := range files {
		if f.Name == "000099.ldb" {
			t.Fatalf("symlink 000099.ldb leaked into ListFiles")
		}
	}
	if _, _, err := st.Open("000099.ldb"); err == nil {
		t.Fatalf("Open must reject symlink escape")
	}

	var recs []Record
	var warns []Warning
	_, err = WalkStore(context.Background(), st, Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore failed: %v", err)
	}
	// Case-insensitive 000005.LOG recovered, LOG/LOG.old ignored, traversal CURRENT rejected.
	if len(recs) != 1 || recs[0].File != "000005.LOG" || string(recs[0].Key) != "ok" {
		t.Fatalf("unexpected records: %+v", recs)
	}
	sawInvalidCurrent := false
	for _, w := range warns {
		if w.Code == "CURRENT_INVALID_TARGET" {
			sawInvalidCurrent = true
		}
	}
	if !sawInvalidCurrent {
		t.Fatalf("expected CURRENT_INVALID_TARGET warning, got %+v", warns)
	}
}

func TestKeyImmutabilityRaceAndCancel(t *testing.T) {
	entries := make([]sstEntry, 0, 50)
	for i := 0; i < 50; i++ {
		entries = append(entries, sstEntry{
			userKey: []byte("prefix_" + string(rune('A'+(i%26))) + "_" + string(rune('0'+(i%10)))),
			seq:     uint64(i + 1),
			recType: RecordTypeValue,
			val:     []byte("val_" + string(rune('A'+(i%26)))),
		})
	}
	sst := buildSSTable([][]sstEntry{entries}, sstCompressionSnappy)

	// Concurrently read emitted slices while parser continues scanning to catch aliasing under -race.
	var wg sync.WaitGroup
	snapshots := make([][2]string, 0, len(entries))
	emitted := make([]Record, 0, len(entries))

	err := ParseSSTable(context.Background(), &memFile{data: sst}, int64(len(sst)), "000001.ldb", Options{}, func(r Record) error {
		snapshots = append(snapshots, [2]string{string(r.Key), string(r.Value)})
		emitted = append(emitted, r)
		wg.Add(1)
		go func(rec Record) {
			defer wg.Done()
			_ = len(rec.Key) + len(rec.Value)
		}(r)
		return nil
	})
	wg.Wait()
	if err != nil {
		t.Fatalf("ParseSSTable failed: %v", err)
	}
	for i, r := range emitted {
		if string(r.Key) != snapshots[i][0] || string(r.Value) != snapshots[i][1] {
			t.Fatalf("slice aliasing detected at %d: want %v, got [%q %q]", i, snapshots[i], r.Key, r.Value)
		}
	}

	// Verify early context cancellation stops cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	seen := 0
	err = ParseSSTable(ctx, &memFile{data: sst}, int64(len(sst)), "000001.ldb", Options{}, func(r Record) error {
		seen++
		cancel()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || seen != 1 {
		t.Fatalf("expected context.Canceled after 1 record, got err=%v seen=%d", err, seen)
	}
}

type seekOnlyReader struct {
	buf []byte
	pos int64
}

func (s *seekOnlyReader) Read(p []byte) (int, error) {
	if s.pos >= int64(len(s.buf)) {
		return 0, errors.New("EOF")
	}
	n := copy(p, s.buf[s.pos:])
	s.pos += int64(n)
	return n, nil
}

func (s *seekOnlyReader) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case 0:
		next = offset
	case 1:
		next = s.pos + offset
	case 2:
		next = int64(len(s.buf)) + offset
	default:
		return 0, errors.New("bad whence")
	}
	if next < 0 {
		return 0, errors.New("negative pos")
	}
	s.pos = next
	return s.pos, nil
}

func TestNewSeekReaderAtAndKeyIndexBudget(t *testing.T) {
	sst := buildSSTable([][]sstEntry{{
		{userKey: []byte("k_a"), seq: 1, recType: RecordTypeValue, val: []byte("va")},
		{userKey: []byte("k_b"), seq: 2, recType: RecordTypeValue, val: []byte("vb")},
		{userKey: []byte("k_c"), seq: 3, recType: RecordTypeValue, val: []byte("vc")},
	}}, sstCompressionSnappy)

	// Verify seek-only reader (no io.ReaderAt) parses SSTable cleanly via NewSeekReaderAt.
	ra := NewSeekReaderAt(&seekOnlyReader{buf: sst})
	var recs []Record
	if err := ParseSSTable(context.Background(), ra, int64(len(sst)), "000001.Sst", Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("ParseSSTable via NewSeekReaderAt failed: %v", err)
	}
	if len(recs) != 3 || recs[0].FileType != "sst" {
		t.Fatalf("expected 3 sst records, got %d (%+v)", len(recs), recs)
	}

	// Verify MaxKeyIndexBytes degrades overflow keys to StatusIndeterminate.
	var ve []byte
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, 5)
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 0)
	ve = appendVarint(ve, 1)
	ve = appendVarint(ve, uint64(len(sst)))
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))
	store := &memStore{files: map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": makeWALFrame(walFullType, ve),
		"000001.ldb":      sst,
		"000005.log":      nil,
	}}
	var warns []Warning
	var out []Record
	_, err := WalkStore(context.Background(), store, Options{
		MaxKeyIndexBytes: 80, // fits 1 key (~67B), overflows keys 2 & 3
		OnWarning:        func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		out = append(out, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore budget test failed: %v", err)
	}
	sawCap := false
	for _, w := range warns {
		if w.Code == "KEY_INDEX_BUDGET_EXCEEDED" {
			sawCap = true
		}
	}
	indetCount := 0
	for _, r := range out {
		if r.Status == StatusIndeterminate {
			indetCount++
		}
	}
	if !sawCap || indetCount < 2 {
		t.Fatalf("expected KEY_INDEX_BUDGET_EXCEEDED + >=2 indeterminate records, got cap=%v indet=%d warns=%+v", sawCap, indetCount, warns)
	}
}

type failFooterFile struct{}

func (f *failFooterFile) ReadAt(p []byte, off int64) (int, error) {
	return 0, errors.New("simulated raw_ntfs I/O failure")
}

func (f *failFooterFile) Close() error { return nil }

type mixedFaultStore struct {
	base    *memStore
	badFile string
}

func (m *mixedFaultStore) ListFiles() ([]FileEntry, error) { return m.base.ListFiles() }
func (m *mixedFaultStore) Open(name string) (FileHandle, int64, error) {
	if name == m.badFile {
		return &failFooterFile{}, 128, nil
	}
	return m.base.Open(name)
}

func TestActiveTableIOFailureDegradesLiveAndContinuesScan(t *testing.T) {
	// Active L0 table 000005.ldb suffers a footer I/O error; active L1 table 000004.ldb is valid.
	// Older L1 apparent Live winner must degrade to Indeterminate (never false Live),
	// and 000005.ldb I/O failure must NOT abort WalkStore before 000004.ldb is scanned.
	var ve []byte
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, 10)
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 1)
	ve = appendVarint(ve, 4)
	ve = appendVarint(ve, 256)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 0)
	ve = appendVarint(ve, 5)
	ve = appendVarint(ve, 128)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))

	sst4 := buildSSTable([][]sstEntry{{
		{userKey: []byte("older_key"), seq: 1, recType: RecordTypeValue, val: []byte("old_val")},
	}}, sstCompressionNone)

	base := &memStore{files: map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": makeWALFrame(walFullType, ve),
		"000004.ldb":      sst4,
		"000005.ldb":      make([]byte, 128),
		"000010.log":      nil,
	}}
	store := &mixedFaultStore{base: base, badFile: "000005.ldb"}

	var recs []Record
	var warns []Warning
	_, err := WalkStore(context.Background(), store, Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore aborted on single-file footer I/O error: %v", err)
	}
	if len(recs) != 1 || string(recs[0].Key) != "older_key" {
		t.Fatalf("expected valid 000004.ldb record to be recovered despite 000005.ldb I/O error, got %+v", recs)
	}
	if recs[0].Status != StatusIndeterminate {
		t.Fatalf("expected Indeterminate when newer active L0 table failed, got %s", recs[0].Status)
	}
	if len(warns) == 0 {
		t.Fatalf("expected non-fatal warning for 000005.ldb footer read error")
	}
}

func TestMaxFilesPreFilterAndTruncationDegradesToIndeterminate(t *testing.T) {
	var ve []byte
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, 10)
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 1)
	ve = appendVarint(ve, 4)
	ve = appendVarint(ve, 256)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 0)
	ve = appendVarint(ve, 5)
	ve = appendVarint(ve, 256)
	ve = appendLenPrefixed(ve, []byte("a"))
	ve = appendLenPrefixed(ve, []byte("z"))

	sst4 := buildSSTable([][]sstEntry{{
		{userKey: []byte("k"), seq: 1, recType: RecordTypeValue, val: []byte("v_old")},
	}}, sstCompressionNone)
	sst5 := buildSSTable([][]sstEntry{{
		{userKey: []byte("k"), seq: 2, recType: RecordTypeDeletion},
	}}, sstCompressionNone)

	// Hostile non-flat names must be filtered BEFORE MaxFiles=3 cap;
	// capping at 3 keeps CURRENT, MANIFEST-000001, and 000004.ldb while truncating 000005.ldb -> must mark Indeterminate.
	store := &memStore{files: map[string][]byte{
		"../000000_escape": []byte("bad"),
		"sub/000001.ldb":   []byte("bad"),
		"CURRENT":          []byte("MANIFEST-000001\n"),
		"MANIFEST-000001":  makeWALFrame(walFullType, ve),
		"000004.ldb":       sst4,
		"000005.ldb":       sst5,
		"000010.log":       nil,
	}}

	var recs []Record
	_, err := WalkStore(context.Background(), store, Options{MaxFiles: 3}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore failed: %v", err)
	}
	if len(recs) != 1 || recs[0].Status != StatusIndeterminate {
		t.Fatalf("expected truncated active set to degrade to Indeterminate (never false Live), got %+v", recs)
	}
}

func TestScanFileMagicRocksDBManifestAndCarvedWAL(t *testing.T) {
	// 1. SSTable renamed to .log is still parsed as SSTable via footer magic with EXTENSION_MAGIC_MISMATCH warning.
	sst := buildSSTable([][]sstEntry{{
		{userKey: []byte("carved_k"), seq: 9, recType: RecordTypeValue, val: []byte("carved_v")},
	}}, sstCompressionSnappy)
	var warns []Warning
	var recs []Record
	err := ScanFile(context.Background(), &memFile{data: sst}, int64(len(sst)), "/tmp/evidence/carved_table.log", Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanFile on magic SSTable failed: %v", err)
	}
	if len(recs) != 1 || string(recs[0].Key) != "carved_k" || recs[0].Status != StatusUnclassified {
		t.Fatalf("unexpected ScanFile SSTable records: %+v", recs)
	}
	sawMismatch := false
	for _, w := range warns {
		if w.Code == "EXTENSION_MAGIC_MISMATCH" {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Fatalf("expected EXTENSION_MAGIC_MISMATCH warning, got %+v", warns)
	}

	// 2. RocksDB table magic is explicitly detected and rejected.
	rocks := make([]byte, 64)
	binary.LittleEndian.PutUint64(rocks[56:64], rocksDBTableMagic)
	warns = nil
	err = ScanFile(context.Background(), &memFile{data: rocks}, int64(len(rocks)), "000001.sst", Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, nil)
	if !errors.Is(err, ErrUnsupportedRocksDB) {
		t.Fatalf("expected ErrUnsupportedRocksDB, got %v", err)
	}

	// 3. MANIFEST-* is guarded against accidental WAL WriteBatch misparsing.
	err = ScanFile(context.Background(), &memFile{data: []byte("x")}, 1, "MANIFEST-000001", Options{}, nil)
	if !errors.Is(err, ErrManifestFile) {
		t.Fatalf("expected ErrManifestFile on MANIFEST-000001, got %v", err)
	}

	// 4. Carved unnumbered WAL parses cleanly with NON_NUMERIC_FILENAME warning and FileNumber=0.
	wal := makeWALFrame(walFullType, makeWriteBatch(5, []wbOp{{recType: RecordTypeValue, key: []byte("wk"), val: []byte("wv")}}))
	warns = nil
	recs = nil
	err = ScanFile(context.Background(), &memFile{data: wal}, int64(len(wal)), "unallocated_slack.bin", Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil || len(recs) != 1 || recs[0].FileNumber != 0 || recs[0].Status != StatusUnclassified {
		t.Fatalf("unexpected carved WAL result: err=%v recs=%+v", err, recs)
	}
}
