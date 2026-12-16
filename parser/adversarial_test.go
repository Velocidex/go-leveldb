package parser

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"sync"
	"testing"
)

func manifestEdit(logNum, prevLog, nextFile, lastSeq uint64, newFiles [][2]uint64) []byte {
	var ve []byte
	ve = appendVarint(ve, veTagComparator)
	ve = appendLenPrefixed(ve, []byte("leveldb.BytewiseComparator"))
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, logNum)
	if prevLog != 0 {
		ve = appendVarint(ve, veTagPrevLogNumber)
		ve = appendVarint(ve, prevLog)
	}
	ve = appendVarint(ve, veTagNextFileNumber)
	ve = appendVarint(ve, nextFile)
	ve = appendVarint(ve, veTagLastSequence)
	ve = appendVarint(ve, lastSeq)
	for _, nf := range newFiles {
		ve = appendVarint(ve, veTagNewFile)
		ve = appendVarint(ve, nf[0])
		ve = appendVarint(ve, nf[1])
		ve = appendVarint(ve, 1024)
		ve = appendLenPrefixed(ve, []byte("a\x01\x00\x00\x00\x00\x00\x00\x00"))
		ve = appendLenPrefixed(ve, []byte("z\x01\x00\x00\x00\x00\x00\x00\x00"))
	}
	return makeWALFrame(walFullType, ve)
}

func walkStoreHelper(t *testing.T, files map[string][]byte, opts Options) ([]Record, []Warning, *StoreSummary) {
	t.Helper()
	var recs []Record
	var warns []Warning
	opts.OnWarning = func(w Warning) { warns = append(warns, w) }
	sum, err := WalkStore(context.Background(), &memStore{files: files}, opts, func(r Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore: %v", err)
	}
	return recs, warns, sum
}

func statusFor(t *testing.T, recs []Record, file, key string, seq uint64) LivenessStatus {
	t.Helper()
	for _, r := range recs {
		if r.File == file && string(r.Key) == key && r.Sequence == seq {
			return r.Status
		}
	}
	t.Fatalf("record not found %s/%s@%d in %+v", file, key, seq, recs)
	return ""
}

func countStatus(recs []Record, st LivenessStatus) int {
	n := 0
	for _, r := range recs {
		if r.Status == st {
			n++
		}
	}
	return n
}

func TestPutDelPutDelAndPutDelPutChains(t *testing.T) {
	wal := makeWALFrame(walFullType, makeWriteBatch(100, []wbOp{
		{recType: RecordTypeValue, key: []byte("k"), val: []byte("v1")},
		{recType: RecordTypeDeletion, key: []byte("k")},
		{recType: RecordTypeValue, key: []byte("k"), val: []byte("v2")},
		{recType: RecordTypeDeletion, key: []byte("k")},
	}))
	recs, _, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 103, nil),
		"000010.log":      wal,
	}, Options{})
	for seq := uint64(100); seq <= 103; seq++ {
		if st := statusFor(t, recs, "000010.log", "k", seq); st != StatusDeleted {
			t.Fatalf("Put/Del/Put/Del seq=%d: want Deleted, got %s", seq, st)
		}
	}
	if countStatus(recs, StatusLive) != 0 {
		t.Fatalf("no record may be Live after final Delete")
	}

	wal2 := makeWALFrame(walFullType, makeWriteBatch(100, []wbOp{
		{recType: RecordTypeValue, key: []byte("k"), val: []byte("v1")},
		{recType: RecordTypeDeletion, key: []byte("k")},
		{recType: RecordTypeValue, key: []byte("k"), val: []byte("v2")},
	}))
	recs2, _, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 102, nil),
		"000010.log":      wal2,
	}, Options{})
	want := []LivenessStatus{StatusSuperseded, StatusDeleted, StatusLive}
	for i, seq := range []uint64{100, 101, 102} {
		if got := statusFor(t, recs2, "000010.log", "k", seq); got != want[i] {
			t.Fatalf("Put/Del/Put seq=%d: want %s got %s", seq, want[i], got)
		}
	}
}

func TestDuplicateSeqAcrossWALAndL0AndSameBlockUniqueWinner(t *testing.T) {
	sst := buildSSTable([][]sstEntry{{
		{userKey: []byte("dup"), seq: 50, recType: RecordTypeValue, val: []byte("from_l0")},
		{userKey: []byte("tie"), seq: 60, recType: RecordTypeValue, val: []byte("val_l0")},
		{userKey: []byte("same_blk"), seq: 7, recType: RecordTypeValue, val: []byte("A")},
		{userKey: []byte("same_blk"), seq: 7, recType: RecordTypeValue, val: []byte("B")},
	}}, sstCompressionSnappy)
	wal := makeWALFrame(walFullType, makeWriteBatch(50, []wbOp{
		{recType: RecordTypeValue, key: []byte("dup"), val: []byte("from_wal")},
	}))
	wal = append(wal, makeWALFrame(walFullType, makeWriteBatch(60, []wbOp{
		{recType: RecordTypeDeletion, key: []byte("tie")},
	}))...)
	recs, _, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 60, [][2]uint64{{0, 5}}),
		"000005.ldb":      sst,
		"000010.log":      wal,
	}, Options{})
	if st := statusFor(t, recs, "000010.log", "dup", 50); st != StatusLive {
		t.Fatalf("WAL dup want Live got %s", st)
	}
	if st := statusFor(t, recs, "000005.ldb", "dup", 50); st != StatusSuperseded {
		t.Fatalf("L0 dup want Superseded got %s", st)
	}
	if st := statusFor(t, recs, "000005.ldb", "tie", 60); st != StatusLive {
		t.Fatalf("same-seq Value must beat Deletion: got %s", st)
	}
	if st := statusFor(t, recs, "000010.log", "tie", 60); st != StatusDeleted {
		t.Fatalf("losing same-seq tombstone want Deleted got %s", st)
	}
	sameBlkLive := 0
	for _, r := range recs {
		if string(r.Key) == "same_blk" && r.Status == StatusLive {
			sameBlkLive++
		}
	}
	if sameBlkLive != 1 {
		t.Fatalf("crafted duplicate internal key in one SSTable block must yield exactly 1 Live record, got %d", sameBlkLive)
	}
}

func TestOrphanWALvsPrevLogNumberAndMissingActiveWAL(t *testing.T) {
	mk := func(seq uint64, k string) []byte {
		return makeWALFrame(walFullType, makeWriteBatch(seq, []wbOp{{recType: RecordTypeValue, key: []byte(k), val: []byte("v")}}))
	}
	recs, _, sum := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 9, 12, 40, nil),
		"000008.log":      mk(10, "k8"),
		"000009.log":      mk(20, "k9"),
		"000010.log":      mk(30, "k10"),
		"000011.log":      mk(40, "k11"),
	}, Options{})
	if sum.ActiveLogs != 3 || sum.OrphanFiles != 1 {
		t.Fatalf("want 3 active logs + 1 orphan, got %+v", sum)
	}
	if st := statusFor(t, recs, "000008.log", "k8", 10); st != StatusOrphaned {
		t.Fatalf("log 8 < LogNumber and != PrevLog must be Orphaned, got %s", st)
	}

	// Missing active WAL (000010.log absent) must emit MANIFEST_MISSING_ACTIVE_WAL and degrade apparent Live to Indeterminate.
	sst := buildSSTable([][]sstEntry{{
		{userKey: []byte("k"), seq: 1, recType: RecordTypeValue, val: []byte("v")},
	}}, sstCompressionNone)
	recsMissingWAL, warns, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 1, [][2]uint64{{1, 5}}),
		"000005.ldb":      sst,
	}, Options{})
	if st := statusFor(t, recsMissingWAL, "000005.ldb", "k", 1); st != StatusIndeterminate {
		t.Fatalf("missing active WAL must degrade apparent Live to Indeterminate, got %s", st)
	}
	sawMissingWAL := false
	for _, w := range warns {
		if w.Code == "MANIFEST_MISSING_ACTIVE_WAL" {
			sawMissingWAL = true
		}
	}
	if !sawMissingWAL {
		t.Fatalf("expected MANIFEST_MISSING_ACTIVE_WAL warning, got %+v", warns)
	}

	// Missing non-zero PrevLogNumber (000009.log absent while 000010.log present) must also degrade apparent Live.
	recsMissingPrev, warnsPrev, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 9, 11, 1, [][2]uint64{{1, 5}}),
		"000005.ldb":      sst,
		"000010.log":      nil,
	}, Options{})
	if st := statusFor(t, recsMissingPrev, "000005.ldb", "k", 1); st != StatusIndeterminate || len(warnsPrev) == 0 {
		t.Fatalf("missing PrevLogNumber WAL must degrade apparent Live; recs=%+v warns=%+v", recsMissingPrev, warnsPrev)
	}
	// Missing primary LogNumber (000010.log absent) must still be caught even when a higher-numbered 000012.log exists.
	recsMissingPrimary, warnsPrimary, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 13, 1, [][2]uint64{{1, 5}}),
		"000005.ldb":      sst,
		"000012.log":      nil,
	}, Options{})
	if st := statusFor(t, recsMissingPrimary, "000005.ldb", "k", 1); st != StatusIndeterminate || len(warnsPrimary) == 0 {
		t.Fatalf("missing primary LogNumber WAL masked by higher WAL: st=%s warns=%+v", st, warnsPrimary)
	}
}

func TestIncompleteStoreBlocksFalseLiveWhilePreservingObservedDeleted(t *testing.T) {
	// When an active store is incomplete (e.g. MaxFiles truncation or damaged newer WAL):
	// 1. Apparent Live winners degrade to Indeterminate (zero false Live assertions);
	// 2. Physically observed Deletion tombstones and values shadowed by observed tombstones
	//    retain StatusDeleted so `-state Deleted` recovers deleted evidence from partial images.
	wal10 := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{
		{recType: RecordTypeValue, key: []byte("k_del"), val: []byte("deleted_val")},
		{recType: RecordTypeDeletion, key: []byte("k_del")},
		{recType: RecordTypeValue, key: []byte("k_sup"), val: []byte("v1")},
		{recType: RecordTypeValue, key: []byte("k_sup"), val: []byte("v2_apparent_winner")},
	}))
	wal11 := makeWALFrame(walFullType, makeWriteBatch(10, []wbOp{
		{recType: RecordTypeValue, key: []byte("k_other"), val: []byte("truncated")},
	}))
	recs, warns, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 12, 10, nil),
		"000010.log":      wal10,
		"000011.log":      wal11,
	}, Options{MaxFiles: 3})
	sawCap := false
	for _, w := range warns {
		if w.Code == "STORE_MAX_FILES_EXCEEDED" {
			sawCap = true
		}
	}
	if !sawCap {
		t.Fatalf("expected STORE_MAX_FILES_EXCEEDED")
	}
	if countStatus(recs, StatusLive) != 0 {
		t.Fatalf("incomplete store must never emit false StatusLive: %+v", recs)
	}
	if st := statusFor(t, recs, "000010.log", "k_sup", 4); st != StatusIndeterminate {
		t.Fatalf("apparent Value winner must degrade to Indeterminate, got %s", st)
	}
	if st := statusFor(t, recs, "000010.log", "k_sup", 3); st != StatusSuperseded {
		t.Fatalf("observed superseded record must remain Superseded, got %s", st)
	}
	if st := statusFor(t, recs, "000010.log", "k_del", 1); st != StatusDeleted {
		t.Fatalf("value shadowed by observed tombstone must remain Deleted for -state Deleted recovery, got %s", st)
	}
	if st := statusFor(t, recs, "000010.log", "k_del", 2); st != StatusDeleted {
		t.Fatalf("observed Deletion tombstone must remain Deleted, got %s", st)
	}
}

func TestEmptyOrZeroedManifestMarksIndeterminate(t *testing.T) {
	sst := buildSSTable([][]sstEntry{{
		{userKey: []byte("k"), seq: 1, recType: RecordTypeValue, val: []byte("v")},
	}}, sstCompressionNone)
	for name, man := range map[string][]byte{
		"zero-length":   {},
		"all-zero-4KiB": make([]byte, 4096),
	} {
		recs, warns, sum := walkStoreHelper(t, map[string][]byte{
			"CURRENT":         []byte("MANIFEST-000001\n"),
			"MANIFEST-000001": man,
			"000005.ldb":      sst,
		}, Options{})
		if !sum.ManifestIndeterminate || len(warns) == 0 {
			t.Fatalf("%s MANIFEST must be ManifestIndeterminate=true with warning; sum=%+v warns=%+v", name, sum, warns)
		}
		if st := statusFor(t, recs, "000005.ldb", "k", 1); st != StatusIndeterminate {
			t.Fatalf("%s MANIFEST must mark table Indeterminate (never Orphaned), got %s", name, st)
		}
	}
}

func TestSSTableMidBlockRestartResync(t *testing.T) {
	// Restart group 0 at offset 0: alpha_0 (valid), followed by a corrupt entry whose
	// nonShared varint claims 5000 bytes (> entriesEnd).
	// Restart group 1: omega_restart2 (100% valid independent restart point).
	// Parser MUST resync to restart[1] and recover both alpha_0 and omega_restart2.
	var blk []byte
	appendEntry := func(key string, seq uint64, val string) {
		ikey := make([]byte, len(key)+8)
		copy(ikey, key)
		binary.LittleEndian.PutUint64(ikey[len(key):], (seq<<8)|uint64(RecordTypeValue))
		blk = appendVarint(blk, 0)
		blk = appendVarint(blk, uint64(len(ikey)))
		blk = appendVarint(blk, uint64(len(val)))
		blk = append(blk, ikey...)
		blk = append(blk, val...)
	}
	r0 := uint32(0)
	appendEntry("alpha_0", 1, "v0")
	// Corrupt second entry in group 0: shared=0, nonShared=5000 (exceeds entriesEnd), valLen=1
	blk = appendVarint(blk, 0)
	blk = appendVarint(blk, 5000)
	blk = appendVarint(blk, 1)
	blk = append(blk, 'x')

	r1 := uint32(len(blk))
	appendEntry("omega_restart2", 2, "v2")

	var tail [12]byte
	binary.LittleEndian.PutUint32(tail[0:4], r0)
	binary.LittleEndian.PutUint32(tail[4:8], r1)
	binary.LittleEndian.PutUint32(tail[8:12], 2) // 2 restarts
	blk = append(blk, tail[:]...)

	var rawSST []byte
	var dataH, metaH, idxH blockHandle
	rawSST, dataH = appendFramedBlock(rawSST, blk, sstCompressionNone)
	rawSST, metaH = appendFramedBlock(rawSST, buildDataBlock(nil), sstCompressionNone)

	var hBytes []byte
	hBytes = appendVarint(hBytes, dataH.offset)
	hBytes = appendVarint(hBytes, dataH.size)
	var idxRaw []byte
	idxRaw = appendVarint(idxRaw, 0)
	idxRaw = appendVarint(idxRaw, 1)
	idxRaw = appendVarint(idxRaw, uint64(len(hBytes)))
	idxRaw = append(idxRaw, 'z')
	idxRaw = append(idxRaw, hBytes...)
	idxRaw = append(idxRaw, 0, 0, 0, 0, 1, 0, 0, 0)
	rawSST, idxH = appendFramedBlock(rawSST, idxRaw, sstCompressionNone)

	var footer [sstFooterSize]byte
	var fh []byte
	fh = appendVarint(fh, metaH.offset)
	fh = appendVarint(fh, metaH.size)
	fh = appendVarint(fh, idxH.offset)
	fh = appendVarint(fh, idxH.size)
	copy(footer[:], fh)
	binary.LittleEndian.PutUint64(footer[40:48], sstTableMagic)
	rawSST = append(rawSST, footer[:]...)

	var keys []string
	if err := ParseSSTable(context.Background(), &memFile{data: rawSST}, int64(len(rawSST)), "000001.ldb", Options{}, func(r Record) error {
		keys = append(keys, string(r.Key))
		return nil
	}); err != nil {
		t.Fatalf("ParseSSTable: %v", err)
	}
	if len(keys) != 2 || keys[0] != "alpha_0" || keys[1] != "omega_restart2" {
		t.Fatalf("expected restart resync to recover [alpha_0 omega_restart2], got %v", keys)
	}
}

func TestWALTruncatedFirstFrameRecoveryAndMidFileReset(t *testing.T) {
	// 1. Crash-tail truncated walFirstType claiming 20,000 bytes but holding 2 complete KV ops on disk.
	wb := makeWriteBatch(50, []wbOp{
		{recType: RecordTypeValue, key: []byte("salvaged_1"), val: []byte("v1")},
		{recType: RecordTypeValue, key: []byte("salvaged_2"), val: []byte("v2")},
	})
	frame := makeWALFrame(walFirstType, wb)
	binary.LittleEndian.PutUint16(frame[4:6], 20000) // inflated claimed length simulating crash truncation

	var recs []Record
	if err := ParseWAL(context.Background(), &memFile{data: frame}, int64(len(frame)), "000001.log", Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("ParseWAL: %v", err)
	}
	if len(recs) != 2 || recs[0].CRCValid || recs[1].CRCValid {
		t.Fatalf("expected 2 salvaged CRCValid=false records from truncated walFirstType, got %+v", recs)
	}

	// 2. Truncated Middle frame in block 0 MUST flush & resetFrag() so an orphan Last frame in block 1 is never ghost-concatenated.
	f1 := makeWALFrame(walFirstType, wb[:16])
	fMid := makeWALFrame(walMiddleType, wb[16:])
	binary.LittleEndian.PutUint16(fMid[4:6], 40000) // exceeds 32768-byte block0 remaining space
	block0 := append(f1, fMid...)
	if len(block0) < walBlockSize {
		block0 = append(block0, make([]byte, walBlockSize-len(block0))...)
	}
	block1 := makeWALFrame(walLastType, []byte("ORPHAN_GARBAGE"))
	twoBlocks := append(block0, block1...)

	var warns []Warning
	recs = nil
	if err := ParseWAL(context.Background(), &memFile{data: twoBlocks}, int64(len(twoBlocks)), "000002.log", Options{
		OnWarning: func(w Warning) { warns = append(warns, w) },
	}, func(r Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("ParseWAL 2-block: %v", err)
	}
	sawOrphan := false
	for _, w := range warns {
		if w.Code == "WAL_ORPHAN_FRAGMENT" {
			sawOrphan = true
		}
	}
	if !sawOrphan {
		t.Fatalf("expected orphan Last in block 1 to hit WAL_ORPHAN_FRAGMENT after resetFrag(), got %+v", warns)
	}
}

func TestScanFileMagicCollisionInWALDoesNotHideRecords(t *testing.T) {
	var magic [8]byte
	binary.LittleEndian.PutUint64(magic[:], sstTableMagic)
	val := append(bytes.Repeat([]byte("Z"), 64), magic[:]...)
	wal := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{
		{recType: RecordTypeValue, key: []byte("evidence"), val: []byte("secret")},
		{recType: RecordTypeValue, key: []byte("tail_magic"), val: val},
	}))
	var recs []Record
	if err := ScanFile(context.Background(), &memFile{data: wal}, int64(len(wal)), "000003.log", Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	if len(recs) != 2 || string(recs[0].Key) != "evidence" {
		t.Fatalf("ScanFile lost WAL records due to 8-byte tail magic collision: got %+v", recs)
	}
}

func TestEmptyValueVsNilDeletionAndHostilePayloads(t *testing.T) {
	wal := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{
		{recType: RecordTypeValue, key: []byte(""), val: []byte("")},
		{recType: RecordTypeValue, key: []byte("e"), val: []byte("")},
		{recType: RecordTypeDeletion, key: []byte("d")},
		{recType: RecordTypeDeletion, key: []byte("")},
	}))
	var recs []Record
	if err := ParseWAL(context.Background(), &memFile{data: wal}, int64(len(wal)), "000001.log", Options{}, func(r Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 4 || recs[0].Value == nil || recs[1].Value == nil || recs[2].Value != nil || recs[3].Value != nil {
		t.Fatalf("WAL empty-vs-nil mismatch: %#v", recs)
	}

	// Hostile varints, sequence wraparound, and random byte mutations must never panic.
	sst := buildSSTable([][]sstEntry{
		{{userKey: []byte("a"), seq: 1, recType: RecordTypeValue, val: []byte("1")}, {userKey: []byte("b"), seq: 2, recType: RecordTypeDeletion}},
		{{userKey: []byte("c"), seq: 3, recType: RecordTypeValue, val: bytes.Repeat([]byte("x"), 300)}},
	}, sstCompressionSnappy)
	man := manifestEdit(10, 9, 11, 5, [][2]uint64{{0, 5}})
	rng := rand.New(rand.NewSource(1337))
	for i := 0; i < 1500; i++ {
		for _, src := range [][]byte{sst, wal, man} {
			d := append([]byte(nil), src...)
			for j := 0; j < 1+rng.Intn(6); j++ {
				d[rng.Intn(len(d))] = byte(rng.Intn(256))
			}
			if rng.Intn(4) == 0 {
				d = d[:rng.Intn(len(d))]
			}
			opts := Options{SkipChecksums: rng.Intn(2) == 0}
			_ = ScanFile(context.Background(), &memFile{data: d}, int64(len(d)), "000005.ldb", opts, func(Record) error { return nil })
			_ = ScanFile(context.Background(), &memFile{data: d}, int64(len(d)), "carved.bin", opts, func(Record) error { return nil })
			_, _ = ParseManifest(context.Background(), &memFile{data: d}, int64(len(d)), "MANIFEST-1", opts)
		}
	}
}

type trickleReaderAt struct{ data []byte }

func (t *trickleReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(t.data)) {
		return 0, io.EOF
	}
	if len(p) > 3 {
		p = p[:3]
	}
	return copy(p, t.data[off:]), nil
}

func TestSeekReaderAtConcurrencyTrickleAndCURRENTVariants(t *testing.T) {
	data := make([]byte, 256<<10)
	rand.New(rand.NewSource(7)).Read(data)
	ra := NewSeekReaderAt(struct{ io.ReadSeeker }{bytes.NewReader(data)})
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed))
			buf := make([]byte, 2048)
			for i := 0; i < 150; i++ {
				off := rng.Int63n(int64(len(data)))
				n := 1 + rng.Intn(len(buf))
				got, err := ra.ReadAt(buf[:n], off)
				want := len(data) - int(off)
				if want > n {
					want = n
				}
				if got != want || !bytes.Equal(buf[:got], data[off:off+int64(got)]) {
					errCh <- errors.New("content mismatch")
					return
				}
				if got < n && !errors.Is(err, io.EOF) {
					errCh <- errors.New("short read must return io.EOF")
					return
				}
			}
		}(int64(g))
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	sst := buildSSTable([][]sstEntry{{{userKey: []byte("k"), seq: 1, recType: RecordTypeValue, val: bytes.Repeat([]byte("v"), 5000)}}}, sstCompressionSnappy)
	var n int
	if err := ParseSSTable(context.Background(), &trickleReaderAt{data: sst}, int64(len(sst)), "1.ldb", Options{ReadAheadBytes: 1}, func(Record) error {
		n++
		return nil
	}); err != nil || n != 1 {
		t.Fatalf("trickle ReaderAt: n=%d err=%v", n, err)
	}

	// Hostile handle integer overflows & CURRENT variants
	wal := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{{recType: RecordTypeValue, key: []byte("k"), val: []byte("v")}}))
	for cur, wantIndet := range map[string]bool{
		"MANIFEST-000001":                    false,
		"MANIFEST-000001\r\n":                false,
		"\nMANIFEST-000001\n\n":              false,
		"MANIFEST-000001 \n":                 true,
		"../MANIFEST-000001\n":               true,
		"MANIFEST-000001\nX\n":               true,
		"MANIFEST-\n":                        true,
		"MANIFEST-000002\n":                  true,
		"MANIFEST-99999999999999999999999\n": true,
	} {
		_, _, sum := walkStoreHelper(t, map[string][]byte{
			"CURRENT":         []byte(cur),
			"MANIFEST-000001": manifestEdit(10, 0, 11, 1, nil),
			"000010.log":      wal,
		}, Options{})
		if sum.ManifestIndeterminate != wantIndet {
			t.Fatalf("CURRENT %q: indeterminate=%v want %v", cur, sum.ManifestIndeterminate, wantIndet)
		}
	}

	// Overflowing 10-byte varint must fail cleanly.
	over := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02}
	if _, _, ok := readUvarintBounded(over, 0, len(over)); ok {
		t.Fatalf("overflowing 10-byte varint must fail")
	}
}

type growingWALStore struct {
	mu    sync.Mutex
	opens int
	pass1 []byte
	pass2 []byte
	files map[string][]byte
}

func (g *growingWALStore) ListFiles() ([]FileEntry, error) {
	out := make([]FileEntry, 0, len(g.files)+1)
	for k, v := range g.files {
		out = append(out, FileEntry{Name: k, Size: int64(len(v))})
	}
	out = append(out, FileEntry{Name: "000010.log", Size: int64(len(g.pass1))})
	return out, nil
}

func (g *growingWALStore) Open(name string) (FileHandle, int64, error) {
	if name == "000010.log" {
		g.mu.Lock()
		g.opens++
		cur := g.pass1
		if g.opens >= 2 {
			cur = g.pass2
		}
		g.mu.Unlock()
		return &memFile{data: cur}, int64(len(cur)), nil
	}
	d, ok := g.files[name]
	if !ok {
		return nil, 0, errors.New("not found")
	}
	return &memFile{data: d}, int64(len(d)), nil
}

type shortReadEIOFile struct {
	data []byte
}

func (s *shortReadEIOFile) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := copy(p, s.data[off:])
	return n, errors.New("bad disk sector EIO")
}

func (s *shortReadEIOFile) Close() error { return nil }

func TestEmptySSTableLiveWALGrowthMisnamedWALAndSkipOrphansIndeterminate(t *testing.T) {
	// 1. Canonical empty 0-entry SSTable (8-byte index block [0,0,0,0, 1,0,0,0]) must not emit false warnings.
	emptySST := buildSSTable(nil, sstCompressionNone)
	wal := makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{{recType: RecordTypeValue, key: []byte("live_k"), val: []byte("v1")}}))
	recs, warns, _ := walkStoreHelper(t, map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": manifestEdit(10, 0, 11, 1, [][2]uint64{{0, 4}}),
		"000004.ldb":      emptySST,
		"000010.log":      wal,
	}, Options{})
	if len(warns) != 0 || statusFor(t, recs, "000010.log", "live_k", 1) != StatusLive {
		t.Fatalf("empty active SSTable poisoned liveness: warns=%+v recs=%+v", warns, recs)
	}

	// 2. Live WAL growth between Pass 1 and Pass 2 stays locked to Pass-1 snapshot size.
	p1 := makeWALFrame(walFullType, makeWriteBatch(5, []wbOp{{recType: RecordTypeValue, key: []byte("hot"), val: []byte("v1")}}))
	p2 := append(append([]byte(nil), p1...), makeWALFrame(walFullType, makeWriteBatch(6, []wbOp{{recType: RecordTypeValue, key: []byte("hot"), val: []byte("v2")}}))...)
	gs := &growingWALStore{
		pass1: p1,
		pass2: p2,
		files: map[string][]byte{
			"CURRENT":         []byte("MANIFEST-000001\n"),
			"MANIFEST-000001": manifestEdit(10, 0, 11, 5, nil),
		},
	}
	var hotRecs []Record
	if _, err := WalkStore(context.Background(), gs, Options{}, func(r Record) error {
		hotRecs = append(hotRecs, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(hotRecs) != 1 || hotRecs[0].Sequence != 5 || hotRecs[0].Status != StatusLive {
		t.Fatalf("expected consistent Pass-1 snapshot record, got %+v", hotRecs)
	}

	// 3. Valid WAL fragment misnamed .ldb is recovered via ScanFile content check.
	var misnamedRecs []Record
	var misnamedWarns []Warning
	if err := ScanFile(context.Background(), &memFile{data: wal}, int64(len(wal)), "000010.ldb", Options{
		OnWarning: func(w Warning) { misnamedWarns = append(misnamedWarns, w) },
	}, func(r Record) error {
		misnamedRecs = append(misnamedRecs, r)
		return nil
	}); err != nil || len(misnamedRecs) != 1 || len(misnamedWarns) == 0 {
		t.Fatalf("misnamed WAL .ldb recovery failed: err=%v recs=%+v warns=%+v", err, misnamedRecs, misnamedWarns)
	}

	// 4. ManifestIndeterminate with SkipOrphans=true still scans data files as Indeterminate.
	indetRecs, _, indetSum := walkStoreHelper(t, map[string][]byte{
		"000010.log": wal,
	}, Options{SkipOrphans: true})
	if len(indetRecs) != 1 || indetRecs[0].Status != StatusIndeterminate || indetSum.OrphanFiles != 0 {
		t.Fatalf("SkipOrphans must not drop files when MANIFEST is indeterminate: recs=%+v sum=%+v", indetRecs, indetSum)
	}

	// 5. Partial block read returning EIO emits WAL_READ_ERROR while salvaging prefix frames.
	var eioWarns []Warning
	var eioRecs []Record
	if err := ParseWAL(context.Background(), &shortReadEIOFile{data: wal}, int64(len(wal)+512), "000010.log", Options{
		OnWarning: func(w Warning) { eioWarns = append(eioWarns, w) },
	}, func(r Record) error {
		eioRecs = append(eioRecs, r)
		return nil
	}); err != nil || len(eioRecs) != 1 || len(eioWarns) == 0 {
		t.Fatalf("partial block EIO failed: err=%v recs=%+v warns=%+v", err, eioRecs, eioWarns)
	}
}
