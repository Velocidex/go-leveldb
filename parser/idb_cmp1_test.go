package parser

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/golang/snappy"
)

func encodeUTF16BE(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		out = append(out, 0x00, s[i])
	}
	return out
}

func makeIDBStringKeyBody(s string) []byte {
	u16 := encodeUTF16BE(s)
	out := []byte{idbKeyStringType}
	out = appendVarint(out, uint64(len(u16)/2))
	return append(out, u16...)
}

func makeIDBNumberKeyBody(v float64) []byte {
	var out [9]byte
	out[0] = idbKeyNumberType
	binary.LittleEndian.PutUint64(out[1:], math.Float64bits(v))
	return out[:]
}

func makeIDBDateKeyBody(ms float64) []byte {
	var out [9]byte
	out[0] = idbKeyDateType
	binary.LittleEndian.PutUint64(out[1:], math.Float64bits(ms))
	return out[:]
}

func makeIDBKey(dbID, osID, idxID int64, body []byte) []byte {
	p := encodeIDBKeyPrefix(idbKeyPrefix{
		databaseID:    dbID,
		objectStoreID: osID,
		indexID:       idxID,
	})
	return append(p, body...)
}

func TestIDBComparatorOrdering(t *testing.T) {
	strLongA := make([]byte, 128)
	for i := range strLongA {
		strLongA[i] = 'a'
	}

	ordered := [][]byte{
		makeIDBKey(0, 0, 0, []byte{0}), // GlobalMetadata SchemaVersion
		makeIDBKey(0, 0, 0, []byte{6}), // GlobalMetadata EarliestCompactionTime
		makeIDBKey(0, 0, 0, []byte{50, 'a'}),
		makeIDBKey(0, 0, 0, []byte{100, 1}),
		makeIDBKey(0, 0, 0, []byte{100, 2}),
		makeIDBKey(0, 0, 0, append([]byte{201, 1, 0, 'x'}, 1, 0, 'a')),
		makeIDBKey(0, 0, 0, append([]byte{201, 1, 0, 'x'}, 1, 0, 'b')),
		makeIDBKey(1, 0, 0, []byte{0}),              // DatabaseMetadata OriginName
		makeIDBKey(1, 0, 0, []byte{50, 1, 0}),       // ObjectStoreMetaData(1, Name)
		makeIDBKey(1, 0, 0, []byte{50, 1, 1}),       // ObjectStoreMetaData(1, KeyPath)
		makeIDBKey(1, 0, 0, []byte{100, 1, 30, 0}),  // IndexMetaData(1, 30, Name)
		makeIDBKey(1, 0, 0, []byte{200, 1, 0, 's'}), // ObjectStoreName "s"
		makeIDBKey(1, 1, 1, []byte{idbKeyMinKeyType}),
		makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(-100.0)),
		makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(-2.0)),
		makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(0.0)),
		makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(42.5)),
		makeIDBKey(1, 1, 1, makeIDBDateKeyBody(1700000000000)),
		makeIDBKey(1, 1, 1, makeIDBStringKeyBody(string(strLongA))),
		makeIDBKey(1, 1, 1, makeIDBStringKeyBody("z")),
		// WTF-16 lone surrogate 0xD800 sorts before BMP 0xE000 and 0xFFFD.
		makeIDBKey(1, 1, 1, []byte{idbKeyStringType, 1, 0xD8, 0x00}),
		makeIDBKey(1, 1, 1, []byte{idbKeyStringType, 1, 0xE0, 0x00}),
		makeIDBKey(1, 1, 1, []byte{idbKeyStringType, 1, 0xFF, 0xFD}),
		makeIDBKey(1, 1, 1, []byte{idbKeyBinaryType, 2, 0x01, 0x02}),
		makeIDBKey(1, 1, 1, append([]byte{idbKeyArrayType, 1}, makeIDBNumberKeyBody(1)...)),
		makeIDBKey(1, 1, 1, []byte{idbKeyNullType}),
		makeIDBKey(1, 1, 2, makeIDBStringKeyBody("k")),  // ExistsEntry
		makeIDBKey(1, 1, 3, makeIDBStringKeyBody("k")),  // BlobEntry
		makeIDBKey(1, 1, 30, makeIDBStringKeyBody("i")), // IndexData (userKey only)
		makeIDBKey(1, 1, 30, append(makeIDBStringKeyBody("i"), 2)),
		makeIDBKey(1, 1, 30, append(makeIDBStringKeyBody("i"), 9)),
		makeIDBKey(1, 1, 30, append(append(makeIDBStringKeyBody("i"), 9), makeIDBStringKeyBody("a")...)),
		makeIDBKey(1, 1, 30, append(append(makeIDBStringKeyBody("i"), 1), makeIDBStringKeyBody("b")...)),
		makeIDBKey(260, 1, 1, makeIDBNumberKeyBody(1)), // Multi-byte DatabaseID=260
	}

	for i := 0; i < len(ordered); i++ {
		if got := CompareIDBKeys(ordered[i], ordered[i]); got != 0 {
			t.Fatalf("key[%d] self-compare = %d", i, got)
		}
		for j := i + 1; j < len(ordered); j++ {
			if got := CompareIDBKeys(ordered[i], ordered[j]); got >= 0 {
				t.Fatalf("CompareIDBKeys(%d, %d) = %d, want < 0", i, j, got)
			}
			if got := CompareIDBKeys(ordered[j], ordered[i]); got <= 0 {
				t.Fatalf("CompareIDBKeys(%d, %d) = %d, want > 0", j, i, got)
			}
		}
	}
}

func TestIDBComparatorStrictWeakOrderTransitivity(t *testing.T) {
	negZero := makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(math.Copysign(0, -1)))
	posZero := makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(0.0))
	nonMinPrefix := append([]byte{0x20, 0x01, 0x00, 0x01, 0x01}, makeIDBNumberKeyBody(0.0)...)
	nonMinVarintFreeList := []byte{0x00, 0x00, 0x00, 0x00, 100, 0x85, 0x00}
	minVarintFreeList := []byte{0x00, 0x00, 0x00, 0x00, 100, 0x05}
	nanKey := makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(math.NaN()))

	pool := [][]byte{
		{},
		{0x00},
		{0x00, 0x01, 0x00, 0x00, 0x32}, // Truncated ObjectStoreMetaData
		{0x00, 0x01, 0x00, 0x00, 0x32, 0x01, 0x00},       // Valid db=1 meta
		{0x00, 0x01, 0x00, 0x00, 0x32, 0x01, 0x00, 0xff}, // Trailing garbage
		makeIDBKey(2, 1, 1, makeIDBStringKeyBody("ok")),  // Valid db=2 key
		negZero,
		posZero,
		nonMinPrefix,
		nonMinVarintFreeList,
		minVarintFreeList,
		nanKey,
	}

	if CompareIDBKeys(negZero, posZero) != 0 {
		t.Fatal("expected -0.0 == +0.0")
	}
	if CompareIDBKeys(posZero, nonMinPrefix) != 0 {
		t.Fatal("expected minimal and 2-byte non-minimal KeyPrefix to compare equal")
	}

	for i, a := range pool {
		ca := CanonicalizeIDBKey(a)
		if !bytes.Equal(CanonicalizeIDBKey(ca), ca) {
			t.Fatalf("canonical idempotence failed at %d (%x)", i, a)
		}
		for j, b := range pool {
			ab := CompareIDBKeys(a, b)
			ba := CompareIDBKeys(b, a)
			if ab != -ba {
				t.Fatalf("antisymmetry failed (%d,%d): %d vs %d", i, j, ab, ba)
			}
			cb := CanonicalizeIDBKey(b)
			if (ab == 0) != bytes.Equal(ca, cb) {
				t.Fatalf("canonical bijection failed (%d,%d): cmp=%d", i, j, ab)
			}
			for k, c := range pool {
				bc := CompareIDBKeys(b, c)
				ac := CompareIDBKeys(a, c)
				if ab < 0 && bc < 0 && ac >= 0 {
					t.Fatalf("transitivity (<) failed (%d,%d,%d)", i, j, k)
				}
				if ab == 0 && bc == 0 && ac != 0 {
					t.Fatalf("equivalence transitivity failed (%d,%d,%d)", i, j, k)
				}
			}
		}
	}
}

func TestIDBWalkStoreLivenessReconciliation(t *testing.T) {
	kNegZero := makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(math.Copysign(0, -1)))
	kPosZero := makeIDBKey(1, 1, 1, makeIDBNumberKeyBody(0.0))
	kWide := append([]byte{0x20, 0x01, 0x00, 0x01, 0x01}, makeIDBStringKeyBody("del")...)
	kThin := makeIDBKey(1, 1, 1, makeIDBStringKeyBody("del"))

	var ve []byte
	ve = appendVarint(ve, veTagComparator)
	ve = appendLenPrefixed(ve, []byte("idb_cmp1"))
	ve = appendVarint(ve, veTagLogNumber)
	ve = appendVarint(ve, 4)
	ve = appendVarint(ve, veTagNextFileNumber)
	ve = appendVarint(ve, 5)
	ve = appendVarint(ve, veTagLastSequence)
	ve = appendVarint(ve, 30)
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 1) // L1
	ve = appendVarint(ve, 2) // 000002.ldb
	ve = appendVarint(ve, 200)
	ve = appendLenPrefixed(ve, kNegZero)
	ve = appendLenPrefixed(ve, kWide)
	ve = appendVarint(ve, veTagNewFile)
	ve = appendVarint(ve, 0) // L0
	ve = appendVarint(ve, 3) // 000003.ldb
	ve = appendVarint(ve, 200)
	ve = appendLenPrefixed(ve, kThin)
	ve = appendLenPrefixed(ve, kThin)

	l1 := buildSSTable([][]sstEntry{{
		{userKey: kNegZero, seq: 10, recType: RecordTypeValue, val: []byte("old")},
		{userKey: kWide, seq: 11, recType: RecordTypeValue, val: []byte("gone")},
	}}, sstCompressionNone)
	l0 := buildSSTable([][]sstEntry{{
		{userKey: kThin, seq: 20, recType: RecordTypeDeletion},
	}}, sstCompressionNone)
	wal := makeWALFrame(walFullType, makeWriteBatch(25, []wbOp{
		{recType: RecordTypeValue, key: kPosZero, val: []byte("live")},
	}))

	store := &memStore{files: map[string][]byte{
		"CURRENT":         []byte("MANIFEST-000001\n"),
		"MANIFEST-000001": makeWALFrame(walFullType, ve),
		"000002.ldb":      l1,
		"000003.ldb":      l0,
		"000004.log":      wal,
	}}

	var liveCount, supCount, delValCount int
	sum, err := WalkStore(context.Background(), store, Options{}, func(r Record) error {
		switch {
		case r.Status == StatusLive:
			liveCount++
			if string(r.Value) != "live" {
				t.Fatalf("unexpected Live value %q", r.Value)
			}
		case r.Status == StatusSuperseded:
			supCount++
		case r.Status == StatusDeleted && r.Type == RecordTypeValue:
			delValCount++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkStore error: %v", err)
	}
	if sum.Comparator != "idb_cmp1" {
		t.Fatalf("Comparator = %q, want idb_cmp1", sum.Comparator)
	}
	if liveCount != 1 || supCount != 1 || delValCount != 1 {
		t.Fatalf("counts live=%d sup=%d delVal=%d, want 1/1/1", liveCount, supCount, delValCount)
	}
}

func makeBlinkV21Envelope(recordVer uint64, v8Body []byte, compress bool) []byte {
	var ssv []byte
	ssv = append(ssv, 0xFF, 0x15, 0xFE)
	var trHdr [12]byte // offset=0, size=0
	ssv = append(ssv, trHdr[:]...)
	ssv = append(ssv, 0xFF, 0x0F)
	ssv = append(ssv, v8Body...)

	var out []byte
	out = appendVarint(out, recordVer)
	if !compress {
		return append(out, ssv...)
	}
	out = append(out, 0xFF, 0x11, 0x02)
	return append(out, snappy.Encode(nil, ssv)...)
}

func TestDecodeIDBKeyAndValue(t *testing.T) {
	// 1. GlobalMetadata DatabaseName with multi-byte EncodeInt (db_id = 260).
	dbNameBody := []byte{idbDatabaseNameByte}
	dbNameBody = appendVarint(dbNameBody, 11)
	dbNameBody = append(dbNameBody, encodeUTF16BE("https_a.com")...)
	dbNameBody = appendVarint(dbNameBody, 5)
	dbNameBody = append(dbNameBody, encodeUTF16BE("vault")...)
	kDB := makeIDBKey(0, 0, 0, dbNameBody)
	kiDB, ok := DecodeIDBKey(kDB)
	if !ok || kiDB.Origin != "https_a.com" || kiDB.DatabaseName != "vault" {
		t.Fatalf("DecodeIDBKey(DatabaseName) = %+v, %v", kiDB, ok)
	}
	viDB := DecodeIDBValue(kiDB, []byte{0x04, 0x01})
	if viDB.Value != int64(260) {
		t.Fatalf("DatabaseName ID = %v, want 260", viDB.Value)
	}

	// 2. Modern Schema v5 ObjectStoreMetaData.Name (0x32) & Array IDBKeyPath.
	kMetaName := makeIDBKey(260, 0, 0, []byte{50, 2, 0})
	kiMeta, ok := DecodeIDBKey(kMetaName)
	if !ok || kiMeta.DatabaseID != 260 || kiMeta.ObjectStoreID != 2 || kiMeta.SubType != "ObjectStoreMetaData.Name" {
		t.Fatalf("DecodeIDBKey(ObjectStoreMetaData.Name) = %+v, %v", kiMeta, ok)
	}
	if got := DecodeIDBValue(kiMeta, encodeUTF16BE("accounts")).Value; got != "accounts" {
		t.Fatalf("ObjectStoreMetaData.Name = %v, want accounts", got)
	}

	kKeyPath := makeIDBKey(260, 0, 0, []byte{50, 2, 1})
	kiKP, _ := DecodeIDBKey(kKeyPath)
	kpRaw := []byte{0x00, 0x00, 0x02, 0x02}
	kpRaw = append(kpRaw, 0x02)
	kpRaw = append(kpRaw, encodeUTF16BE("ns")...)
	kpRaw = append(kpRaw, 0x02)
	kpRaw = append(kpRaw, encodeUTF16BE("id")...)
	gotKP := DecodeIDBValue(kiKP, kpRaw).Value
	if !reflect.DeepEqual(gotKP, []string{"ns", "id"}) {
		t.Fatalf("KeyPath array = %#v", gotKP)
	}

	// 3. ExistsEntry (EncodeInt 0x04,0x01=260) vs ObjectStoreData (VarInt 0x84,0x02).
	kiEx, _ := DecodeIDBKey(makeIDBKey(1, 1, 2, makeIDBStringKeyBody("pk1")))
	viEx := DecodeIDBValue(kiEx, []byte{0x04, 0x01})
	if !viEx.HasVersion || viEx.RecordVersion != 260 {
		t.Fatalf("ExistsEntry version = %+v, want 260", viEx)
	}

	// 4. Snappy Blink v21 + V8 v15 object with cycle, holey array, view & CryptoKey.
	var v8 []byte
	v8 = append(v8, 'o')
	v8 = append(v8, '"', 1, 'k', 'I', 83)
	v8 = append(v8, '"', 4, 's', 'e', 'l', 'f', '^', 0)
	v8 = append(v8, '"', 3, 'a', 'r', 'r', 'A', 2, 'T', '-')
	v8 = append(v8, '"', 3, 't', 'a', 'g', '"', 1, 'x', '$', 1, 2)
	v8 = append(v8, '"', 4, 'v', 'i', 'e', 'w', 'B', 2, 0xCA, 0xFE, 'V', 'B', 0, 2, 0)
	v8 = append(v8, '"', 4, 'v', 'r', 'e', 'f', '^', 3)
	v8 = append(v8, '"', 3, 'n', 'a', 'n', 'N')
	var nanBuf [8]byte
	binary.LittleEndian.PutUint64(nanBuf[:], math.Float64bits(math.NaN()))
	v8 = append(v8, nanBuf[:]...)
	v8 = append(v8, '"', 3, 'k', 'e', 'y', '\\', 'K', 1, 1, 32, 3, 4, 1, 2, 3, 4)
	v8 = append(v8, '{', 7)

	kiData, _ := DecodeIDBKey(makeIDBKey(1, 1, 1, makeIDBStringKeyBody("pk1")))
	viData := DecodeIDBValue(kiData, makeBlinkV21Envelope(260, v8, true))
	if viData.RecordVersion != 260 || viData.WrapperMode != "snappy_ssv" {
		t.Fatalf("ObjectStoreData meta = %+v", viData)
	}
	m, ok := viData.Value.(map[string]any)
	if !ok || m["k"] != int64(-42) || m["nan"] != "NaN" {
		t.Fatalf("decoded map = %#v", viData.Value)
	}
	if !reflect.DeepEqual(m["self"], map[string]any{"$ref": uint64(0)}) {
		t.Fatalf("self cycle = %#v", m["self"])
	}
	if !reflect.DeepEqual(m["vref"], map[string]any{"$ref": uint64(3)}) {
		t.Fatalf("dual-ref ArrayBufferView vref = %#v", m["vref"])
	}
	ck, ok := m["key"].(map[string]any)
	if !ok || ck["_host"] != "CryptoKey" || ck["extractable"] != true {
		t.Fatalf("CryptoKey summary = %#v", m["key"])
	}

	// 5. Oversize (> 4 MiB) Snappy and uncompressed SSV payloads rejected pre-decode.
	bigZeros := make([]byte, idbMaxDecompressedSSVBytes+1024)
	var bomb []byte
	bomb = appendVarint(bomb, 1)
	bomb = append(bomb, 0xFF, 0x11, 0x02)
	bomb = append(bomb, snappy.Encode(nil, bigZeros)...)
	if viBomb := DecodeIDBValue(kiData, bomb); viBomb.WrapperMode != "snappy_oversize_or_corrupt" {
		t.Fatalf("oversize Snappy WrapperMode = %q", viBomb.WrapperMode)
	}
	rawOversize := append([]byte{0x01, 0xFF, 0x15, 0xFF, 0x0F}, bigZeros...)
	if viRaw := DecodeIDBValue(kiData, rawOversize); viRaw.WrapperMode != "ssv_oversize" {
		t.Fatalf("oversize raw SSV WrapperMode = %q", viRaw.WrapperMode)
	}

	// 6. Blob-wrapped FF 11 01 envelope.
	var wrapped []byte
	wrapped = appendVarint(wrapped, 9)
	wrapped = append(wrapped, 0xFF, 0x11, 0x01)
	wrapped = appendVarint(wrapped, 65536)
	wrapped = appendVarint(wrapped, 0)
	if viWrap := DecodeIDBValue(kiData, wrapped); viWrap.WrapperMode != "blob_wrapped" {
		t.Fatalf("blob_wrapped WrapperMode = %q", viWrap.WrapperMode)
	}

	// 7. Blink v21 trailer offset uint64 wraparound (trOff=MaxUint64, trSize=1).
	overflow := []byte{
		0x01, 0xFF, 0x15, 0xFE,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0x00, 0x00, 0x00, 0x01, 0x00,
	}
	if viOverflow := DecodeIDBValue(kiData, overflow); viOverflow == nil || viOverflow.WrapperMode != "raw_ssv" {
		t.Fatalf("trailer overflow WrapperMode = %+v", viOverflow)
	}

	// 8. V8 boxed primitives ('y' TrueObject, 'x' FalseObject, 'z' BigIntObject).
	var v8Box []byte
	v8Box = append(v8Box, 'o')
	v8Box = append(v8Box, '"', 1, 't', 'y')
	v8Box = append(v8Box, '"', 1, 'f', 'x')
	v8Box = append(v8Box, '"', 1, 'b', 'z', 0x10, 5, 0, 0, 0, 0, 0, 0, 0)
	v8Box = append(v8Box, '"', 4, 'b', 'r', 'e', 'f', '^', 3)
	v8Box = append(v8Box, '{', 4)
	viBox := DecodeIDBValue(kiData, makeBlinkV21Envelope(1, v8Box, false))
	mBox, ok := viBox.Value.(map[string]any)
	if !ok || mBox["t"] != true || mBox["f"] != false || mBox["b"] != "5" || mBox["bref"] != "5" {
		t.Fatalf("boxed primitives = %#v", viBox.Value)
	}

	// 9. Nested IndexData array pre-allocation bomb guard (65 levels).
	const idxBombSize = 64 << 10
	idxBomb := []byte{0x01}
	for i := 0; i < 65; i++ {
		idxBomb = append(idxBomb, idbKeyArrayType)
		idxBomb = appendVarint(idxBomb, uint64(idxBombSize-len(idxBomb)-3))
	}
	idxBomb = append(idxBomb, make([]byte, idxBombSize-len(idxBomb))...)
	kiIdx, _ := DecodeIDBKey(makeIDBKey(1, 1, 30, makeIDBStringKeyBody("idx")))
	if viIdx := DecodeIDBValue(kiIdx, idxBomb); viIdx == nil || viIdx.WrapperMode != "index" || viIdx.Value != nil {
		t.Fatalf("IndexData array bomb = %+v", viIdx)
	}
}

func TestIDBBlobEntryChromeFileGoldenHex(t *testing.T) {
	// Real Chromium BlobEntry (index_id=3) File record (kind=0x01):
	// kind=0x01 (File), blob_number=270 (0x8e 0x02), mime="text/csv" (len=8 UTF-16BE),
	// size=1024 (0x80 0x08), filename="a.csv" (len=5 UTF-16BE),
	// last_modified=13076241832000000 us Windows epoch (2015-05-16T09:23:52Z).
	const goldenHex = "018e02080074006500780074002f0063007300768008050061002e00630073007680c0aeebdc989d17"
	raw, err := hex.DecodeString(goldenHex)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	ki, ok := DecodeIDBKey(makeIDBKey(1, 1, 3, makeIDBStringKeyBody("pk1")))
	if !ok {
		t.Fatal("DecodeIDBKey failed")
	}
	vi := DecodeIDBValue(ki, raw)
	if vi == nil || vi.WrapperMode != "blob_entry" || len(vi.ExternalBlobs) != 1 {
		t.Fatalf("DecodeIDBValue(BlobEntry) = %+v", vi)
	}
	got := vi.ExternalBlobs[0]
	if got.Kind != "File" || got.BlobNumber != 270 || got.MimeType != "text/csv" ||
		got.Size != 1024 || got.FileName != "a.csv" ||
		got.LastModifiedUTC != "2015-05-16T09:23:52Z" || got.RelativeBlobPath != "1/01/10e" {
		t.Fatalf("ExternalBlobs[0] = %+v", got)
	}
}

func TestIDBValueDeepObjectKeyNoAmplification(t *testing.T) {
	ki, _ := DecodeIDBKey(makeIDBKey(1, 1, 1, makeIDBStringKeyBody("pk1")))

	// 1. 196 KB Snappy SSV with 64 nested JSObjects in property-key position:
	// rejected upfront because V8 object property keys must be scalar strings/numbers.
	const strLen = (4 << 20) - 512
	var ssv []byte
	ssv = append(ssv, 0xFF, 0x15, 0xFF, 0x0F)
	for i := 0; i < 64; i++ {
		ssv = append(ssv, 'o')
	}
	ssv = append(ssv, '"')
	ssv = appendVarint(ssv, strLen)
	ssv = append(ssv, strings.Repeat("a", strLen)...)
	for i := 0; i < 64; i++ {
		ssv = append(ssv, 'T', '{', 0x01)
	}
	var payload []byte
	payload = appendVarint(payload, 1)
	payload = append(payload, 0xFF, 0x11, 0x02)
	payload = append(payload, snappy.Encode(nil, ssv)...)

	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	vi := DecodeIDBValue(ki, payload)
	runtime.ReadMemStats(&m1)
	allocMiB := float64(m1.TotalAlloc-m0.TotalAlloc) / (1024 * 1024)
	if allocMiB >= 5.0 {
		t.Fatalf("TotalAlloc = %.2f MiB, want < 5.0 MiB", allocMiB)
	}
	if _, isMap := vi.Value.(map[string]any); isMap {
		t.Fatalf("expected hex fallback for non-scalar JSObject key, got %T", vi.Value)
	}

	// 2. ES6 JSMap with non-scalar compound object keys uses O(1) key/value pairs.
	v8Map := []byte{';', 'o', '"', 2, 'i', 'd', 'I', 2, '{', 1, '"', 2, 'o', 'k', ':', 2}
	viMap := DecodeIDBValue(ki, makeBlinkV21Envelope(1, v8Map, false))
	pairs, ok := viMap.Value.([]map[string]any)
	if !ok || len(pairs) != 1 || pairs[0]["value"] != "ok" {
		t.Fatalf("JSMap compound key = %#v", viMap.Value)
	}
}

func TestIDBValueBigIntOverflow32BitGuard(t *testing.T) {
	ki, _ := DecodeIDBKey(makeIDBKey(1, 1, 1, makeIDBStringKeyBody("pk1")))
	// bf = (1<<33)|16 encodes byteLen = (1<<32)|8, which truncates to 8 on 32-bit int.
	for _, tag := range []byte{'Z', 'z'} {
		var v8 []byte
		v8 = append(v8, tag)
		v8 = appendVarint(v8, (uint64(1)<<33)|16)
		v8 = append(v8, 42, 0, 0, 0, 0, 0, 0, 0)
		vi := DecodeIDBValue(ki, makeBlinkV21Envelope(1, v8, false))
		if vi == nil || vi.WrapperMode != "raw_ssv" || vi.Value == "42" {
			t.Fatalf("tag %q BigInt overflow guard failed: %+v", tag, vi)
		}
		s, ok := vi.Value.(string)
		if !ok || !strings.HasPrefix(s, "ff15") {
			t.Fatalf("tag %q expected hex preview fallback, got %#v", tag, vi.Value)
		}
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode %q: %v", s, err)
	}
	return b
}

func TestIDBRealChrome159GoldenVectors(t *testing.T) {
	// 1. ECMA-262 Number::toString formatting on real Chrome 159 (Blink v21 / V8 v16)
	// large integer keys (>= 10^6) and numeric JSObject property names.
	kiNum, ok := DecodeIDBKey(mustB64(t, "AAEBAQMAsH8GLUB5Qg=="))
	if !ok || kiNum.Kind != "ObjectStoreData" || kiNum.UserKey != "1735214000123" {
		t.Fatalf("numeric primary key = %+v, ok=%v", kiNum, ok)
	}
	viNum := DecodeIDBValue(kiNum, mustB64(t, "Av8V/gAAAAAAAAAAAAAAAP8Qb04AAADsUNvZQSIHdHNfcHJvcCIGbnVtSWR4SYqJeiICaWROALB/Bi1AeUJ7Aw=="))
	mNum, ok := viNum.Value.(map[string]any)
	if !ok || mNum["1735214000"] != "ts_prop" || mNum["numIdx"] != int64(1000005) {
		t.Fatalf("numeric property object = %#v", viNum.Value)
	}
	kiIdx, ok := DecodeIDBKey(mustB64(t, "AAEBHwMAAAAAioQuQQADALB/Bi1AeUI="))
	if !ok || kiIdx.UserKey != "1000005" || kiIdx.PrimaryKey != "1735214000123" {
		t.Fatalf("numeric IndexData key = %+v, ok=%v", kiIdx, ok)
	}
	if viIdx := DecodeIDBValue(kiIdx, mustB64(t, "AgMAsH8GLUB5Qg==")); viIdx.Value != "1735214000123" {
		t.Fatalf("numeric IndexData value = %+v", viIdx)
	}
	if got := formatECMANumber(math.Copysign(0, -1)); got != "0" {
		t.Fatalf("formatECMANumber(-0.0) = %q, want 0", got)
	}
	if got := formatECMANumber(1e-6); got != "0.000001" {
		t.Fatalf("formatECMANumber(1e-6) = %q, want 0.000001", got)
	}
	if got := formatECMANumber(1e20); got != "100000000000000000000" {
		t.Fatalf("formatECMANumber(1e20) = %q", got)
	}

	// 2. JSMap colliding scalar keys (1 vs "1") preserve lossless key/value pairs.
	kiMap, ok := DecodeIDBKey(mustB64(t, "AAEBAQENAG0AYQBwAF8AYwBvAGwAbABpAHMAaQBvAG4="))
	if !ok || kiMap.UserKey != "map_collision" {
		t.Fatalf("map_collision key = %+v", kiMap)
	}
	viMap := DecodeIDBValue(kiMap, mustB64(t, "A/8V/gAAAAAAAAAAAAAAAP8QO0kCIgdudW1fb25lIgExIgdzdHJfb25lOgQ="))
	pairs, ok := viMap.Value.([]map[string]any)
	if !ok || len(pairs) != 2 ||
		pairs[0]["key"] != int64(1) || pairs[0]["value"] != "num_one" ||
		pairs[1]["key"] != "1" || pairs[1]["value"] != "str_one" {
		t.Fatalf("JSMap collision fallback = %#v", viMap.Value)
	}

	// 3. Shared Date and RegExp backreferences (^1, ^2) resolve directly to values.
	kiShared, _ := DecodeIDBKey(mustB64(t, "AAEBAQEOAHMAaABhAHIAZQBkAF8AcwBjAGEAbABhAHIAcw=="))
	viShared := DecodeIDBValue(kiShared, mustB64(t, "BP8V/gAAAAAAAAAAAAAAAP8QbyICZDFEAACgjSMrekIiAmQyXgEiAnIxUiIEYWIrYwMiAnIyXgJ7BA=="))
	mShared, ok := viShared.Value.(map[string]any)
	if !ok || mShared["d1"] != "2026-12-26T12:00:00Z" || mShared["d2"] != "2026-12-26T12:00:00Z" ||
		mShared["r1"] != "/ab+c/(flags=3)" || mShared["r2"] != "/ab+c/(flags=3)" {
		t.Fatalf("shared Date/RegExp = %#v", viShared.Value)
	}

	// 4. V8 kError ('r') with TypeError, stack, nested RangeError cause, and backreference.
	kiErr, _ := DecodeIDBKey(mustB64(t, "AAEBAQEIAHYAOABfAGUAcgByAG8Acg=="))
	viErr := DecodeIDBValue(kiErr, mustB64(t, "Bf8V/gAAAAAAAAAAAAAAAP8QbyIGc3RhdHVzIgVyZXRyeSIDZXJyclRtIhNvZmZsaW5lIHN5bmMgZmFpbGVkcyJDVHlwZUVycm9yOiBvZmZsaW5lIHN5bmMgZmFpbGVkCiAgICBhdCBodHRwOi8vMTI3LjAuMC4xOjU3MTE4LzozNzoxN2NyUm0iB2JhZCBzZXFzIjhSYW5nZUVycm9yOiBiYWQgc2VxCiAgICBhdCBodHRwOi8vMTI3LjAuMC4xOjU3MTE4LzozNzo2My4uIgZlcnJSZWZeAXsD"))
	mErrRoot, ok := viErr.Value.(map[string]any)
	if !ok || mErrRoot["status"] != "retry" ||
		!reflect.DeepEqual(mErrRoot["errRef"], map[string]any{"$ref": uint64(1)}) {
		t.Fatalf("v8_error root = %#v", viErr.Value)
	}
	errObj, ok := mErrRoot["err"].(map[string]any)
	if !ok || errObj["name"] != "TypeError" || errObj["message"] != "offline sync failed" {
		t.Fatalf("v8_error TypeError = %#v", mErrRoot["err"])
	}
	causeObj, ok := errObj["cause"].(map[string]any)
	if !ok || causeObj["name"] != "RangeError" || causeObj["message"] != "bad seq" {
		t.Fatalf("v8_error cause = %#v", errObj["cause"])
	}

	// 5. V8 kResizableArrayBuffer ('~') with ArrayBufferView wrapping ^1 and viewRef ^2.
	kiRAB, _ := DecodeIDBKey(mustB64(t, "AAEBAQEGAHYAOABfAHIAYQBi"))
	viRAB := DecodeIDBValue(kiRAB, mustB64(t, "Bv8V/gAAAAAAAAAAAAAAAP8QbyIDcmFifgQQ3q2+7yIEdmlld14BVkIBAgIiB3ZpZXdSZWZeAnsD"))
	mRAB, ok := viRAB.Value.(map[string]any)
	if !ok || !reflect.DeepEqual(mRAB["viewRef"], map[string]any{"$ref": uint64(2)}) {
		t.Fatalf("v8_rab root = %#v", viRAB.Value)
	}
	rabObj, ok := mRAB["rab"].(map[string]any)
	if !ok || rabObj["_type"] != "ResizableArrayBuffer" ||
		rabObj["byte_length"] != 4 || rabObj["max_byte_length"] != uint64(16) ||
		rabObj["preview_hex"] != "deadbeef" {
		t.Fatalf("ResizableArrayBuffer = %#v", mRAB["rab"])
	}
	viewObj, ok := mRAB["view"].(map[string]any)
	if !ok || viewObj["_type"] != "ArrayBufferView" || viewObj["view_tag"] != "B" ||
		viewObj["byte_offset"] != uint64(1) || viewObj["byte_length"] != uint64(2) {
		t.Fatalf("ArrayBufferView over ResizableArrayBuffer = %#v", mRAB["view"])
	}

	// 6. Blink FileSystemFileHandle (\n) and FileSystemDirectoryHandle (\N) with v21 trailer
	// plus companion BlobEntry (index_id=3) FileSystemAccessHandle tokens.
	kiFS, _ := DecodeIDBKey(mustB64(t, "AAEBAQEKAGYAcwBfAGgAYQBuAGQAbABlAHM="))
	viFS := DecodeIDBValue(kiFS, mustB64(t, "B/8V/gAAAAAAAABIAAAAB/8QbyIEZmlsZVxuCnJlcG9ydC5wZGYAIgNkaXJcTgxldmlkZW5jZV9kaXIBIgdmaWxlUmVmXgF7A6AAAAACbk4="))
	mFS, ok := viFS.Value.(map[string]any)
	if !ok || !reflect.DeepEqual(mFS["fileRef"], map[string]any{"$ref": uint64(1)}) {
		t.Fatalf("fs_handles root = %#v", viFS.Value)
	}
	fh, ok := mFS["file"].(map[string]any)
	dh, ok2 := mFS["dir"].(map[string]any)
	if !ok || !ok2 ||
		fh["_host"] != "FileSystemFileHandle" || fh["name"] != "report.pdf" || fh["index"] != uint64(0) ||
		dh["_host"] != "FileSystemDirectoryHandle" || dh["name"] != "evidence_dir" || dh["index"] != uint64(1) {
		t.Fatalf("fs_handles entries = %#v", mFS)
	}
	kiFSBlob, ok := DecodeIDBKey(mustB64(t, "AAEBAwEKAGYAcwBfAGgAYQBuAGQAbABlAHM="))
	if !ok || kiFSBlob.Kind != "BlobEntry" {
		t.Fatalf("fs_handles BlobEntry key = %+v", kiFSBlob)
	}
	viFSBlob := DecodeIDBValue(kiFSBlob, mustB64(t, "AhAIABIMCgpyZXBvcnQucGRmAhIIARIOCgxldmlkZW5jZV9kaXI="))
	if len(viFSBlob.ExternalBlobs) != 2 ||
		viFSBlob.ExternalBlobs[0].Kind != "FileSystemAccessHandle" ||
		viFSBlob.ExternalBlobs[1].Kind != "FileSystemAccessHandle" {
		t.Fatalf("fs_handles BlobEntry = %+v", viFSBlob)
	}

	// 7. Pre-v16 Blink envelope (blinkVer=15 < 16) falls back cleanly to hex preview,
	// and decodeUTF16 handles surrogate pairs and lone surrogates without panicking.
	viLegacy := DecodeIDBValue(kiFS, []byte{0x01, 0xFF, 0x0F, 0xFF, 0x0D, '"', 0x02, 'o', 'k'})
	if s, ok := viLegacy.Value.(string); !ok || s != "ff0fff0d22026f6b" {
		t.Fatalf("legacy Blink v15 fallback = %#v (blinkVer=%d)", viLegacy.Value, viLegacy.BlinkVersion)
	}
	u16LE := []byte{0x3D, 0xD8, 0x80, 0xDE, 0x00, 0xD8, 'A', 0x00}
	if got := decodeUTF16(u16LE, false); got != "🚀\uFFFD"+"A" {
		t.Fatalf("decodeUTF16(LE) = %q", got)
	}
}
