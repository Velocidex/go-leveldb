package parser

import (
	"context"
	"encoding/binary"
	"math"
	"testing"
)

func FuzzWAL(f *testing.F) {
	f.Add(makeWALFrame(walFullType, makeWriteBatch(1, []wbOp{{recType: RecordTypeValue, key: []byte("k"), val: []byte("v")}})))
	f.Add(makeRecyclableWALFrame(walRecyclableFullType, 1, makeWriteBatch(2, []wbOp{{recType: RecordTypeDeletion, key: []byte("k")}})))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x05, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		opts := Options{
			MaxBatchBytes:        256 << 10,
			MaxFileExpandedBytes: 512 << 10,
			MaxKeyBytes:          64 << 10,
		}
		_ = ParseWAL(context.Background(), &memFile{data: data}, int64(len(data)), "000001.log", opts, func(r Record) error {
			return nil
		})
	})
}

func FuzzWriteBatch(f *testing.F) {
	f.Add(makeWriteBatch(1, []wbOp{{recType: RecordTypeValue, key: []byte("a"), val: []byte("b")}}))
	f.Add(makeWriteBatch(math.MaxUint64, []wbOp{{recType: RecordTypeDeletion, key: []byte("x")}}))
	var zeroCount [14]byte
	binary.LittleEndian.PutUint64(zeroCount[0:8], 5)
	binary.LittleEndian.PutUint32(zeroCount[8:12], 0)
	f.Add(zeroCount[:])

	f.Fuzz(func(t *testing.T, data []byte) {
		opts := Options{
			MaxBatchBytes:        256 << 10,
			MaxFileExpandedBytes: 512 << 10,
			MaxKeyBytes:          64 << 10,
		}.withDefaults()
		warn := newWarningTracker("fuzz.log", opts, nil)
		var exp int64
		_ = decodeWriteBatch(context.Background(), data, 0, "fuzz.log", 1, true, true, opts, warn, &exp, func(r Record) error {
			return nil
		})
	})
}

func FuzzSSTable(f *testing.F) {
	f.Add(buildSSTable([][]sstEntry{{
		{userKey: []byte("k1"), seq: 1, recType: RecordTypeValue, val: []byte("v1")},
		{userKey: []byte("k2"), seq: 2, recType: RecordTypeDeletion},
	}}, sstCompressionSnappy))
	f.Add(buildSSTable([][]sstEntry{{
		{userKey: []byte("a"), seq: 0, recType: RecordTypeValue, val: []byte{}},
	}}, sstCompressionNone))

	f.Fuzz(func(t *testing.T, data []byte) {
		opts := Options{
			MaxBlockBytes:         256 << 10,
			MaxBlockExpandedBytes: 512 << 10,
			MaxFileExpandedBytes:  1 << 20,
			MaxKeyBytes:           64 << 10,
			MaxBlocksPerTable:     256,
		}
		_ = ParseSSTable(context.Background(), &memFile{data: data}, int64(len(data)), "000001.ldb", opts, func(r Record) error {
			return nil
		})
	})
}

func FuzzManifest(f *testing.F) {
	var ve []byte
	ve = appendVarint(ve, veTagComparator)
	ve = appendLenPrefixed(ve, []byte("idb_cmp1"))
	ve = appendVarint(ve, veTagCompactPointer)
	ve = appendVarint(ve, 0)
	ve = appendLenPrefixed(ve, []byte("ptr"))
	ve = appendVarint(ve, veTagPrevLogNumber)
	ve = appendVarint(ve, 9)
	f.Add(makeWALFrame(walFullType, ve))

	f.Fuzz(func(t *testing.T, data []byte) {
		opts := Options{
			MaxBatchBytes: 256 << 10,
			MaxKeyBytes:   64 << 10,
		}
		_, _ = ParseManifest(context.Background(), &memFile{data: data}, int64(len(data)), "MANIFEST-000001", opts)
	})
}
