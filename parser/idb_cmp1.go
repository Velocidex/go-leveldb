package parser

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Chromium IndexedDB LevelDB key coding constants (indexed_db_leveldb_coding.cc).
const (
	idbKeyNullType   byte = 0
	idbKeyStringType byte = 1
	idbKeyDateType   byte = 2
	idbKeyNumberType byte = 3
	idbKeyArrayType  byte = 4
	idbKeyMinKeyType byte = 5
	idbKeyBinaryType byte = 6

	idbObjectStoreDataIndexID int64 = 1
	idbExistsEntryIndexID     int64 = 2
	idbBlobEntryIndexID       int64 = 3
	idbMinimumIndexID         int64 = 30

	idbMaxSimpleGlobalMetaByte   byte = 7
	idbScopesPrefixByte          byte = 50
	idbDatabaseFreeListByte      byte = 100
	idbDatabaseNameByte          byte = 201
	idbMaxSimpleDatabaseMetaByte byte = 6
	idbObjectStoreMetaByte       byte = 50
	idbIndexMetaByte             byte = 100
	idbObjectStoreFreeListByte   byte = 150
	idbIndexFreeListByte         byte = 151
	idbObjectStoreNamesByte      byte = 200
	idbIndexNamesByte            byte = 201

	idbMaxKeyDepth = 64
)

// idbTypeRank maps encoded IDBKey type tags to Chromium CompareTypes order:
// Min (5) < Number (3) < Date (2) < String (1) < Binary (6) < Array (4) < Null (0).
var idbTypeRank = [7]int{
	idbKeyNullType:   6,
	idbKeyStringType: 3,
	idbKeyDateType:   2,
	idbKeyNumberType: 1,
	idbKeyArrayType:  5,
	idbKeyMinKeyType: 0,
	idbKeyBinaryType: 4,
}

type idbPrefixKind uint8

const (
	idbPrefixInvalid idbPrefixKind = iota
	idbPrefixGlobalMeta
	idbPrefixDatabaseMeta
	idbPrefixObjectStoreData
	idbPrefixExistsEntry
	idbPrefixBlobEntry
	idbPrefixIndexData
)

type idbKeyPrefix struct {
	databaseID    int64
	objectStoreID int64
	indexID       int64
}

func (p idbKeyPrefix) kind() idbPrefixKind {
	if p.databaseID < 0 || p.objectStoreID < 0 || p.indexID < 0 {
		return idbPrefixInvalid
	}
	if p.databaseID == 0 {
		if p.objectStoreID != 0 || p.indexID != 0 {
			return idbPrefixInvalid
		}
		return idbPrefixGlobalMeta
	}
	if p.objectStoreID == 0 {
		if p.indexID != 0 {
			return idbPrefixInvalid
		}
		return idbPrefixDatabaseMeta
	}
	switch {
	case p.indexID == idbObjectStoreDataIndexID:
		return idbPrefixObjectStoreData
	case p.indexID == idbExistsEntryIndexID:
		return idbPrefixExistsEntry
	case p.indexID == idbBlobEntryIndexID:
		return idbPrefixBlobEntry
	case p.indexID >= idbMinimumIndexID:
		return idbPrefixIndexData
	default:
		return idbPrefixInvalid
	}
}

func (p idbKeyPrefix) compare(other idbKeyPrefix) int {
	if c := cmp.Compare(p.databaseID, other.databaseID); c != 0 {
		return c
	}
	if c := cmp.Compare(p.objectStoreID, other.objectStoreID); c != 0 {
		return c
	}
	return cmp.Compare(p.indexID, other.indexID)
}

func decodeIDBUvarint(b []byte) (uint64, []byte, bool) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, b, false
	}
	return v, b[n:], true
}

func decodeIDBVarInt(b []byte) (int64, []byte, bool) {
	u, rem, ok := decodeIDBUvarint(b)
	if !ok || u > math.MaxInt64 {
		return 0, b, false
	}
	return int64(u), rem, true
}

// decodeIDBInt decodes Chromium's stripped little-endian EncodeInt (1..8 bytes).
func decodeIDBInt(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	var u uint64
	for i, c := range b {
		u |= uint64(c) << (uint(i) * 8)
	}
	if u > math.MaxInt64 {
		return 0, false
	}
	return int64(u), true
}

func encodeIDBIntMinimal(v int64) []byte {
	u := uint64(v)
	var buf [8]byte
	n := 0
	for {
		buf[n] = byte(u)
		u >>= 8
		n++
		if u == 0 {
			break
		}
	}
	return buf[:n]
}

func encodeIDBKeyPrefix(p idbKeyPrefix) []byte {
	db := encodeIDBIntMinimal(p.databaseID)
	os := encodeIDBIntMinimal(p.objectStoreID)
	idx := encodeIDBIntMinimal(p.indexID)
	first := byte((len(db)-1)<<5 | (len(os)-1)<<2 | (len(idx) - 1))
	out := make([]byte, 0, 1+len(db)+len(os)+len(idx))
	out = append(out, first)
	out = append(out, db...)
	out = append(out, os...)
	return append(out, idx...)
}

func decodeIDBKeyPrefix(b []byte) (idbKeyPrefix, []byte, bool) {
	if len(b) == 0 {
		return idbKeyPrefix{}, b, false
	}
	first := b[0]
	dbN := int((first>>5)&0x7) + 1
	osN := int((first>>2)&0x7) + 1
	idxN := int(first&0x3) + 1
	need := 1 + dbN + osN + idxN
	if len(b) < need {
		return idbKeyPrefix{}, b, false
	}
	dbID, ok := decodeIDBInt(b[1 : 1+dbN])
	if !ok {
		return idbKeyPrefix{}, b, false
	}
	osID, ok := decodeIDBInt(b[1+dbN : 1+dbN+osN])
	if !ok {
		return idbKeyPrefix{}, b, false
	}
	idxID, ok := decodeIDBInt(b[1+dbN+osN : need])
	if !ok {
		return idbKeyPrefix{}, b, false
	}
	return idbKeyPrefix{
		databaseID:    dbID,
		objectStoreID: osID,
		indexID:       idxID,
	}, b[need:], true
}

func decodeIDBLenBytes(b []byte, unitSize int) ([]byte, []byte, bool) {
	n, rem, ok := decodeIDBVarInt(b)
	if !ok || n < 0 || n > int64(len(rem)/unitSize) {
		return nil, b, false
	}
	byteLen := int(n) * unitSize
	return rem[:byteLen], rem[byteLen:], true
}

// compareIDBLenBytes compares raw byte slices, preserving WTF-16 code-unit order
// for UTF-16BE strings even when unpaired surrogates (0xD800..0xDFFF) occur.
func compareIDBLenBytes(a, b []byte, unitSize int) (int, []byte, []byte, bool) {
	ba, remA, ok := decodeIDBLenBytes(a, unitSize)
	if !ok {
		return 0, a, b, false
	}
	bb, remB, ok := decodeIDBLenBytes(b, unitSize)
	if !ok {
		return 0, a, b, false
	}
	return bytes.Compare(ba, bb), remA, remB, true
}

func compareIDBFloat64(a, b []byte) (int, []byte, []byte, bool) {
	if len(a) < 8 || len(b) < 8 {
		return 0, a, b, false
	}
	da := math.Float64frombits(binary.LittleEndian.Uint64(a[:8]))
	db := math.Float64frombits(binary.LittleEndian.Uint64(b[:8]))
	if math.IsNaN(da) || math.IsNaN(db) {
		return 0, a, b, false
	}
	return cmp.Compare(da, db), a[8:], b[8:], true
}

func validateEncodedIDBKey(b []byte, depth int) ([]byte, bool) {
	if depth > idbMaxKeyDepth || len(b) == 0 {
		return b, false
	}
	tag, rem := b[0], b[1:]
	switch tag {
	case idbKeyNullType, idbKeyMinKeyType:
		return rem, true
	case idbKeyNumberType, idbKeyDateType:
		if len(rem) < 8 || math.IsNaN(math.Float64frombits(binary.LittleEndian.Uint64(rem[:8]))) {
			return b, false
		}
		return rem[8:], true
	case idbKeyStringType:
		_, tail, ok := decodeIDBLenBytes(rem, 2)
		return tail, ok
	case idbKeyBinaryType:
		_, tail, ok := decodeIDBLenBytes(rem, 1)
		return tail, ok
	case idbKeyArrayType:
		cnt, tail, ok := decodeIDBVarInt(rem)
		if !ok || cnt < 0 || cnt > int64(len(tail)) {
			return b, false
		}
		for i := int64(0); i < cnt; i++ {
			tail, ok = validateEncodedIDBKey(tail, depth+1)
			if !ok {
				return b, false
			}
		}
		return tail, true
	default:
		return b, false
	}
}

func validateIDBKeyStructure(raw []byte) bool {
	p, rem, ok := decodeIDBKeyPrefix(raw)
	if !ok || len(rem) == 0 {
		return false
	}
	switch p.kind() {
	case idbPrefixGlobalMeta:
		return validateIDBGlobalMeta(rem)
	case idbPrefixDatabaseMeta:
		return validateIDBDatabaseMeta(rem)
	case idbPrefixObjectStoreData, idbPrefixExistsEntry, idbPrefixBlobEntry:
		tail, ok := validateEncodedIDBKey(rem, 0)
		return ok && len(tail) == 0
	case idbPrefixIndexData:
		tail, ok := validateEncodedIDBKey(rem, 0)
		if !ok || len(tail) == 0 {
			return ok
		}
		_, tail, ok = decodeIDBVarInt(tail)
		if !ok || len(tail) == 0 {
			return ok
		}
		tail, ok = validateEncodedIDBKey(tail, 0)
		return ok && len(tail) == 0
	default:
		return false
	}
}

func validateIDBGlobalMeta(rem []byte) bool {
	tag, rest := rem[0], rem[1:]
	if tag < idbMaxSimpleGlobalMetaByte {
		return len(rest) == 0
	}
	switch tag {
	case idbScopesPrefixByte:
		return true
	case idbDatabaseFreeListByte:
		_, tail, ok := decodeIDBVarInt(rest)
		return ok && len(tail) == 0
	case idbDatabaseNameByte:
		_, rest, ok := decodeIDBLenBytes(rest, 2)
		if !ok {
			return false
		}
		_, tail, ok := decodeIDBLenBytes(rest, 2)
		return ok && len(tail) == 0
	default:
		return false
	}
}

func validateIDBDatabaseMeta(rem []byte) bool {
	tag, rest := rem[0], rem[1:]
	if tag < idbMaxSimpleDatabaseMetaByte {
		return len(rest) == 0
	}
	spec, known := idbDBMetaSpecs[tag]
	if !known {
		return false
	}
	for i := 0; i < spec.varintCount; i++ {
		var ok bool
		_, rest, ok = decodeIDBVarInt(rest)
		if !ok {
			return false
		}
	}
	if spec.hasTrailByte {
		return len(rest) == 1
	}
	if spec.hasTrailStr {
		_, tail, ok := decodeIDBLenBytes(rest, 2)
		return ok && len(tail) == 0
	}
	return len(rest) == 0
}

func compareEncodedIDBKeys(a, b []byte, depth int) (int, []byte, []byte, bool) {
	if depth > idbMaxKeyDepth || len(a) == 0 || len(b) == 0 {
		return 0, a, b, false
	}
	tagA, tagB := a[0], b[0]
	if int(tagA) >= len(idbTypeRank) || int(tagB) >= len(idbTypeRank) {
		return 0, a, b, false
	}
	if c := cmp.Compare(idbTypeRank[tagA], idbTypeRank[tagB]); c != 0 {
		return c, a[1:], b[1:], true
	}
	remA, remB := a[1:], b[1:]
	switch tagA {
	case idbKeyNullType, idbKeyMinKeyType:
		return 0, remA, remB, true
	case idbKeyNumberType, idbKeyDateType:
		return compareIDBFloat64(remA, remB)
	case idbKeyStringType:
		return compareIDBLenBytes(remA, remB, 2)
	case idbKeyBinaryType:
		return compareIDBLenBytes(remA, remB, 1)
	case idbKeyArrayType:
		return compareIDBArrayKeys(remA, remB, depth+1)
	default:
		return 0, a, b, false
	}
}

func compareIDBArrayKeys(a, b []byte, depth int) (int, []byte, []byte, bool) {
	lenA, remA, ok := decodeIDBVarInt(a)
	if !ok || lenA < 0 {
		return 0, a, b, false
	}
	lenB, remB, ok := decodeIDBVarInt(b)
	if !ok || lenB < 0 {
		return 0, a, b, false
	}
	limit := min(lenA, lenB)
	for i := int64(0); i < limit; i++ {
		var c int
		c, remA, remB, ok = compareEncodedIDBKeys(remA, remB, depth)
		if !ok || c != 0 {
			return c, remA, remB, ok
		}
	}
	return cmp.Compare(lenA, lenB), remA, remB, true
}

func compareIDBVarIntPair(a, b []byte) (int, []byte, []byte, bool) {
	va, remA, ok := decodeIDBVarInt(a)
	if !ok {
		return 0, a, b, false
	}
	vb, remB, ok := decodeIDBVarInt(b)
	if !ok {
		return 0, a, b, false
	}
	return cmp.Compare(va, vb), remA, remB, true
}

type idbDBMetaSpec struct {
	varintCount  int
	hasTrailByte bool
	hasTrailStr  bool
}

var idbDBMetaSpecs = map[byte]idbDBMetaSpec{
	idbObjectStoreMetaByte:     {varintCount: 1, hasTrailByte: true},
	idbIndexMetaByte:           {varintCount: 2, hasTrailByte: true},
	idbObjectStoreFreeListByte: {varintCount: 1},
	idbIndexFreeListByte:       {varintCount: 2},
	idbObjectStoreNamesByte:    {hasTrailStr: true},
	idbIndexNamesByte:          {varintCount: 1, hasTrailStr: true},
}

func compareIDBGlobalMeta(a, b []byte) (int, bool) {
	if c := cmp.Compare(a[0], b[0]); c != 0 {
		return c, true
	}
	tag, remA, remB := a[0], a[1:], b[1:]
	if tag < idbMaxSimpleGlobalMetaByte {
		return 0, true
	}
	switch tag {
	case idbScopesPrefixByte:
		return bytes.Compare(remA, remB), true
	case idbDatabaseFreeListByte:
		c, _, _, ok := compareIDBVarIntPair(remA, remB)
		return c, ok
	case idbDatabaseNameByte:
		c, remA, remB, ok := compareIDBLenBytes(remA, remB, 2)
		if !ok || c != 0 {
			return c, ok
		}
		c, _, _, ok = compareIDBLenBytes(remA, remB, 2)
		return c, ok
	default:
		return 0, false
	}
}

func compareIDBDatabaseMeta(a, b []byte) (int, bool) {
	if c := cmp.Compare(a[0], b[0]); c != 0 {
		return c, true
	}
	tag, remA, remB := a[0], a[1:], b[1:]
	if tag < idbMaxSimpleDatabaseMetaByte {
		return 0, true
	}
	spec := idbDBMetaSpecs[tag]
	for i := 0; i < spec.varintCount; i++ {
		c, nextA, nextB, ok := compareIDBVarIntPair(remA, remB)
		if !ok || c != 0 {
			return c, ok
		}
		remA, remB = nextA, nextB
	}
	if spec.hasTrailByte {
		return cmp.Compare(remA[0], remB[0]), true
	}
	if spec.hasTrailStr {
		c, _, _, ok := compareIDBLenBytes(remA, remB, 2)
		return c, ok
	}
	return 0, true
}

func compareIDBIndexData(a, b []byte) (int, bool) {
	c, remA, remB, ok := compareEncodedIDBKeys(a, b, 0)
	if !ok || c != 0 {
		return c, ok
	}
	if len(remA) == 0 || len(remB) == 0 {
		return cmp.Compare(len(remA), len(remB)), true
	}
	seqA, remA, ok := decodeIDBVarInt(remA)
	if !ok {
		return 0, false
	}
	seqB, remB, ok := decodeIDBVarInt(remB)
	if !ok {
		return 0, false
	}
	if len(remA) == 0 && len(remB) == 0 {
		return cmp.Compare(seqA, seqB), true
	}
	if len(remA) == 0 || len(remB) == 0 {
		return cmp.Compare(len(remA), len(remB)), true
	}
	c, _, _, ok = compareEncodedIDBKeys(remA, remB, 0)
	if !ok || c != 0 {
		return c, ok
	}
	return cmp.Compare(seqA, seqB), true
}

func compareValidIDBKeys(a, b []byte) (int, bool) {
	pA, remA, _ := decodeIDBKeyPrefix(a)
	pB, remB, _ := decodeIDBKeyPrefix(b)
	if c := pA.compare(pB); c != 0 {
		return c, true
	}
	switch pA.kind() {
	case idbPrefixGlobalMeta:
		return compareIDBGlobalMeta(remA, remB)
	case idbPrefixDatabaseMeta:
		return compareIDBDatabaseMeta(remA, remB)
	case idbPrefixObjectStoreData, idbPrefixExistsEntry, idbPrefixBlobEntry:
		c, _, _, ok := compareEncodedIDBKeys(remA, remB, 0)
		return c, ok
	case idbPrefixIndexData:
		return compareIDBIndexData(remA, remB)
	default:
		return 0, false
	}
}

// CompareIDBKeys implements Chromium's idb_cmp1 key ordering. When malformed
// keys appear, valid keys sort before malformed keys and malformed keys compare
// bytewise to preserve a strict weak ordering. Truncated cursor-only or corrupt
// keys (such as IndexData lacking a primary key, simple metadata keys with
// trailing bytes, or >10-byte overlong varints) are ordered deterministically
// without coalescing so corrupt records never merge distinct keys.
func CompareIDBKeys(a, b []byte) int {
	validA := validateIDBKeyStructure(a)
	validB := validateIDBKeyStructure(b)
	if validA && validB {
		c, _ := compareValidIDBKeys(a, b)
		return c
	}
	if validA != validB {
		if validA {
			return -1
		}
		return 1
	}
	return bytes.Compare(a, b)
}

func appendCanonicalVarInt(dst []byte, v int64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(v))
	return append(dst, tmp[:n]...)
}

func appendCanonicalLenBytes(dst, b []byte, unit int) ([]byte, []byte, bool) {
	n, rem, ok := decodeIDBVarInt(b)
	if !ok || n < 0 || n > int64(len(rem)/unit) {
		return dst, b, false
	}
	byteLen := int(n) * unit
	dst = appendCanonicalVarInt(dst, n)
	return append(dst, rem[:byteLen]...), rem[byteLen:], true
}

func appendCanonicalEncodedKey(dst, b []byte, depth int) ([]byte, []byte, bool) {
	if depth > idbMaxKeyDepth || len(b) == 0 {
		return dst, b, false
	}
	tag, rem := b[0], b[1:]
	dst = append(dst, tag)
	switch tag {
	case idbKeyNullType, idbKeyMinKeyType:
		return dst, rem, true
	case idbKeyNumberType, idbKeyDateType:
		if len(rem) < 8 {
			return dst, b, false
		}
		bits := binary.LittleEndian.Uint64(rem[:8])
		if bits == 1<<63 {
			bits = 0
		}
		var f [8]byte
		binary.LittleEndian.PutUint64(f[:], bits)
		return append(dst, f[:]...), rem[8:], true
	case idbKeyStringType:
		return appendCanonicalLenBytes(dst, rem, 2)
	case idbKeyBinaryType:
		return appendCanonicalLenBytes(dst, rem, 1)
	case idbKeyArrayType:
		cnt, tail, ok := decodeIDBVarInt(rem)
		if !ok || cnt < 0 || cnt > int64(len(tail)) {
			return dst, b, false
		}
		dst = appendCanonicalVarInt(dst, cnt)
		for i := int64(0); i < cnt; i++ {
			dst, tail, ok = appendCanonicalEncodedKey(dst, tail, depth+1)
			if !ok {
				return dst, b, false
			}
		}
		return dst, tail, true
	default:
		return dst, b, false
	}
}

func appendCanonicalGlobalMeta(dst, rem []byte) ([]byte, bool) {
	tag, rest := rem[0], rem[1:]
	dst = append(dst, tag)
	if tag < idbMaxSimpleGlobalMetaByte || tag == idbScopesPrefixByte {
		return append(dst, rest...), true
	}
	if tag == idbDatabaseFreeListByte {
		v, _, ok := decodeIDBVarInt(rest)
		return appendCanonicalVarInt(dst, v), ok
	}
	if tag == idbDatabaseNameByte {
		var ok bool
		dst, rest, ok = appendCanonicalLenBytes(dst, rest, 2)
		if !ok {
			return dst, false
		}
		dst, _, ok = appendCanonicalLenBytes(dst, rest, 2)
		return dst, ok
	}
	return dst, false
}

func appendCanonicalDatabaseMeta(dst, rem []byte) ([]byte, bool) {
	tag, rest := rem[0], rem[1:]
	dst = append(dst, tag)
	if tag < idbMaxSimpleDatabaseMetaByte {
		return dst, true
	}
	spec := idbDBMetaSpecs[tag]
	for i := 0; i < spec.varintCount; i++ {
		v, next, ok := decodeIDBVarInt(rest)
		if !ok {
			return dst, false
		}
		dst = appendCanonicalVarInt(dst, v)
		rest = next
	}
	if spec.hasTrailByte {
		return append(dst, rest[0]), true
	}
	if spec.hasTrailStr {
		var ok bool
		dst, _, ok = appendCanonicalLenBytes(dst, rest, 2)
		return dst, ok
	}
	return dst, true
}

// CanonicalizeIDBKey rewrites semantically equivalent valid idb_cmp1 keys
// (non-minimal KeyPrefix or varint widths and IEEE-754 -0.0 doubles) to one
// canonical byte slice so hash-based liveness maps match CompareIDBKeys.
func CanonicalizeIDBKey(raw []byte) []byte {
	if !validateIDBKeyStructure(raw) {
		return raw
	}
	p, rem, _ := decodeIDBKeyPrefix(raw)
	out := encodeIDBKeyPrefix(p)
	var ok bool
	switch p.kind() {
	case idbPrefixGlobalMeta:
		out, ok = appendCanonicalGlobalMeta(out, rem)
	case idbPrefixDatabaseMeta:
		out, ok = appendCanonicalDatabaseMeta(out, rem)
	case idbPrefixObjectStoreData, idbPrefixExistsEntry, idbPrefixBlobEntry:
		out, _, ok = appendCanonicalEncodedKey(out, rem, 0)
	case idbPrefixIndexData:
		var tail []byte
		out, tail, ok = appendCanonicalEncodedKey(out, rem, 0)
		if ok && len(tail) > 0 {
			var seq int64
			seq, tail, ok = decodeIDBVarInt(tail)
			if ok {
				out = appendCanonicalVarInt(out, seq)
				if len(tail) > 0 {
					out, _, ok = appendCanonicalEncodedKey(out, tail, 0)
				}
			}
		}
	}
	if !ok {
		return raw
	}
	return out
}

// IDBKeyInfo holds fields decoded from a Chromium idb_cmp1 LevelDB key.
type IDBKeyInfo struct {
	Kind            string
	SubType         string
	DatabaseID      int64
	ObjectStoreID   int64
	IndexID         int64
	Origin          string
	DatabaseName    string
	ObjectStoreName string
	IndexName       string
	UserKey         string
	UserKeyType     string
	PrimaryKey      string
	PrimaryKeyType  string
	SequenceNumber  int64
}

func decodeUTF16CodeUnit(b []byte, i int, bigEndian bool) uint16 {
	if bigEndian {
		return binary.BigEndian.Uint16(b[2*i : 2*i+2])
	}
	return binary.LittleEndian.Uint16(b[2*i : 2*i+2])
}

func decodeUTF16(b []byte, bigEndian bool) string {
	n := len(b) / 2
	if n == 0 || len(b)%2 != 0 {
		return ""
	}
	utf8Len := 0
	for i := 0; i < n; i++ {
		r1 := decodeUTF16CodeUnit(b, i, bigEndian)
		if 0xD800 <= r1 && r1 < 0xDC00 && i+1 < n {
			if r2 := decodeUTF16CodeUnit(b, i+1, bigEndian); 0xDC00 <= r2 && r2 < 0xE000 {
				utf8Len += 4
				i++
				continue
			}
		}
		if 0xD800 <= r1 && r1 < 0xE000 {
			utf8Len += 3
		} else {
			utf8Len += utf8.RuneLen(rune(r1))
		}
	}
	buf := make([]byte, 0, utf8Len)
	for i := 0; i < n; i++ {
		r1 := decodeUTF16CodeUnit(b, i, bigEndian)
		if 0xD800 <= r1 && r1 < 0xDC00 && i+1 < n {
			if r2 := decodeUTF16CodeUnit(b, i+1, bigEndian); 0xDC00 <= r2 && r2 < 0xE000 {
				buf = utf8.AppendRune(buf, utf16.DecodeRune(rune(r1), rune(r2)))
				i++
				continue
			}
		}
		if 0xD800 <= r1 && r1 < 0xE000 {
			buf = utf8.AppendRune(buf, utf8.RuneError)
		} else {
			buf = utf8.AppendRune(buf, rune(r1))
		}
	}
	return string(buf)
}

func decodeUTF16BE(b []byte) string {
	return decodeUTF16(b, true)
}

// formatECMANumber formats IEEE-754 float64 values following ECMAScript
// Number::toString fixed-vs-exponential thresholds ([1e-6, 1e21) in decimal
// without scientific notation, -0.0 normalized to "0").
func formatECMANumber(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case v == 0:
		return "0"
	case math.IsInf(v, 1):
		return "Infinity"
	case math.IsInf(v, -1):
		return "-Infinity"
	}
	if abs := math.Abs(v); abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func decodeIDBString(b []byte) (string, []byte, bool) {
	raw, rem, ok := decodeIDBLenBytes(b, 2)
	if !ok {
		return "", b, false
	}
	return decodeUTF16BE(raw), rem, true
}

func decodeIDBFloatText(b []byte, isDate bool) (string, string, []byte, bool) {
	if len(b) < 8 {
		return "", "", b, false
	}
	v := math.Float64frombits(binary.LittleEndian.Uint64(b[:8]))
	if math.IsNaN(v) {
		return "", "", b, false
	}
	if !isDate {
		return formatECMANumber(v), "Number", b[8:], true
	}
	if math.IsInf(v, 0) || v > 1e16 || v < -1e16 {
		return formatECMANumber(v), "Date", b[8:], true
	}
	return time.UnixMilli(int64(v)).UTC().Format(time.RFC3339Nano), "Date", b[8:], true
}

func decodeIDBValueText(b []byte, depth int) (string, string, []byte, bool) {
	if depth > idbMaxKeyDepth || len(b) == 0 {
		return "", "", b, false
	}
	tag, rest := b[0], b[1:]
	switch tag {
	case idbKeyNullType:
		return "null", "Null", rest, true
	case idbKeyMinKeyType:
		return "<min>", "Min", rest, true
	case idbKeyNumberType:
		return decodeIDBFloatText(rest, false)
	case idbKeyDateType:
		return decodeIDBFloatText(rest, true)
	case idbKeyStringType:
		s, tail, ok := decodeIDBString(rest)
		return s, "String", tail, ok
	case idbKeyBinaryType:
		raw, tail, ok := decodeIDBLenBytes(rest, 1)
		return hex.EncodeToString(raw), "Binary", tail, ok
	case idbKeyArrayType:
		cnt, tail, ok := decodeIDBVarInt(rest)
		if !ok || cnt < 0 || cnt > int64(len(tail)) {
			return "", "", b, false
		}
		parts := make([]string, 0, min(int(cnt), 64))
		for i := int64(0); i < cnt; i++ {
			var elem string
			elem, _, tail, ok = decodeIDBValueText(tail, depth+1)
			if !ok {
				return "", "", b, false
			}
			parts = append(parts, elem)
		}
		return "[" + strings.Join(parts, ", ") + "]", "Array", tail, true
	default:
		return "", "", b, false
	}
}

var idbGlobalSimpleSubTypes = map[byte]string{
	0: "SchemaVersion",
	1: "MaxDatabaseId",
	2: "DataVersion",
	3: "RecoveryBlobJournal",
	4: "ActiveBlobJournal",
	5: "EarliestSweepTime",
	6: "EarliestCompactionTime",
}

var idbDatabaseSimpleSubTypes = map[byte]string{
	0: "OriginName",
	1: "DatabaseName",
	2: "UserStringVersion",
	3: "MaxObjectStoreId",
	4: "UserVersion",
	5: "BlobKeyGeneratorCurrentNumber",
}

var idbObjectStoreMetaSubTypes = map[byte]string{
	0: "Name",
	1: "KeyPath",
	2: "AutoIncrement",
	3: "Evictable",
	4: "LastVersion",
	5: "MaxIndexId",
	6: "HasKeyPath",
	7: "KeyGeneratorCurrentNumber",
}

var idbIndexMetaSubTypes = map[byte]string{
	0: "Name",
	1: "Unique",
	2: "KeyPath",
	3: "MultiEntry",
}

var idbPrefixDataKindNames = map[idbPrefixKind]string{
	idbPrefixObjectStoreData: "ObjectStoreData",
	idbPrefixExistsEntry:     "ExistsEntry",
	idbPrefixBlobEntry:       "BlobEntry",
}

func decodeIDBGlobalMetaInfo(info *IDBKeyInfo, rem []byte) bool {
	info.Kind = "GlobalMetadata"
	tag, rest := rem[0], rem[1:]
	if name, ok := idbGlobalSimpleSubTypes[tag]; ok {
		info.SubType = name
		return true
	}
	switch tag {
	case idbScopesPrefixByte:
		info.SubType = "Scopes"
		info.UserKey = hex.EncodeToString(rest)
		return true
	case idbDatabaseFreeListByte:
		id, _, ok := decodeIDBVarInt(rest)
		if !ok {
			return false
		}
		info.SubType, info.DatabaseID = "DatabaseFreeList", id
		return true
	case idbDatabaseNameByte:
		origin, rest, ok := decodeIDBString(rest)
		if !ok {
			return false
		}
		dbName, _, ok := decodeIDBString(rest)
		if !ok {
			return false
		}
		info.SubType = "DatabaseName"
		info.Origin, info.DatabaseName = origin, dbName
		return true
	default:
		return false
	}
}

func decodeMetaSubTypeLabel(table map[byte]string, code byte) string {
	if s := table[code]; s != "" {
		return s
	}
	return fmt.Sprintf("Meta(%d)", code)
}

func decodeIDBDatabaseMetaInfo(info *IDBKeyInfo, rem []byte) bool {
	info.Kind = "DatabaseMetadata"
	tag, rest := rem[0], rem[1:]
	if name, ok := idbDatabaseSimpleSubTypes[tag]; ok {
		info.SubType = name
		return true
	}
	spec, known := idbDBMetaSpecs[tag]
	if !known {
		return false
	}
	var ids [2]int64
	for i := 0; i < spec.varintCount; i++ {
		v, next, ok := decodeIDBVarInt(rest)
		if !ok {
			return false
		}
		ids[i], rest = v, next
	}
	if spec.varintCount >= 1 {
		info.ObjectStoreID = ids[0]
	}
	if spec.varintCount >= 2 {
		info.IndexID = ids[1]
	}
	if spec.hasTrailByte {
		if len(rest) == 0 {
			return false
		}
		if tag == idbObjectStoreMetaByte {
			info.SubType = "ObjectStoreMetaData." + decodeMetaSubTypeLabel(idbObjectStoreMetaSubTypes, rest[0])
		} else {
			info.SubType = "IndexMetaData." + decodeMetaSubTypeLabel(idbIndexMetaSubTypes, rest[0])
		}
		return true
	}
	if spec.hasTrailStr {
		name, _, ok := decodeIDBString(rest)
		if !ok {
			return false
		}
		if tag == idbObjectStoreNamesByte {
			info.SubType, info.ObjectStoreName = "ObjectStoreName", name
		} else {
			info.SubType, info.IndexName = "IndexName", name
		}
		return true
	}
	if tag == idbObjectStoreFreeListByte {
		info.SubType = "ObjectStoreFreeList"
	} else {
		info.SubType = "IndexFreeList"
	}
	return true
}

func decodeIDBIndexDataInfo(info *IDBKeyInfo, rem []byte) bool {
	info.Kind = "IndexData"
	idxTxt, idxTyp, tail, ok := decodeIDBValueText(rem, 0)
	if !ok {
		return false
	}
	info.UserKey, info.UserKeyType = idxTxt, idxTyp
	if len(tail) == 0 {
		return true
	}
	seq, tail, ok := decodeIDBVarInt(tail)
	if !ok {
		return false
	}
	info.SequenceNumber = seq
	if len(tail) == 0 {
		return true
	}
	pkTxt, pkTyp, _, ok := decodeIDBValueText(tail, 0)
	if !ok {
		return false
	}
	info.PrimaryKey, info.PrimaryKeyType = pkTxt, pkTyp
	return true
}

// DecodeIDBKey decodes a raw Chromium IndexedDB (idb_cmp1) LevelDB key into
// structured metadata and key fields. Returns (nil, false) for malformed keys.
func DecodeIDBKey(raw []byte) (*IDBKeyInfo, bool) {
	if !validateIDBKeyStructure(raw) {
		return nil, false
	}
	p, rem, _ := decodeIDBKeyPrefix(raw)
	info := &IDBKeyInfo{
		DatabaseID:     p.databaseID,
		ObjectStoreID:  p.objectStoreID,
		IndexID:        p.indexID,
		SequenceNumber: -1,
	}
	kind := p.kind()
	switch kind {
	case idbPrefixGlobalMeta:
		if !decodeIDBGlobalMetaInfo(info, rem) {
			return nil, false
		}
		return info, true
	case idbPrefixDatabaseMeta:
		if !decodeIDBDatabaseMetaInfo(info, rem) {
			return nil, false
		}
		return info, true
	case idbPrefixIndexData:
		if !decodeIDBIndexDataInfo(info, rem) {
			return nil, false
		}
		return info, true
	}
	name, isData := idbPrefixDataKindNames[kind]
	if !isData {
		return nil, false
	}
	txt, typ, _, ok := decodeIDBValueText(rem, 0)
	if !ok {
		return nil, false
	}
	info.Kind, info.UserKey, info.UserKeyType = name, txt, typ
	info.PrimaryKey, info.PrimaryKeyType = txt, typ
	return info, true
}
