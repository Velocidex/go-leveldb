package parser

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"time"

	"github.com/golang/snappy"
)

const (
	idbMaxDecompressedSSVBytes = 4 << 20 // 4 MiB per-record SSV payload ceiling
	idbMaxSSVDepth             = 64
	idbMaxSSVNodes             = 8192
	idbMaxBlobEntries          = 256
	idbBinaryPreviewBytes      = 64
	idbWindowsEpochMicrosDelta = 11644473600000000

	blinkVersionTag           byte = 0xFF
	blinkWrapperPseudoVersion byte = 0x11
	blinkWrapReplaceWithBlob  byte = 0x01
	blinkWrapCompressedSnappy byte = 0x02
	blinkTrailerOffsetTag     byte = 0xFE
	blinkTrailerRequiresIface byte = 0xA0
	v8VersionTag              byte = 0xFF
)

// IDBExternalObject describes a sidecar Blob, File, or FileSystemAccessHandle
// entry stored in an IndexedDB BlobEntry (index_id = 3) record.
type IDBExternalObject struct {
	Kind             string
	BlobNumber       int64
	MimeType         string
	Size             int64
	FileName         string
	LastModifiedUTC  string
	RelativeBlobPath string
}

// IDBValueInfo holds decoded metadata or Blink/V8 payload fields for a Chromium
// IndexedDB LevelDB record value.
type IDBValueInfo struct {
	RecordVersion int64
	HasVersion    bool
	WrapperMode   string
	BlinkVersion  int64
	V8Version     int64
	Value         any
	ExternalBlobs []IDBExternalObject
}

// DecodeIDBValue decodes a Chromium IndexedDB record value according to its
// parsed IDBKeyInfo namespace (metadata, ExistsEntry, IndexData, BlobEntry, or
// Blink/V8 ObjectStoreData). Returns nil when keyInfo is nil.
func DecodeIDBValue(keyInfo *IDBKeyInfo, raw []byte) *IDBValueInfo {
	if keyInfo == nil {
		return nil
	}
	if len(raw) == 0 {
		return &IDBValueInfo{WrapperMode: "empty"}
	}
	switch keyInfo.Kind {
	case "GlobalMetadata":
		return decodeIDBGlobalMetaValue(keyInfo.SubType, raw)
	case "DatabaseMetadata":
		return decodeIDBDatabaseMetaValue(keyInfo.SubType, raw)
	case "ExistsEntry":
		if v, ok := decodeIDBInt(raw); ok {
			return &IDBValueInfo{
				RecordVersion: v,
				HasVersion:    true,
				WrapperMode:   "exists",
				Value:         v,
			}
		}
	case "IndexData":
		if ver, rem, ok := decodeIDBVarInt(raw); ok {
			out := &IDBValueInfo{
				RecordVersion: ver,
				HasVersion:    true,
				WrapperMode:   "index",
			}
			if tail, valid := validateEncodedIDBKey(rem, 0); valid && len(tail) == 0 {
				if pk, _, _, decoded := decodeIDBValueText(rem, 0); decoded {
					out.Value = pk
				}
			}
			return out
		}
	case "BlobEntry":
		if blobs, ok := decodeIDBExternalObjects(keyInfo.DatabaseID, raw); ok {
			return &IDBValueInfo{
				WrapperMode:   "blob_entry",
				ExternalBlobs: blobs,
				Value:         blobs,
			}
		}
	case "ObjectStoreData":
		return decodeIDBObjectStoreValue(raw)
	}
	return &IDBValueInfo{
		WrapperMode: "raw_hex",
		Value:       boundedHexPreview(raw),
	}
}

func boundedHexPreview(b []byte) string {
	if len(b) <= idbBinaryPreviewBytes {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("%s...(%d bytes)", hex.EncodeToString(b[:idbBinaryPreviewBytes]), len(b))
}

func decodeIDBGlobalMetaValue(subType string, raw []byte) *IDBValueInfo {
	switch subType {
	case "SchemaVersion", "MaxDatabaseId", "DataVersion",
		"EarliestSweepTime", "EarliestCompactionTime", "DatabaseName":
		if v, ok := decodeIDBInt(raw); ok {
			return &IDBValueInfo{WrapperMode: "metadata", Value: v}
		}
	case "RecoveryBlobJournal", "ActiveBlobJournal":
		if items, ok := decodeIDBBlobJournal(raw); ok {
			return &IDBValueInfo{WrapperMode: "blob_journal", Value: items}
		}
	}
	return &IDBValueInfo{WrapperMode: "raw_hex", Value: boundedHexPreview(raw)}
}

func decodeIDBBlobJournal(raw []byte) ([]map[string]any, bool) {
	rem := raw
	var items []map[string]any
	for len(rem) > 0 && len(items) < idbMaxBlobEntries {
		dbID, next, ok := decodeIDBVarInt(rem)
		if !ok {
			return nil, false
		}
		blobU, next, ok := decodeIDBUvarint(next)
		if !ok {
			return nil, false
		}
		rem = next
		blobNum := int64(blobU)
		if blobU == math.MaxUint64 {
			blobNum = -1
		} else if blobU > math.MaxInt64 {
			return nil, false
		}
		items = append(items, map[string]any{
			"database_id": dbID,
			"blob_number": blobNum,
		})
	}
	return items, len(rem) == 0
}

func decodeIDBKeyPathValue(raw []byte) (any, bool) {
	if len(raw) < 3 || raw[0] != 0 || raw[1] != 0 {
		if len(raw)%2 != 0 {
			return nil, false
		}
		return decodeUTF16BE(raw), true
	}
	switch raw[2] {
	case 0:
		if len(raw) != 3 {
			return nil, false
		}
		return nil, true
	case 1:
		s, rem, ok := decodeIDBString(raw[3:])
		if !ok || len(rem) != 0 {
			return nil, false
		}
		return s, true
	case 2:
		cnt, rem, ok := decodeIDBVarInt(raw[3:])
		if !ok || cnt < 0 || cnt > int64(len(rem)) {
			return nil, false
		}
		arr := make([]string, 0, min(int(cnt), 64))
		for i := int64(0); i < cnt; i++ {
			var elem string
			elem, rem, ok = decodeIDBString(rem)
			if !ok {
				return nil, false
			}
			arr = append(arr, elem)
		}
		if len(rem) != 0 {
			return nil, false
		}
		return arr, true
	default:
		return nil, false
	}
}

func decodeIDBDatabaseMetaValue(subType string, raw []byte) *IDBValueInfo {
	switch subType {
	case "OriginName", "DatabaseName", "UserStringVersion",
		"ObjectStoreMetaData.Name", "IndexMetaData.Name":
		if len(raw)%2 == 0 {
			return &IDBValueInfo{WrapperMode: "metadata", Value: decodeUTF16BE(raw)}
		}
	case "ObjectStoreMetaData.KeyPath", "IndexMetaData.KeyPath":
		if kp, ok := decodeIDBKeyPathValue(raw); ok {
			return &IDBValueInfo{WrapperMode: "metadata", Value: kp}
		}
	case "UserVersion", "BlobKeyGeneratorCurrentNumber":
		if v, rem, ok := decodeIDBVarInt(raw); ok && len(rem) == 0 {
			return &IDBValueInfo{WrapperMode: "metadata", Value: v}
		}
	case "MaxObjectStoreId", "ObjectStoreName", "IndexName",
		"ObjectStoreMetaData.AutoIncrement", "ObjectStoreMetaData.Evictable",
		"ObjectStoreMetaData.LastVersion", "ObjectStoreMetaData.MaxIndexId",
		"ObjectStoreMetaData.HasKeyPath", "ObjectStoreMetaData.KeyGeneratorCurrentNumber",
		"IndexMetaData.Unique", "IndexMetaData.MultiEntry":
		if v, ok := decodeIDBInt(raw); ok {
			return &IDBValueInfo{WrapperMode: "metadata", Value: v}
		}
	}
	return &IDBValueInfo{WrapperMode: "raw_hex", Value: boundedHexPreview(raw)}
}

func decodeIDBExternalObjects(dbID int64, raw []byte) ([]IDBExternalObject, bool) {
	rem := raw
	var out []IDBExternalObject
	for len(rem) > 0 && len(out) < idbMaxBlobEntries {
		kindByte := rem[0]
		rem = rem[1:]
		switch kindByte {
		case 0, 1:
			var (
				blobNum, size int64
				mime          string
				ok            bool
			)
			blobNum, rem, ok = decodeIDBVarInt(rem)
			if !ok {
				return nil, false
			}
			mime, rem, ok = decodeIDBString(rem)
			if !ok {
				return nil, false
			}
			size, rem, ok = decodeIDBVarInt(rem)
			if !ok {
				return nil, false
			}
			entry := IDBExternalObject{
				Kind:       "Blob",
				BlobNumber: blobNum,
				MimeType:   mime,
				Size:       size,
			}
			if dbID > 0 && blobNum >= 0 {
				entry.RelativeBlobPath = fmt.Sprintf("%x/%02x/%x", dbID, (blobNum>>8)&0xff, blobNum)
			}
			if kindByte == 1 {
				entry.Kind = "File"
				var fname string
				var winUS int64
				fname, rem, ok = decodeIDBString(rem)
				if !ok {
					return nil, false
				}
				winUS, rem, ok = decodeIDBVarInt(rem)
				if !ok {
					return nil, false
				}
				entry.FileName = fname
				entry.LastModifiedUTC = time.UnixMicro(winUS - idbWindowsEpochMicrosDelta).UTC().Format(time.RFC3339)
			}
			out = append(out, entry)
		case 2:
			var ok bool
			_, rem, ok = decodeIDBLenBytes(rem, 1)
			if !ok {
				return nil, false
			}
			out = append(out, IDBExternalObject{Kind: "FileSystemAccessHandle"})
		default:
			return nil, false
		}
	}
	return out, len(rem) == 0
}

func decodeIDBObjectStoreValue(raw []byte) *IDBValueInfo {
	ver, payload, ok := decodeIDBVarInt(raw)
	if !ok {
		return &IDBValueInfo{WrapperMode: "raw_hex", Value: boundedHexPreview(raw)}
	}
	out := &IDBValueInfo{
		RecordVersion: ver,
		HasVersion:    true,
		WrapperMode:   "raw_ssv",
	}
	if len(payload) >= 3 && payload[0] == blinkVersionTag && payload[1] == blinkWrapperPseudoVersion {
		switch payload[2] {
		case blinkWrapReplaceWithBlob:
			if bSize, rem, ok := decodeIDBVarInt(payload[3:]); ok {
				if bIdx, _, ok := decodeIDBVarInt(rem); ok {
					out.WrapperMode = "blob_wrapped"
					out.Value = map[string]any{
						"_blob_wrapped": true,
						"blob_size":     bSize,
						"blob_index":    bIdx,
					}
					return out
				}
			}
		case blinkWrapCompressedSnappy:
			comp := payload[3:]
			dLen, err := snappy.DecodedLen(comp)
			if err != nil || dLen < 0 || dLen > idbMaxDecompressedSSVBytes {
				out.WrapperMode = "snappy_oversize_or_corrupt"
				out.Value = boundedHexPreview(payload)
				return out
			}
			dec, err := snappy.Decode(nil, comp)
			if err != nil {
				out.WrapperMode = "snappy_corrupt"
				out.Value = boundedHexPreview(payload)
				return out
			}
			payload = dec
			out.WrapperMode = "snappy_ssv"
		}
	}
	decodeBlinkAndV8SSV(out, payload)
	return out
}

func decodeBlinkAndV8SSV(out *IDBValueInfo, payload []byte) {
	if len(payload) > idbMaxDecompressedSSVBytes {
		out.WrapperMode = "ssv_oversize"
		out.Value = boundedHexPreview(payload)
		return
	}
	if len(payload) < 2 || payload[0] != blinkVersionTag {
		out.Value = boundedHexPreview(payload)
		return
	}
	blinkVer, rest, ok := decodeIDBVarInt(payload[1:])
	if !ok {
		out.Value = boundedHexPreview(payload)
		return
	}
	out.BlinkVersion = blinkVer
	pos := len(payload) - len(rest)
	v8Limit := len(payload)

	if blinkVer >= 21 && pos < len(payload) && payload[pos] == blinkTrailerOffsetTag {
		if pos+13 > len(payload) {
			out.Value = boundedHexPreview(payload)
			return
		}
		trOff := binary.BigEndian.Uint64(payload[pos+1 : pos+9])
		trSize := binary.BigEndian.Uint32(payload[pos+9 : pos+13])
		pos += 13
		if trSize > 0 {
			n := uint64(len(payload))
			if trOff < uint64(pos) || trOff >= n || uint64(trSize) > n-trOff || payload[trOff] != blinkTrailerRequiresIface {
				out.Value = boundedHexPreview(payload)
				return
			}
			v8Limit = int(trOff)
		}
	}

	// Separate 0xFF V8 envelope requires Blink >= 16 (Chrome 58+,
	// kMinVersionForSeparateEnvelope in v8_script_value_deserializer.cc);
	// pre-v16 Blink interleaved incompatible legacy tags and falls back to hex.
	for pos < v8Limit && payload[pos] == 0x00 {
		pos++
	}
	if blinkVer < 16 || pos+1 >= v8Limit || payload[pos] != v8VersionTag {
		out.Value = boundedHexPreview(payload)
		return
	}
	v8Ver, v8Body, ok := decodeIDBVarInt(payload[pos+1 : v8Limit])
	if !ok {
		out.Value = boundedHexPreview(payload)
		return
	}
	out.V8Version = v8Ver
	d := &ssvDecoder{buf: v8Body, v8Ver: v8Ver}
	val := d.readValue(0)
	if d.err {
		out.Value = boundedHexPreview(payload)
		return
	}
	out.Value = val
}

type ssvArrayBufferMarker struct {
	preview    string
	byteLen    int
	maxByteLen uint64
	resizable  bool
}

// ssvDecoder reads V8 ValueSerializer payloads using a sticky error state: once
// err is set, subsequent reads short-circuit until the top-level caller checks
// d.err and falls back to a hex preview.
type ssvDecoder struct {
	buf   []byte
	pos   int
	v8Ver int64
	nodes int
	refs  []any
	err   bool
}

func (d *ssvDecoder) stepNode() bool {
	if d.err {
		return false
	}
	d.nodes++
	if d.nodes > idbMaxSSVNodes {
		d.err = true
		return false
	}
	return true
}

func (d *ssvDecoder) skipPadding() {
	if d.err {
		return
	}
	for d.pos < len(d.buf) && d.buf[d.pos] == 0x00 {
		d.pos++
	}
}

func (d *ssvDecoder) readByte() byte {
	if d.err || d.pos >= len(d.buf) {
		d.err = true
		return 0
	}
	b := d.buf[d.pos]
	d.pos++
	return b
}

func (d *ssvDecoder) readUvarint() uint64 {
	if d.err || d.pos >= len(d.buf) {
		d.err = true
		return 0
	}
	v, n := binary.Uvarint(d.buf[d.pos:])
	if n <= 0 {
		d.err = true
		return 0
	}
	d.pos += n
	return v
}

func (d *ssvDecoder) readBytes(n int) []byte {
	if d.err || n < 0 || n > len(d.buf)-d.pos {
		d.err = true
		return nil
	}
	s := d.buf[d.pos : d.pos+n]
	d.pos += n
	return s
}

func (d *ssvDecoder) readSliceU64(uLen uint64) []byte {
	if d.err || uLen > uint64(len(d.buf)-d.pos) {
		d.err = true
		return nil
	}
	return d.readBytes(int(uLen))
}

func (d *ssvDecoder) readDouble() float64 {
	b := d.readBytes(8)
	if d.err {
		return 0
	}
	return math.Float64frombits(binary.LittleEndian.Uint64(b))
}

func (d *ssvDecoder) readZigZagInt32() int64 {
	zz := d.readUvarint()
	if d.err || zz > math.MaxUint32 {
		d.err = true
		return 0
	}
	return int64(int32(zz>>1) ^ -int32(zz&1))
}

func (d *ssvDecoder) readUint32() int64 {
	u := d.readUvarint()
	if d.err || u > math.MaxUint32 {
		d.err = true
		return 0
	}
	return int64(u)
}

func formatSafeJSONFloat(v float64) any {
	if math.IsNaN(v) {
		return "NaN"
	}
	if math.IsInf(v, 1) {
		return "Infinity"
	}
	if math.IsInf(v, -1) {
		return "-Infinity"
	}
	return v
}

func formatSSVScalarKey(k any) (string, bool) {
	switch v := k.(type) {
	case string:
		return v, true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return formatECMANumber(v), true
	default:
		return "", false
	}
}

func decodeUTF16LEString(b []byte) string {
	return decodeUTF16(b, false)
}

func (d *ssvDecoder) addRef(v any) int {
	id := len(d.refs)
	d.refs = append(d.refs, v)
	return id
}

func (d *ssvDecoder) maybeWrapArrayBufferView(backing ssvArrayBufferMarker) any {
	d.skipPadding()
	if d.err || d.pos >= len(d.buf) || d.buf[d.pos] != 'V' {
		if backing.resizable {
			return map[string]any{
				"_type":           "ResizableArrayBuffer",
				"byte_length":     backing.byteLen,
				"max_byte_length": backing.maxByteLen,
				"preview_hex":     backing.preview,
			}
		}
		return map[string]any{
			"_type":       "ArrayBuffer",
			"byte_length": backing.byteLen,
			"preview_hex": backing.preview,
		}
	}
	d.pos++
	sub := d.readByte()
	bOff := d.readUvarint()
	bLen := d.readUvarint()
	if d.v8Ver >= 14 {
		_ = d.readUvarint()
	}
	if d.err {
		return nil
	}
	view := map[string]any{
		"_type":       "ArrayBufferView",
		"view_tag":    string(sub),
		"byte_offset": bOff,
		"byte_length": bLen,
		"preview_hex": backing.preview,
	}
	d.addRef(view)
	return view
}

func (d *ssvDecoder) readStringByTag(tag byte) string {
	raw := d.readSliceU64(d.readUvarint())
	if d.err {
		return ""
	}
	switch tag {
	case '"':
		high := 0
		for _, c := range raw {
			if c >= 0x80 {
				high++
			}
		}
		if high == 0 {
			return string(raw)
		}
		buf := make([]byte, len(raw)+high)
		w := 0
		for _, c := range raw {
			if c < 0x80 {
				buf[w] = c
				w++
			} else {
				buf[w] = 0xC0 | (c >> 6)
				buf[w+1] = 0x80 | (c & 0x3F)
				w += 2
			}
		}
		return string(buf)
	case 'S':
		return string(raw)
	case 'c':
		if len(raw)%2 != 0 {
			d.err = true
			return ""
		}
		return decodeUTF16LEString(raw)
	default:
		d.err = true
		return ""
	}
}

func (d *ssvDecoder) readValue(depth int) any {
	if depth > idbMaxSSVDepth {
		d.err = true
		return nil
	}
	if !d.stepNode() {
		return nil
	}
	d.skipPadding()
	tag := d.readByte()
	if d.err {
		return nil
	}

	switch tag {
	case '0', '_', '-': // null, undefined, or holey DenseJSArray hole
		return nil
	case 'T':
		return true
	case 'F':
		return false
	case 'I':
		return d.readZigZagInt32()
	case 'U':
		return d.readUint32()
	case 'N':
		v := d.readDouble()
		if d.err {
			return nil
		}
		return formatSafeJSONFloat(v)
	case 'Z':
		return d.readBigInt(false)
	case '"', 'S', 'c':
		return d.readStringByTag(tag)
	case 'D':
		ms := d.readDouble()
		if d.err {
			return nil
		}
		out := formatSafeJSONFloat(ms)
		if !math.IsNaN(ms) && !math.IsInf(ms, 0) && ms <= 1e16 && ms >= -1e16 {
			out = time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339Nano)
		}
		d.addRef(out)
		return out
	case 'n':
		v := d.readDouble()
		if d.err {
			return nil
		}
		out := formatSafeJSONFloat(v)
		d.addRef(out)
		return out
	case 'y', 'x': // kTrueObject ('y') / kFalseObject ('x')
		out := tag == 'y'
		d.addRef(out)
		return out
	case 'z': // kBigIntObject ('z')
		return d.readBigInt(true)
	case 's':
		d.skipPadding()
		s := d.readStringByTag(d.readByte())
		if d.err {
			return nil
		}
		d.addRef(s)
		return s
	case 'R':
		d.skipPadding()
		pat := d.readStringByTag(d.readByte())
		flags := d.readUvarint()
		if d.err {
			return nil
		}
		out := fmt.Sprintf("/%s/(flags=%d)", pat, flags)
		d.addRef(out)
		return out
	case 'o':
		return d.readJSObject(depth)
	case 'A':
		return d.readDenseArray(depth)
	case 'a':
		return d.readSparseArray(depth)
	case ';':
		return d.readJSMap(depth)
	case '\'':
		return d.readJSSet(depth)
	case 'B':
		return d.readArrayBuffer(false)
	case '~':
		return d.readArrayBuffer(true)
	case 'r':
		return d.readJSError(depth)
	case '^':
		refID := d.readUvarint()
		if d.err || refID >= uint64(len(d.refs)) {
			d.err = true
			return nil
		}
		switch target := d.refs[refID].(type) {
		case ssvArrayBufferMarker:
			return d.maybeWrapArrayBufferView(target)
		case bool, int64, float64:
			return target
		case string:
			if len(target) <= 256 {
				return target
			}
		}
		return map[string]any{"$ref": refID}
	case '\\':
		return d.readHostObject()
	default:
		d.err = true
		return nil
	}
}

func (d *ssvDecoder) readBigInt(boxed bool) any {
	bf := d.readUvarint()
	uLen := bf >> 1
	if d.err || uLen > uint64(len(d.buf)-d.pos) {
		d.err = true
		return nil
	}
	raw := d.readBytes(int(uLen))
	if d.err {
		return nil
	}
	be := make([]byte, len(raw))
	for i := range raw {
		be[len(raw)-1-i] = raw[i]
	}
	var s string
	if len(raw) > 256 {
		prefix := "0x"
		if bf&1 != 0 {
			prefix = "-0x"
		}
		s = prefix + boundedHexPreview(be)
	} else {
		z := new(big.Int).SetBytes(be)
		if bf&1 != 0 && z.Sign() > 0 {
			z.Neg(z)
		}
		s = z.String()
	}
	if boxed {
		d.addRef(s)
	}
	return s
}

// readPropertyKey decodes a V8 JSObject or JSArray own property name. V8 only
// serializes String or numeric index tags in property-key position; rejecting
// compound tags upfront prevents O(depth * len) map-key amplification.
func (d *ssvDecoder) readPropertyKey() string {
	if !d.stepNode() {
		return ""
	}
	d.skipPadding()
	tag := d.readByte()
	if d.err {
		return ""
	}
	switch tag {
	case '"', 'S', 'c':
		return d.readStringByTag(tag)
	case 'I':
		return strconv.FormatInt(d.readZigZagInt32(), 10)
	case 'U':
		return strconv.FormatInt(d.readUint32(), 10)
	case 'N':
		v := d.readDouble()
		if d.err {
			return ""
		}
		return formatECMANumber(v)
	default:
		d.err = true
		return ""
	}
}

func (d *ssvDecoder) readJSProperties(depth int, endTag byte) (map[string]any, uint64) {
	var props map[string]any
	var count uint64
	for !d.err {
		d.skipPadding()
		if d.pos >= len(d.buf) {
			d.err = true
			return nil, 0
		}
		if d.buf[d.pos] == endTag {
			d.pos++
			return props, count
		}
		k := d.readPropertyKey()
		v := d.readValue(depth + 1)
		if d.err {
			return nil, 0
		}
		if props == nil {
			props = make(map[string]any)
		}
		props[k] = v
		count++
	}
	return nil, 0
}

func (d *ssvDecoder) readJSObject(depth int) any {
	obj := make(map[string]any)
	refIdx := d.addRef(obj)
	props, count := d.readJSProperties(depth, '{')
	if expected := d.readUvarint(); d.err || expected != count {
		d.err = true
		return nil
	}
	if props != nil {
		obj = props
		d.refs[refIdx] = obj
	}
	return obj
}

func (d *ssvDecoder) readDenseArray(depth int) any {
	length := d.readUvarint()
	if d.err || length > idbMaxSSVNodes {
		d.err = true
		return nil
	}
	arr := make([]any, 0, min(int(length), 64))
	refIdx := d.addRef(nil)
	for i := uint64(0); i < length; i++ {
		elem := d.readValue(depth + 1)
		if d.err {
			return nil
		}
		arr = append(arr, elem)
	}
	extra, numProps := d.readJSProperties(depth, '$')
	gotProps := d.readUvarint()
	gotLen := d.readUvarint()
	if d.err || gotProps != numProps || gotLen != length {
		d.err = true
		return nil
	}
	var out any = arr
	if extra != nil {
		out = map[string]any{"items": arr, "properties": extra}
	}
	d.refs[refIdx] = out
	return out
}

func (d *ssvDecoder) readSparseArray(depth int) any {
	length := d.readUvarint()
	if d.err {
		return nil
	}
	refIdx := d.addRef(nil)
	entries, numPairs := d.readJSProperties(depth, '@')
	gotPairs := d.readUvarint()
	gotLen := d.readUvarint()
	if d.err || gotPairs != numPairs || gotLen != length {
		d.err = true
		return nil
	}
	if entries == nil {
		entries = make(map[string]any)
	}
	out := map[string]any{"length": length, "entries": entries}
	d.refs[refIdx] = out
	return out
}

func (d *ssvDecoder) readJSMap(depth int) any {
	type mapPair struct {
		key any
		str string
		val any
	}
	refIdx := d.addRef(nil)
	var pairs []mapPair
	allScalar := true
	var entries uint64
	for !d.err {
		d.skipPadding()
		if d.pos >= len(d.buf) {
			d.err = true
			return nil
		}
		if d.buf[d.pos] == ':' {
			d.pos++
			break
		}
		k := d.readValue(depth + 1)
		v := d.readValue(depth + 1)
		if d.err {
			return nil
		}
		sk, ok := formatSSVScalarKey(k)
		if !ok {
			allScalar = false
		}
		pairs = append(pairs, mapPair{key: k, str: sk, val: v})
		entries += 2
	}
	if got := d.readUvarint(); d.err || got != entries {
		d.err = true
		return nil
	}
	if allScalar {
		m := make(map[string]any, len(pairs))
		for _, p := range pairs {
			m[p.str] = p.val
		}
		if len(m) == len(pairs) {
			d.refs[refIdx] = m
			return m
		}
	}
	list := make([]map[string]any, len(pairs))
	for i, p := range pairs {
		list[i] = map[string]any{"key": p.key, "value": p.val}
	}
	d.refs[refIdx] = list
	return list
}

func (d *ssvDecoder) readJSSet(depth int) any {
	var items []any
	refIdx := d.addRef(nil)
	var count uint64
	for !d.err {
		d.skipPadding()
		if d.pos >= len(d.buf) {
			d.err = true
			return nil
		}
		if d.buf[d.pos] == ',' {
			d.pos++
			break
		}
		elem := d.readValue(depth + 1)
		if d.err {
			return nil
		}
		items = append(items, elem)
		count++
	}
	if got := d.readUvarint(); d.err || got != count {
		d.err = true
		return nil
	}
	d.refs[refIdx] = items
	return items
}

func (d *ssvDecoder) readArrayBuffer(resizable bool) any {
	byteLen := d.readUvarint()
	var maxByteLen uint64
	if resizable {
		maxByteLen = d.readUvarint()
		if !d.err && byteLen > maxByteLen {
			d.err = true
			return nil
		}
	}
	raw := d.readSliceU64(byteLen)
	if d.err {
		return nil
	}
	marker := ssvArrayBufferMarker{
		preview:    boundedHexPreview(raw),
		byteLen:    len(raw),
		maxByteLen: maxByteLen,
		resizable:  resizable,
	}
	d.addRef(marker)
	return d.maybeWrapArrayBufferView(marker)
}

// readJSError decodes V8 ValueSerializer::WriteJSError ('r') records
// (v8/src/objects/value-serializer.cc ErrorTag subtags).
func (d *ssvDecoder) readJSError(depth int) any {
	refIdx := d.addRef(nil)
	out := map[string]any{"_type": "Error", "name": "Error"}
	for !d.err {
		switch d.readByte() {
		case 'E':
			out["name"] = "EvalError"
		case 'R':
			out["name"] = "RangeError"
		case 'F':
			out["name"] = "ReferenceError"
		case 'S':
			out["name"] = "SyntaxError"
		case 'T':
			out["name"] = "TypeError"
		case 'U':
			out["name"] = "URIError"
		case 'm':
			d.skipPadding()
			out["message"] = d.readStringByTag(d.readByte())
		case 's':
			d.skipPadding()
			out["stack"] = d.readStringByTag(d.readByte())
		case 'c':
			out["cause"] = d.readValue(depth + 1)
		case '.':
			if d.err {
				return nil
			}
			d.refs[refIdx] = out
			return out
		default:
			d.err = true
			return nil
		}
	}
	return nil
}

func (d *ssvDecoder) readHostObject() any {
	switch tag := d.readByte(); tag {
	case 'i', 'e':
		idx := d.readUvarint()
		if d.err {
			return nil
		}
		kind := "BlobIndex"
		if tag == 'e' {
			kind = "FileIndex"
		}
		out := map[string]any{"_host": kind, "index": idx}
		d.addRef(out)
		return out
	case 'n', 'N': // Blink FileSystemFileHandle ('n') / FileSystemDirectoryHandle ('N')
		nameBytes := d.readSliceU64(d.readUvarint())
		idx := d.readUvarint()
		if d.err {
			return nil
		}
		kind := "FileSystemFileHandle"
		if tag == 'N' {
			kind = "FileSystemDirectoryHandle"
		}
		out := map[string]any{"_host": kind, "name": string(nameBytes), "index": idx}
		d.addRef(out)
		return out
	case 'L':
		n := d.readUvarint()
		if d.err || n > idbMaxBlobEntries {
			d.err = true
			return nil
		}
		idxs := make([]uint64, 0, n)
		for i := uint64(0); i < n; i++ {
			v := d.readUvarint()
			if d.err {
				return nil
			}
			idxs = append(idxs, v)
		}
		out := map[string]any{"_host": "FileList", "indices": idxs}
		d.addRef(out)
		return out
	case 'K':
		return d.readCryptoKeySummary()
	default:
		d.err = true
		return nil
	}
}

func (d *ssvDecoder) readCryptoKeySummary() any {
	sub := d.readByte()
	if d.err {
		return nil
	}
	summary := map[string]any{"_host": "CryptoKey", "subtag": int(sub)}
	switch sub {
	case 1: // AES
		summary["algorithm_id"] = d.readUvarint()
		summary["key_bytes"] = d.readUvarint()
	case 2: // HMAC
		summary["key_bytes"] = d.readUvarint()
		summary["hash_id"] = d.readUvarint()
	case 4: // RSA
		summary["algorithm_id"] = d.readUvarint()
		summary["key_type"] = d.readUvarint()
		summary["modulus_bits"] = d.readUvarint()
		_ = d.readSliceU64(d.readUvarint())
		summary["hash_id"] = d.readUvarint()
	case 5: // EC
		summary["algorithm_id"] = d.readUvarint()
		summary["key_type"] = d.readUvarint()
		summary["named_curve"] = d.readUvarint()
	case 6: // HKDF / PBKDF2
		summary["algorithm_id"] = d.readUvarint()
	case 7, 8, 9: // Ed25519 / X25519 / Modern
		summary["algorithm_id"] = d.readUvarint()
		summary["key_type"] = d.readUvarint()
	default:
		d.err = true
		return nil
	}
	usages := d.readUvarint()
	kdLen := d.readUvarint()
	_ = d.readSliceU64(kdLen)
	if d.err {
		return nil
	}
	summary["extractable"] = (usages & 0x01) != 0
	summary["usages_mask"] = usages
	summary["key_data_bytes"] = kdLen
	d.addRef(summary)
	return summary
}
