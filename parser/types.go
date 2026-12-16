// Package parser implements a pure-Go, read-only forensic parser for LevelDB
// stores (.log WAL, .ldb/.sst SSTables, CURRENT, and MANIFEST-*).
//
// It scans WAL frames and SSTable blocks sequentially without invoking user
// comparators (recovering Chromium/Electron idb_cmp1 IndexedDB stores), operates
// directly over io.ReaderAt / NewSeekReaderAt without temporary directory copies,
// resynchronizes past corrupt frames or blocks while emitting byte-offset
// warnings, and reconciles record status against CURRENT and MANIFEST-*.
package parser

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
)

// Sentinel errors returned by single-file entrypoints.
var (
	ErrBadMagic           = errors.New("leveldb: invalid sstable magic")
	ErrCorruptFooter      = errors.New("leveldb: sstable smaller than 48-byte footer")
	ErrFileTooLarge       = errors.New("leveldb: file exceeds MaxFileSize")
	ErrUnsupportedRocksDB = errors.New("leveldb: unsupported RocksDB table format")
	ErrManifestFile       = errors.New("leveldb: MANIFEST/CURRENT metadata file; use ParseManifest")
)

const maxSequenceNumber uint64 = (1 << 56) - 1

const (
	defaultMaxBlockBytes         int64 = 16 << 20  // 16 MiB
	defaultMaxBatchBytes         int64 = 16 << 20  // 16 MiB
	defaultMaxFileSize           int64 = 256 << 20 // 256 MiB
	defaultMaxKeyBytes           int   = 1 << 20   // 1 MiB
	defaultMaxEntriesPerBlock    int   = 250_000
	defaultMaxBlockExpandedBytes int64 = 64 << 20  // 64 MiB
	defaultMaxFileExpandedBytes  int64 = 256 << 20 // 256 MiB
	defaultMaxBlocksPerTable     int   = 65_536
	defaultMaxKeyIndexBytes      int64 = 32 << 20 // 32 MiB exact-key liveness budget
	defaultMaxFiles              int   = 100_000
	defaultMaxWarningsPerFile    int   = 1_000
	defaultReadAheadBytes        int   = 256 << 10 // 256 KiB sequential read-ahead
)

// FileEntry describes a regular file inside a LevelDB store directory.
type FileEntry struct {
	Name string
	Size int64
}

// FileHandle is a read-only random-access handle returned by Store.Open.
type FileHandle interface {
	io.ReaderAt
	io.Closer
}

// Store abstracts a LevelDB directory so callers (such as Velociraptor VQL
// accessors over ntfs, raw_ntfs, vss, or zip) can stream stores directly
// without creating temporary local copies.
type Store interface {
	ListFiles() ([]FileEntry, error)
	Open(name string) (FileHandle, int64, error)
}

// RecordType is the raw 8-bit LevelDB internal value type.
type RecordType uint8

const (
	RecordTypeDeletion RecordType = 0
	RecordTypeValue    RecordType = 1
)

func (t RecordType) String() string {
	switch t {
	case RecordTypeDeletion:
		return "Deletion"
	case RecordTypeValue:
		return "Value"
	default:
		return "Unknown"
	}
}

// LivenessStatus classifies a recovered record relative to MANIFEST and
// sequence reconciliation.
type LivenessStatus string

const (
	StatusLive          LivenessStatus = "Live"
	StatusDeleted       LivenessStatus = "Deleted"
	StatusSuperseded    LivenessStatus = "Superseded"
	StatusOrphaned      LivenessStatus = "Orphaned"
	StatusIndeterminate LivenessStatus = "Indeterminate"
	StatusUnclassified  LivenessStatus = "Unclassified"
)

// Record represents a single physical LevelDB entry recovered from a WAL or SSTable.
// Key and Value are isolated, caller-owned byte slices.
// Level is meaningful (>= 0) only for SSTables with InManifest == true (-1 otherwise).
type Record struct {
	File          string
	FileNumber    uint64
	FileType      string // "log", "ldb", or "sst"
	Offset        int64  // Physical byte offset of WAL frame or SSTable data block
	BatchIndex    uint32 // 0-based entry index inside a WAL WriteBatch or SSTable data block
	Sequence      uint64
	SequenceValid bool
	Type          RecordType
	Status        LivenessStatus
	InManifest    bool
	Level         int
	Key           []byte
	Value         []byte
	CRCValid      bool
}

// Warning reports a non-fatal format corruption, truncation, or safety limit hit.
type Warning struct {
	Code   string
	File   string
	Offset int64
	Msg    string
}

// StoreSummary captures store-level metadata discovered during WalkStore.
type StoreSummary struct {
	CurrentManifest       string
	Comparator            string
	LogNumber             uint64
	PrevLogNumber         uint64
	NextFileNumber        uint64
	LastSequence          uint64
	ManifestIndeterminate bool
	ActiveSSTables        int
	ActiveLogs            int
	OrphanFiles           int
	RecordsEmitted        int64
	WarningsEmitted       int64
}

// Options controls parsing behavior and memory/CPU safety caps.
// A zero-value Options{} applies safe defaults automatically.
type Options struct {
	SkipChecksums         bool // Default false: verify Castagnoli CRC32C on frames and blocks
	SkipOrphans           bool // Default false: scan orphan .ldb/.sst/.log files as well
	RawOnly               bool // Default false: 2-pass liveness reconciliation; true: single-pass Unclassified
	MaxBlockBytes         int64
	MaxBatchBytes         int64
	MaxFileSize           int64
	MaxKeyBytes           int
	MaxEntriesPerBlock    int
	MaxBlockExpandedBytes int64
	MaxFileExpandedBytes  int64
	MaxBlocksPerTable     int
	MaxKeyIndexBytes      int64
	MaxFiles              int
	MaxWarningsPerFile    int
	ReadAheadBytes        int
	OnWarning             func(Warning)
}

func (o Options) withDefaults() Options {
	maxInt := int64(math.MaxInt)
	if o.MaxBlockBytes <= 0 {
		o.MaxBlockBytes = defaultMaxBlockBytes
	}
	if o.MaxBlockBytes > maxInt-5 {
		o.MaxBlockBytes = maxInt - 5
	}
	if o.MaxBatchBytes <= 0 {
		o.MaxBatchBytes = defaultMaxBatchBytes
	}
	if o.MaxBatchBytes > maxInt {
		o.MaxBatchBytes = maxInt
	}
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = defaultMaxFileSize
	}
	if o.MaxKeyBytes <= 0 {
		o.MaxKeyBytes = defaultMaxKeyBytes
	}
	if o.MaxEntriesPerBlock <= 0 {
		o.MaxEntriesPerBlock = defaultMaxEntriesPerBlock
	}
	if o.MaxBlockExpandedBytes <= 0 {
		o.MaxBlockExpandedBytes = defaultMaxBlockExpandedBytes
	}
	if o.MaxFileExpandedBytes <= 0 {
		o.MaxFileExpandedBytes = defaultMaxFileExpandedBytes
	}
	if o.MaxBlocksPerTable <= 0 {
		o.MaxBlocksPerTable = defaultMaxBlocksPerTable
	}
	if o.MaxKeyIndexBytes <= 0 {
		o.MaxKeyIndexBytes = defaultMaxKeyIndexBytes
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = defaultMaxFiles
	}
	if o.MaxWarningsPerFile <= 0 {
		o.MaxWarningsPerFile = defaultMaxWarningsPerFile
	}
	if o.ReadAheadBytes <= 0 {
		o.ReadAheadBytes = defaultReadAheadBytes
	}
	return o
}

type warningTracker struct {
	file   string
	limit  int
	count  int
	total  *int64
	onWarn func(Warning)
}

func newWarningTracker(file string, opts Options, total *int64) *warningTracker {
	return &warningTracker{
		file:   file,
		limit:  opts.MaxWarningsPerFile,
		total:  total,
		onWarn: opts.OnWarning,
	}
}

func (w *warningTracker) emit(code string, offset int64, msg string) {
	if w == nil || w.count >= w.limit {
		return
	}
	w.count++
	if w.total != nil {
		*w.total++
	}
	if w.onWarn != nil {
		w.onWarn(Warning{
			Code:   code,
			File:   w.file,
			Offset: offset,
			Msg:    msg,
		})
	}
}

func cloneKV(key, val []byte) ([]byte, []byte) {
	kLen := len(key)
	vLen := len(val)
	if kLen == 0 && vLen == 0 {
		if val == nil {
			return []byte{}, nil
		}
		return []byte{}, []byte{}
	}
	buf := make([]byte, kLen+vLen)
	copy(buf[:kLen], key)
	var outVal []byte
	if val != nil {
		copy(buf[kLen:], val)
		outVal = buf[kLen : kLen+vLen : kLen+vLen]
	}
	return buf[:kLen:kLen], outVal
}

func readUvarintBounded(data []byte, pos, limit int) (val uint64, newPos int, ok bool) {
	if pos < 0 || limit < pos || limit > len(data) {
		return 0, pos, false
	}
	v, n := binary.Uvarint(data[pos:limit])
	if n <= 0 {
		return 0, pos, false
	}
	return v, pos + n, true
}

type readAheadReader struct {
	r        io.ReaderAt
	fileSize int64
	buf      []byte
	bufStart int64
	bufLen   int
}

func newReadAheadReader(r io.ReaderAt, fileSize int64, window int) *readAheadReader {
	if window < 4096 {
		window = 4096
	}
	if fileSize > 0 && int64(window) > fileSize {
		window = int(fileSize)
	}
	return &readAheadReader{
		r:        r,
		fileSize: fileSize,
		buf:      make([]byte, window),
		bufStart: -1,
	}
}

func (ra *readAheadReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("leveldb: negative ReadAt offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if ra.fileSize >= 0 && off >= ra.fileSize {
		return 0, io.EOF
	}
	if len(p) > len(ra.buf)/2 {
		return readFullAt(ra.r, p, off)
	}
	if ra.bufStart >= 0 && off >= ra.bufStart {
		rel := off - ra.bufStart
		if rel < int64(ra.bufLen) && int64(len(p)) <= int64(ra.bufLen)-rel {
			copy(p, ra.buf[rel:rel+int64(len(p))])
			return len(p), nil
		}
	}
	want := len(ra.buf)
	if ra.fileSize >= 0 && ra.fileSize-off < int64(want) {
		want = int(ra.fileSize - off)
	}
	n, err := readFullAt(ra.r, ra.buf[:want], off)
	ra.bufStart = off
	ra.bufLen = n
	if n == 0 {
		if err == nil {
			err = io.EOF
		}
		return 0, err
	}
	copied := copy(p, ra.buf[:n])
	if copied < len(p) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return copied, err
	}
	return copied, nil
}

func readFullAt(r io.ReaderAt, p []byte, off int64) (int, error) {
	total := 0
	for total < len(p) {
		n, err := r.ReadAt(p[total:], off+int64(total))
		total += n
		if err != nil {
			if total == len(p) && errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
		if n == 0 {
			return total, io.ErrUnexpectedEOF
		}
	}
	return total, nil
}

type seekReaderAt struct {
	mu sync.Mutex
	r  io.ReadSeeker
}

func (s *seekReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("leveldb: negative ReadAt offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.r.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	n, err := io.ReadFull(s.r, p)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return n, io.EOF
	}
	return n, err
}

// NewSeekReaderAt adapts an io.ReadSeeker (such as Velociraptor's
// accessors.ReadSeekCloser over ntfs/vss/zip streams) into a concurrency-safe
// io.ReaderAt. If r already implements io.ReaderAt, it is returned directly.
func NewSeekReaderAt(r io.ReadSeeker) io.ReaderAt {
	if ra, ok := r.(io.ReaderAt); ok {
		return ra
	}
	return &seekReaderAt{r: r}
}
