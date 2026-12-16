package parser

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Exact Google LevelDB VersionEdit tags (db/version_edit.cc).
const (
	veTagComparator     = 1
	veTagLogNumber      = 2
	veTagNextFileNumber = 3
	veTagLastSequence   = 4
	veTagCompactPointer = 5 // level (varint32) + internal_key (len-prefixed slice)
	veTagDeletedFile    = 6 // level (varint32) + file_number (varint64)
	veTagNewFile        = 7 // level (varint32) + file_number (varint64) + file_size (varint64) + smallest + largest
	veTagPrevLogNumber  = 9 // varint64
)

const (
	maxCurrentFileBytes  = 4096
	maxComparatorNameLen = 1024
	maxActiveFilesMap    = 500_000
)

// ManifestState captures the replayed active table and log pointers from a
// LevelDB MANIFEST-* file.
type ManifestState struct {
	ManifestFile   string
	Comparator     string
	LogNumber      uint64
	PrevLogNumber  uint64
	NextFileNumber uint64
	LastSequence   uint64
	ActiveFiles    map[uint64]int // SSTable fileNumber -> level
	Indeterminate  bool
}

// ParseManifest replays a single MANIFEST-* file using standard LevelDB WAL
// framing and VersionEdit decoding.
func ParseManifest(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	fileName string,
	opts Options,
) (*ManifestState, error) {
	opts = opts.withDefaults()
	warn := newWarningTracker(fileName, opts, nil)
	return parseManifestInternal(ctx, r, size, fileName, opts, warn)
}

func parseManifestInternal(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	fileName string,
	opts Options,
	warn *warningTracker,
) (*ManifestState, error) {
	st := &ManifestState{
		ManifestFile: fileName,
		ActiveFiles:  make(map[uint64]int),
	}

	// Track whether any WAL frame warning fired inside this MANIFEST.
	var walIssues bool
	wrappedWarn := &warningTracker{
		file:  fileName,
		limit: opts.MaxWarningsPerFile,
		total: warn.total,
		onWarn: func(w Warning) {
			walIssues = true
			if warn.onWarn != nil {
				warn.onWarn(w)
			}
		},
	}

	var editsApplied int
	err := walkWALFrames(ctx, r, size, 0, false, opts, wrappedWarn, func(frameOff int64, payload []byte, crcValid bool) error {
		editsApplied++
		if !crcValid {
			st.Indeterminate = true
		}
		if !applyVersionEdit(payload, frameOff, st, opts, warn) {
			st.Indeterminate = true
		}
		return nil
	})
	if err != nil {
		st.Indeterminate = true
		return st, err
	}
	if editsApplied == 0 {
		warn.emit("MANIFEST_EMPTY", 0, "MANIFEST contains no VersionEdit records")
		st.Indeterminate = true
	}
	if walIssues {
		st.Indeterminate = true
	}
	return st, nil
}

type newFileEdit struct {
	level   int
	fileNum uint64
}

func readLenPrefixedSlice(data []byte, pos, limit int, maxLen uint64) ([]byte, int, bool) {
	l, p1, ok := readUvarintBounded(data, pos, limit)
	if !ok || l > maxLen || l > uint64(limit-p1) {
		return nil, pos, false
	}
	return data[p1 : p1+int(l)], p1 + int(l), true
}

func applyVersionEdit(
	data []byte,
	frameOff int64,
	st *ManifestState,
	opts Options,
	warn *warningTracker,
) bool {
	pos := 0
	limit := len(data)
	var (
		deleted []uint64
		added   []newFileEdit
		clean   = true
	)

	for pos < limit {
		tag, p1, ok := readUvarintBounded(data, pos, limit)
		if !ok {
			warn.emit("MANIFEST_CORRUPT_TAG", frameOff, "failed to decode VersionEdit tag varint")
			clean = false
			break
		}
		pos = p1

		switch tag {
		case veTagComparator:
			raw, p2, ok := readLenPrefixedSlice(data, pos, limit, maxComparatorNameLen)
			if !ok {
				warn.emit("MANIFEST_CORRUPT_COMPARATOR", frameOff, "corrupt or oversized comparator name")
				clean = false
				pos = limit
				continue
			}
			st.Comparator = string(raw)
			pos = p2

		case veTagLogNumber:
			v, p2, ok := readUvarintBounded(data, pos, limit)
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kLogNumber")
				clean = false
				pos = limit
				continue
			}
			st.LogNumber = v
			pos = p2

		case veTagNextFileNumber:
			v, p2, ok := readUvarintBounded(data, pos, limit)
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kNextFileNumber")
				clean = false
				pos = limit
				continue
			}
			st.NextFileNumber = v
			pos = p2

		case veTagLastSequence:
			v, p2, ok := readUvarintBounded(data, pos, limit)
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kLastSequence")
				clean = false
				pos = limit
				continue
			}
			st.LastSequence = v
			pos = p2

		case veTagCompactPointer:
			_, p2, ok := readUvarintBounded(data, pos, limit) // level
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kCompactPointer level")
				clean = false
				pos = limit
				continue
			}
			_, p3, ok := readLenPrefixedSlice(data, p2, limit, uint64(opts.MaxKeyBytes))
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kCompactPointer key")
				clean = false
				pos = limit
				continue
			}
			pos = p3

		case veTagDeletedFile:
			lvl, p2, ok := readUvarintBounded(data, pos, limit)
			if !ok || lvl > 1024 {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "invalid kDeletedFile level")
				clean = false
				pos = limit
				continue
			}
			fnum, p3, ok := readUvarintBounded(data, p2, limit)
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kDeletedFile number")
				clean = false
				pos = limit
				continue
			}
			deleted = append(deleted, fnum)
			pos = p3

		case veTagNewFile:
			lvl, p2, ok := readUvarintBounded(data, pos, limit)
			if !ok || lvl > 1024 {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "invalid kNewFile level")
				clean = false
				pos = limit
				continue
			}
			fnum, p3, ok := readUvarintBounded(data, p2, limit)
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kNewFile number")
				clean = false
				pos = limit
				continue
			}
			_, p4, ok := readUvarintBounded(data, p3, limit) // file_size
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kNewFile size")
				clean = false
				pos = limit
				continue
			}
			_, p5, ok := readLenPrefixedSlice(data, p4, limit, uint64(opts.MaxKeyBytes)) // smallest
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kNewFile smallest key")
				clean = false
				pos = limit
				continue
			}
			_, p6, ok := readLenPrefixedSlice(data, p5, limit, uint64(opts.MaxKeyBytes)) // largest
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kNewFile largest key")
				clean = false
				pos = limit
				continue
			}
			added = append(added, newFileEdit{level: int(lvl), fileNum: fnum})
			pos = p6

		case veTagPrevLogNumber:
			v, p2, ok := readUvarintBounded(data, pos, limit)
			if !ok {
				warn.emit("MANIFEST_CORRUPT_FIELD", frameOff, "failed to decode kPrevLogNumber")
				clean = false
				pos = limit
				continue
			}
			st.PrevLogNumber = v
			pos = p2

		default:
			warn.emit("MANIFEST_UNKNOWN_TAG", frameOff, fmt.Sprintf("unknown VersionEdit tag %d; stopping edit", tag))
			clean = false
			pos = limit
		}
	}

	// Apply DeletedFile before NewFile within the same VersionEdit (standard LevelDB semantics).
	for _, fnum := range deleted {
		if _, exists := st.ActiveFiles[fnum]; !exists {
			warn.emit("MANIFEST_DELETE_MISSING_FILE", frameOff, fmt.Sprintf("DeletedFile %d not in active set", fnum))
		}
		delete(st.ActiveFiles, fnum)
	}
	for _, a := range added {
		if len(st.ActiveFiles) >= maxActiveFilesMap {
			warn.emit("MANIFEST_ACTIVE_FILES_CAP", frameOff, "ActiveFiles map exceeded safety cap")
			clean = false
			break
		}
		st.ActiveFiles[a.fileNum] = a.level
	}
	return clean
}

// parseCurrentFile validates and parses the single MANIFEST-<num> filename from CURRENT.
func parseCurrentFile(raw []byte, warn *warningTracker) (string, bool) {
	if len(raw) == 0 {
		warn.emit("CURRENT_EMPTY", 0, "CURRENT file is empty")
		return "", false
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		warn.emit("CURRENT_NUL_BYTE", 0, "CURRENT file contains NUL byte")
		return "", false
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var nonEmpty []string
	for _, l := range lines {
		if l != "" {
			nonEmpty = append(nonEmpty, l)
		}
	}
	if len(nonEmpty) != 1 {
		warn.emit("CURRENT_MULTILINE", 0, fmt.Sprintf("CURRENT must contain exactly 1 non-empty line, found %d", len(nonEmpty)))
		return "", false
	}
	target := nonEmpty[0]
	if _, ok := parseManifestFilename(target); !ok {
		warn.emit("CURRENT_INVALID_TARGET", 0, fmt.Sprintf("invalid CURRENT target %q", target))
		return "", false
	}
	return target, true
}

func parseManifestFilename(name string) (uint64, bool) {
	if !isSafeFlatName(name) {
		return 0, false
	}
	const prefix = "MANIFEST-"
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	numStr := name[len(prefix):]
	if len(numStr) == 0 || len(numStr) > 20 {
		return 0, false
	}
	for i := 0; i < len(numStr); i++ {
		if numStr[i] < '0' || numStr[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
