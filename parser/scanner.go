package parser

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

type emitError struct {
	err error
}

func (e *emitError) Error() string { return e.err.Error() }
func (e *emitError) Unwrap() error { return e.err }

type storeFile struct {
	name       string
	size       int64
	snapSize   int64
	hasSnap    bool
	fileNum    uint64
	fileType   string // "log", "ldb", "sst"
	inManifest bool
	level      int
}

type winnerCoord struct {
	present    bool
	seq        uint64
	recType    RecordType
	sourceRank int // WAL=1000, L0=999, L1=998, ...
	fileNum    uint64
	file       string
	offset     int64
	batchIndex uint32
}

func sourceRankFor(fileType string, level int) int {
	if fileType == "log" {
		return 1000
	}
	if level >= 0 && level < 1000 {
		return 999 - level
	}
	return 0
}

// winnerBeats returns true if candidate a supersedes b under LevelDB's internal
// key ordering ((seq<<8)|type descending, so Value=1 beats Deletion=0 at equal
// sequence) with deterministic physical tie-breaking.
func winnerBeats(a, b winnerCoord) bool {
	if !b.present {
		return true
	}
	if a.seq != b.seq {
		return a.seq > b.seq
	}
	if a.recType != b.recType {
		return a.recType > b.recType
	}
	if a.sourceRank != b.sourceRank {
		return a.sourceRank > b.sourceRank
	}
	if a.fileNum != b.fileNum {
		return a.fileNum > b.fileNum
	}
	if a.file != b.file {
		return a.file > b.file
	}
	if a.offset != b.offset {
		return a.offset > b.offset
	}
	return a.batchIndex > b.batchIndex
}

func sameCoord(a, b winnerCoord) bool {
	return a.present && a == b
}

func baseFilename(path string) string {
	if idx := strings.LastIndexAny(path, `/\`); idx >= 0 {
		return path[idx+1:]
	}
	return path
}

// parseStoreDataFilename classifies flat numeric LevelDB data files (.ldb, .sst, .log)
// case-insensitively while ignoring info logs ("LOG", "LOG.old") and non-numeric files.
func parseStoreDataFilename(name string) (fileNum uint64, fileType string, ok bool) {
	if !isSafeFlatName(name) {
		return 0, "", false
	}
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || dot == len(name)-1 {
		return 0, "", false
	}
	prefix := name[:dot]
	ext := strings.ToLower(name[dot+1:])
	if ext != "ldb" && ext != "sst" && ext != "log" {
		return 0, "", false
	}
	if len(prefix) > 20 {
		return 0, "", false
	}
	for i := 0; i < len(prefix); i++ {
		if prefix[i] < '0' || prefix[i] > '9' {
			return 0, "", false
		}
	}
	n, err := strconv.ParseUint(prefix, 10, 64)
	if err != nil {
		return 0, "", false
	}
	return n, ext, true
}

func parseNumericPrefix(pathOrName string) (uint64, bool) {
	n, _, ok := parseStoreDataFilename(baseFilename(pathOrName))
	return n, ok
}

// ScanFile scans a single standalone or carved LevelDB data file (.ldb, .sst,
// .log, or an arbitrary carved filename) and emits records with StatusUnclassified.
//
// Dispatch order prioritizes verified content structure over file extension:
//  1. Verified LevelDB SSTable footer + readable index block -> ParseSSTable.
//  2. RocksDB SSTable footer magic (0x88e241b785f4cff7) -> ErrUnsupportedRocksDB.
//  3. CURRENT or MANIFEST-* metadata filenames -> ErrManifestFile (use ParseManifest).
//  4. .ldb / .sst extensions -> ParseWAL if the file starts with a CRC-valid WAL
//     frame (misnamed WAL fragment); otherwise ParseSSTable.
//  5. Otherwise -> ParseWAL.
func ScanFile(
	ctx context.Context,
	r io.ReaderAt,
	size int64,
	fileName string,
	opts Options,
	emit func(Record) error,
) error {
	opts = opts.withDefaults()
	warn := newWarningTracker(fileName, opts, nil)
	base := baseFilename(fileName)
	lowerBase := strings.ToLower(base)
	isTableExt := strings.HasSuffix(lowerBase, ".ldb") || strings.HasSuffix(lowerBase, ".sst")

	if size >= sstFooterSize && size <= opts.MaxFileSize {
		var footer [sstFooterSize]byte
		if _, err := readFullAt(r, footer[:], size-sstFooterSize); err == nil {
			magic := binary.LittleEndian.Uint64(footer[40:48])
			if magic == sstTableMagic && hasValidSSTableFooterAndIndex(r, size, footer[:], opts) {
				fileType := "ldb"
				if strings.HasSuffix(lowerBase, ".sst") {
					fileType = "sst"
				}
				if !isTableExt {
					warn.emit("EXTENSION_MAGIC_MISMATCH", size-8, "LevelDB SSTable footer magic found despite non-table filename")
				}
				fileNum, _ := parseNumericPrefix(base)
				return parseSSTableInternal(ctx, r, size, fileName, fileNum, fileType, false, -1, opts, warn, emit)
			}
			if magic == rocksDBTableMagic {
				_, _, handlesOK := decodeValidatedFooterHandles(size, footer[:], opts)
				if isTableExt || handlesOK {
					warn.emit("UNSUPPORTED_ROCKSDB", size-8, "RocksDB SSTable magic 0x88e241b785f4cff7 is not supported")
					return ErrUnsupportedRocksDB
				}
			}
		}
	}

	if base == "CURRENT" || strings.HasPrefix(base, "MANIFEST-") {
		return ErrManifestFile
	}

	fileNum, hasNum := parseNumericPrefix(base)
	if isTableExt {
		if looksLikeValidWALFrame(r, size, fileNum, hasNum) {
			warn.emit("EXTENSION_MAGIC_MISMATCH", 0, "valid WAL frame header found despite table filename; parsing as WAL")
			return parseWALInternal(ctx, r, size, fileName, fileNum, hasNum, false, opts, warn, emit)
		}
		fileType := "ldb"
		if strings.HasSuffix(lowerBase, ".sst") {
			fileType = "sst"
		}
		return parseSSTableInternal(ctx, r, size, fileName, fileNum, fileType, false, -1, opts, warn, emit)
	}

	if !hasNum {
		warn.emit("NON_NUMERIC_FILENAME", 0, "non-numeric filename; recyclable WAL log-number check disabled")
	}
	return parseWALInternal(ctx, r, size, fileName, fileNum, hasNum, false, opts, warn, emit)
}

// WalkStore scans all LevelDB files in store, reconciling key liveness against
// CURRENT/MANIFEST before streaming every recoverable record in deterministic
// order to emit.
//
// Liveness reconciliation uses exact raw-key byte equality for default
// comparators. When MANIFEST declares Chromium's idb_cmp1 comparator, valid
// semantically equivalent keys (such as IEEE-754 -0.0/+0.0 or non-minimal
// KeyPrefix/varint widths) are canonicalized via CanonicalizeIDBKey during
// winner selection while malformed keys fall back to exact raw bytes.
func WalkStore(
	ctx context.Context,
	store Store,
	opts Options,
	emit func(Record) error,
) (*StoreSummary, error) {
	opts = opts.withDefaults()
	summary := &StoreSummary{}
	storeWarn := newWarningTracker("", opts, &summary.WarningsEmitted)

	rawEntries, err := store.ListFiles()
	if err != nil {
		return summary, err
	}

	entries := make([]FileEntry, 0, len(rawEntries))
	for _, e := range rawEntries {
		if isSafeFlatName(e.Name) {
			entries = append(entries, e)
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		pi := entries[i].Name == "CURRENT" || strings.HasPrefix(entries[i].Name, "MANIFEST-")
		pj := entries[j].Name == "CURRENT" || strings.HasPrefix(entries[j].Name, "MANIFEST-")
		if pi != pj {
			return pi
		}
		return entries[i].Name < entries[j].Name
	})

	truncatedFiles := false
	if len(entries) > opts.MaxFiles {
		truncatedFiles = true
		storeWarn.emit("STORE_MAX_FILES_EXCEEDED", 0, fmt.Sprintf("directory contains %d valid entries; capping at MaxFiles=%d", len(entries), opts.MaxFiles))
		entries = entries[:opts.MaxFiles]
	}

	var (
		hasCurrent   bool
		currentEntry FileEntry
		manifests    []struct {
			entry FileEntry
			num   uint64
		}
		dataFiles []storeFile
		nameMap   = make(map[string]FileEntry, len(entries))
	)

	for _, e := range entries {
		nameMap[e.Name] = e
		if e.Name == "CURRENT" {
			hasCurrent = true
			currentEntry = e
			continue
		}
		if mNum, ok := parseManifestFilename(e.Name); ok {
			manifests = append(manifests, struct {
				entry FileEntry
				num   uint64
			}{entry: e, num: mNum})
			continue
		}
		if fNum, fType, ok := parseStoreDataFilename(e.Name); ok {
			dataFiles = append(dataFiles, storeFile{
				name:     e.Name,
				size:     e.Size,
				fileNum:  fNum,
				fileType: fType,
				level:    -1,
			})
		}
	}

	sort.Slice(manifests, func(i, j int) bool {
		return manifests[i].num < manifests[j].num
	})
	sort.Slice(dataFiles, func(i, j int) bool {
		if dataFiles[i].fileNum != dataFiles[j].fileNum {
			return dataFiles[i].fileNum < dataFiles[j].fileNum
		}
		return dataFiles[i].name < dataFiles[j].name
	})

	mState := resolveAndParseManifest(ctx, store, hasCurrent, currentEntry, manifests, nameMap, opts, &summary.WarningsEmitted)
	summary.CurrentManifest = mState.ManifestFile
	summary.Comparator = mState.Comparator
	summary.LogNumber = mState.LogNumber
	summary.PrevLogNumber = mState.PrevLogNumber
	summary.NextFileNumber = mState.NextFileNumber
	summary.LastSequence = mState.LastSequence
	summary.ManifestIndeterminate = mState.Indeterminate

	var (
		activeFiles  []storeFile
		orphanFiles  []storeFile
		seenActive   = make(map[uint64]bool, len(mState.ActiveFiles))
		hasActiveLog bool
		hasPrevLog   bool
	)

	for i := range dataFiles {
		f := dataFiles[i]
		if mState.Indeterminate {
			activeFiles = append(activeFiles, f)
			continue
		}
		if f.fileType == "log" {
			if f.fileNum == mState.LogNumber {
				hasActiveLog = true
			}
			if mState.PrevLogNumber != 0 && f.fileNum == mState.PrevLogNumber {
				hasPrevLog = true
			}
			if f.fileNum >= mState.LogNumber || (mState.PrevLogNumber != 0 && f.fileNum == mState.PrevLogNumber) {
				f.inManifest = true
				f.level = -1
				activeFiles = append(activeFiles, f)
				summary.ActiveLogs++
			} else {
				orphanFiles = append(orphanFiles, f)
				summary.OrphanFiles++
			}
		} else {
			if lvl, ok := mState.ActiveFiles[f.fileNum]; ok {
				f.inManifest = true
				f.level = lvl
				seenActive[f.fileNum] = true
				activeFiles = append(activeFiles, f)
				summary.ActiveSSTables++
				continue
			}
			orphanFiles = append(orphanFiles, f)
			summary.OrphanFiles++
		}
	}

	activeIncomplete := truncatedFiles
	if !mState.Indeterminate {
		for fNum := range mState.ActiveFiles {
			if !seenActive[fNum] {
				activeIncomplete = true
				storeWarn.emit("MANIFEST_MISSING_ACTIVE_TABLE", 0, fmt.Sprintf("active SSTable %06d referenced in MANIFEST is missing from store", fNum))
			}
		}
		if mState.LogNumber > 0 && !hasActiveLog {
			activeIncomplete = true
			storeWarn.emit("MANIFEST_MISSING_ACTIVE_WAL", 0, fmt.Sprintf("active WAL %06d.log referenced in MANIFEST is missing from store", mState.LogNumber))
		}
		if mState.PrevLogNumber > 0 && !hasPrevLog {
			activeIncomplete = true
			storeWarn.emit("MANIFEST_MISSING_ACTIVE_WAL", 0, fmt.Sprintf("active PrevLogNumber WAL %06d.log referenced in MANIFEST is missing from store", mState.PrevLogNumber))
		}
	}

	var (
		winners        map[string]winnerCoord
		budgetExceeded bool
		indexBytes     int64
	)

	if !opts.RawOnly && !mState.Indeterminate {
		winners = make(map[string]winnerCoord)
		for i := range activeFiles {
			if err := ctx.Err(); err != nil {
				return summary, err
			}
			p1Opts := opts
			p1Opts.OnWarning = nil
			p1Warn := newWarningTracker(activeFiles[i].name, p1Opts, nil)

			if err := scanSingleFile(ctx, store, &activeFiles[i], false, p1Opts, p1Warn, func(rec Record) error {
				if !rec.CRCValid || !rec.SequenceValid || (rec.Type != RecordTypeValue && rec.Type != RecordTypeDeletion) {
					activeIncomplete = true
					return nil
				}
				k := reconcileKey(rec.Key, mState.Comparator)
				cand := winnerCoord{
					present:    true,
					seq:        rec.Sequence,
					recType:    rec.Type,
					sourceRank: sourceRankFor(rec.FileType, rec.Level),
					fileNum:    rec.FileNumber,
					file:       rec.File,
					offset:     rec.Offset,
					batchIndex: rec.BatchIndex,
				}
				if existing, ok := winners[k]; ok {
					if winnerBeats(cand, existing) {
						winners[k] = cand
					}
					return nil
				}
				entryCost := int64(len(k)) + 64
				if indexBytes+entryCost > opts.MaxKeyIndexBytes {
					if !budgetExceeded {
						budgetExceeded = true
						storeWarn.emit("KEY_INDEX_BUDGET_EXCEEDED", 0, fmt.Sprintf("exact-key liveness index reached MaxKeyIndexBytes (%d); overflow keys marked Indeterminate", opts.MaxKeyIndexBytes))
					}
					return nil
				}
				indexBytes += entryCost
				winners[k] = cand
				return nil
			}); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return summary, err
				}
				activeIncomplete = true
			}
			if p1Warn.count > 0 {
				activeIncomplete = true
			}
		}
	}

	scanList := make([]storeFile, 0, len(activeFiles)+len(orphanFiles))
	scanList = append(scanList, activeFiles...)
	if !opts.SkipOrphans {
		scanList = append(scanList, orphanFiles...)
	}

	for i := range scanList {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		f := &scanList[i]
		fWarn := newWarningTracker(f.name, opts, &summary.WarningsEmitted)
		prevWarns := fWarn.count
		fileShrank := false
		err := scanSingleFile(ctx, store, f, true, opts, fWarn, func(rec Record) error {
			if f.hasSnap && f.size < f.snapSize {
				fileShrank = true
			}
			rec.Status = classifyRecord(
				rec, opts.RawOnly, mState.Indeterminate,
				activeIncomplete || fileShrank, mState.Comparator, winners,
			)
			summary.RecordsEmitted++
			if emit != nil {
				if cbErr := emit(rec); cbErr != nil {
					return &emitError{err: cbErr}
				}
			}
			return nil
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return summary, err
			}
			var eErr *emitError
			if errors.As(err, &eErr) {
				return summary, eErr.err
			}
			if fWarn.count == prevWarns {
				fWarn.emit("FILE_PARSE_ERROR", 0, err.Error())
			}
		}
	}

	return summary, nil
}

func reconcileKey(key []byte, comparator string) string {
	if comparator == "idb_cmp1" {
		return string(CanonicalizeIDBKey(key))
	}
	return string(key)
}

func classifyRecord(
	rec Record,
	rawOnly bool,
	manifestIndeterminate bool,
	activeIncomplete bool,
	comparator string,
	winners map[string]winnerCoord,
) LivenessStatus {
	if rawOnly {
		return StatusUnclassified
	}
	if manifestIndeterminate {
		return StatusIndeterminate
	}
	if !rec.InManifest {
		return StatusOrphaned
	}
	if !rec.CRCValid || !rec.SequenceValid || (rec.Type != RecordTypeValue && rec.Type != RecordTypeDeletion) {
		return StatusIndeterminate
	}
	w, ok := winners[reconcileKey(rec.Key, comparator)]
	if !ok || !w.present {
		return StatusIndeterminate
	}

	cand := winnerCoord{
		present:    true,
		seq:        rec.Sequence,
		recType:    rec.Type,
		sourceRank: sourceRankFor(rec.FileType, rec.Level),
		fileNum:    rec.FileNumber,
		file:       rec.File,
		offset:     rec.Offset,
		batchIndex: rec.BatchIndex,
	}

	if sameCoord(cand, w) {
		if rec.Type == RecordTypeValue {
			if activeIncomplete {
				return StatusIndeterminate
			}
			return StatusLive
		}
		return StatusDeleted
	}
	if winnerBeats(cand, w) {
		return StatusIndeterminate
	}
	if rec.Type == RecordTypeDeletion {
		return StatusDeleted
	}
	if w.recType == RecordTypeDeletion {
		return StatusDeleted
	}
	return StatusSuperseded
}

func scanSingleFile(
	ctx context.Context,
	store Store,
	f *storeFile,
	useSnap bool,
	opts Options,
	warn *warningTracker,
	emit func(Record) error,
) error {
	fh, size, err := store.Open(f.name)
	if err != nil {
		warn.emit("FILE_OPEN_ERROR", 0, err.Error())
		return nil
	}
	defer fh.Close()

	if !useSnap {
		f.snapSize = size
		f.hasSnap = true
	} else if f.hasSnap {
		f.size = size
		if size > f.snapSize {
			size = f.snapSize
		} else if size < f.snapSize {
			warn.emit("ACTIVE_FILE_MODIFIED_DURING_SCAN", 0, fmt.Sprintf("file shrank from %d to %d bytes during scan", f.snapSize, size))
		}
	}

	if f.fileType == "log" {
		return parseWALInternal(ctx, fh, size, f.name, f.fileNum, true, f.inManifest, opts, warn, emit)
	}
	return parseSSTableInternal(ctx, fh, size, f.name, f.fileNum, f.fileType, f.inManifest, f.level, opts, warn, emit)
}

func resolveAndParseManifest(
	ctx context.Context,
	store Store,
	hasCurrent bool,
	currentEntry FileEntry,
	manifests []struct {
		entry FileEntry
		num   uint64
	},
	nameMap map[string]FileEntry,
	opts Options,
	totalWarnings *int64,
) *ManifestState {
	cWarn := newWarningTracker("CURRENT", opts, totalWarnings)
	fallback := func() *ManifestState {
		if len(manifests) == 0 {
			return &ManifestState{
				ActiveFiles:   make(map[uint64]int),
				Indeterminate: true,
			}
		}
		latest := manifests[len(manifests)-1].entry
		st := openAndParseManifest(ctx, store, latest.Name, opts, totalWarnings)
		st.Indeterminate = true
		return st
	}

	if !hasCurrent {
		cWarn.emit("CURRENT_MISSING", 0, "CURRENT file missing; falling back to highest-numbered MANIFEST-*")
		return fallback()
	}
	if currentEntry.Size > maxCurrentFileBytes {
		cWarn.emit("CURRENT_TOO_LARGE", 0, fmt.Sprintf("CURRENT size %d > %d bytes", currentEntry.Size, maxCurrentFileBytes))
		return fallback()
	}

	rawCurrent, ok := readSmallFile(store, "CURRENT", maxCurrentFileBytes, cWarn)
	if !ok {
		return fallback()
	}
	targetName, ok := parseCurrentFile(rawCurrent, cWarn)
	if !ok {
		return fallback()
	}
	if _, exists := nameMap[targetName]; !exists {
		cWarn.emit("CURRENT_TARGET_MISSING", 0, fmt.Sprintf("CURRENT points to missing manifest %q", targetName))
		return fallback()
	}

	targetNum, _ := parseManifestFilename(targetName)
	if len(manifests) > 0 && manifests[len(manifests)-1].num > targetNum {
		cWarn.emit("MANIFEST_NEWER_UNREFERENCED", 0, fmt.Sprintf("found unreferenced newer %s while CURRENT points to %s", manifests[len(manifests)-1].entry.Name, targetName))
	}

	return openAndParseManifest(ctx, store, targetName, opts, totalWarnings)
}

func readSmallFile(store Store, name string, maxBytes int64, warn *warningTracker) ([]byte, bool) {
	fh, size, err := store.Open(name)
	if err != nil {
		warn.emit("FILE_OPEN_ERROR", 0, err.Error())
		return nil, false
	}
	defer fh.Close()
	if size < 0 || size > maxBytes {
		warn.emit("FILE_TOO_LARGE", 0, fmt.Sprintf("%s size %d exceeds %d", name, size, maxBytes))
		return nil, false
	}
	buf := make([]byte, int(size))
	if _, err := readFullAt(fh, buf, 0); err != nil {
		warn.emit("FILE_READ_ERROR", 0, err.Error())
		return nil, false
	}
	return buf, true
}

func openAndParseManifest(
	ctx context.Context,
	store Store,
	name string,
	opts Options,
	totalWarnings *int64,
) *ManifestState {
	mWarn := newWarningTracker(name, opts, totalWarnings)
	fh, size, err := store.Open(name)
	if err != nil {
		mWarn.emit("FILE_OPEN_ERROR", 0, err.Error())
		return &ManifestState{ManifestFile: name, ActiveFiles: make(map[uint64]int), Indeterminate: true}
	}
	defer fh.Close()

	st, err := parseManifestInternal(ctx, fh, size, name, opts, mWarn)
	if st == nil {
		return &ManifestState{ManifestFile: name, ActiveFiles: make(map[uint64]int), Indeterminate: true}
	}
	if err != nil {
		st.Indeterminate = true
	}
	return st
}
