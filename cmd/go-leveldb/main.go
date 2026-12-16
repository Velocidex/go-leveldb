package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/Velocidex/go-leveldb/parser"
)

type recordRow struct {
	Kind           string  `json:"kind,omitempty"`
	File           string  `json:"file"`
	FileNumber     uint64  `json:"file_number"`
	FileType       string  `json:"file_type"`
	Offset         int64   `json:"offset"`
	BatchIndex     uint32  `json:"batch_index"`
	Sequence       uint64  `json:"sequence"`
	SequenceValid  bool    `json:"sequence_valid"`
	Type           string  `json:"type"`
	Status         string  `json:"status"`
	InManifest     bool    `json:"in_manifest"`
	Level          *int    `json:"level,omitempty"`
	Key            string  `json:"key"`
	KeyB64         string  `json:"key_b64,omitempty"`
	Value          *string `json:"value,omitempty"`
	ValueB64       string  `json:"value_b64,omitempty"`
	ValueLen       *int    `json:"value_len,omitempty"`
	ValueTruncated bool    `json:"value_truncated,omitempty"`
	CRCValid       bool    `json:"crc_valid"`
}

type warningRow struct {
	Kind   string `json:"kind"`
	Code   string `json:"code"`
	File   string `json:"file,omitempty"`
	Offset int64  `json:"offset"`
	Msg    string `json:"msg"`
}

type summaryRow struct {
	Kind                  string `json:"kind"`
	Schema                int    `json:"schema"`
	Complete              bool   `json:"complete"`
	CurrentManifest       string `json:"current_manifest,omitempty"`
	Comparator            string `json:"comparator,omitempty"`
	LogNumber             uint64 `json:"log_number"`
	PrevLogNumber         uint64 `json:"prev_log_number,omitempty"`
	NextFileNumber        uint64 `json:"next_file_number"`
	LastSequence          uint64 `json:"last_sequence"`
	ManifestIndeterminate bool   `json:"manifest_indeterminate"`
	ActiveSSTables        int    `json:"active_sstables"`
	ActiveLogs            int    `json:"active_logs"`
	OrphanFiles           int    `json:"orphan_files"`
	RecordsEmitted        int64  `json:"records_emitted"`
	WarningsEmitted       int64  `json:"warnings_emitted"`
}

type manifestView struct {
	Kind           string         `json:"kind"`
	Schema         int            `json:"schema"`
	ManifestFile   string         `json:"manifest_file"`
	Comparator     string         `json:"comparator,omitempty"`
	LogNumber      uint64         `json:"log_number"`
	PrevLogNumber  uint64         `json:"prev_log_number,omitempty"`
	NextFileNumber uint64         `json:"next_file_number"`
	LastSequence   uint64         `json:"last_sequence"`
	Indeterminate  bool           `json:"indeterminate"`
	ActiveFiles    map[uint64]int `json:"active_files"`
	Warnings       []warningRow   `json:"warnings,omitempty"`
}

type currentView struct {
	Kind   string `json:"kind"`
	Schema int    `json:"schema"`
	Target string `json:"target"`
}

var errBrokenPipe = errors.New("broken pipe")

func isBrokenPipe(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, errBrokenPipe) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.EPIPE)
}

// formatPreview returns a terminal-safe UTF-8 string without U+FFFD replacement.
// When b is already valid printable UTF-8 (including \t, \n, \r, and \), exact
// is true and b is returned verbatim (json.Encoder escapes it losslessly without
// redundant base64). Otherwise valid printable UTF-8 runes are preserved,
// backslashes become \\, and control or non-UTF8 bytes are rendered as \xNN with
// exact=false so callers attach base64 lossless bytes.
func formatPreview(b []byte) (preview string, exact bool) {
	if isCleanUTF8Text(b) {
		return string(b), true
	}
	var sb strings.Builder
	sb.Grow(len(b) + 8)
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == '\\':
			sb.WriteString(`\\`)
			i++
		case c == '\t', c == '\n', c == '\r':
			sb.WriteByte(c)
			i++
		case c >= 0x20 && c <= 0x7e:
			sb.WriteByte(c)
			i++
		case c < 0x80:
			fmt.Fprintf(&sb, `\x%02x`, c)
			i++
		default:
			r, width := utf8.DecodeRune(b[i:])
			if r != utf8.RuneError && unicode.IsPrint(r) {
				sb.Write(b[i : i+width])
				i += width
			} else {
				fmt.Fprintf(&sb, `\x%02x`, c)
				i++
			}
		}
	}
	return sb.String(), false
}

func isCleanUTF8Text(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for i := 0; i < len(b); {
		r, width := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError {
			return false
		}
		if r != '\t' && r != '\n' && r != '\r' && !unicode.IsPrint(r) {
			return false
		}
		i += width
	}
	return true
}

func truncateUTF8Boundary(b []byte, maxBytes int) []byte {
	if maxBytes <= 0 || len(b) <= maxBytes {
		return b
	}
	cut := maxBytes
	if (b[cut] & 0xc0) == 0x80 {
		minStart := cut - 3
		if minStart < 0 {
			minStart = 0
		}
		for start := cut - 1; start >= minStart; start-- {
			if utf8.RuneStart(b[start]) {
				r, width := utf8.DecodeRune(b[start:])
				if r != utf8.RuneError && start+width > cut && start > 0 {
					cut = start
				}
				break
			}
		}
	}
	return b[:cut]
}

func parseStateFilter(spec string) (map[parser.LivenessStatus]bool, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	canonical := map[string]parser.LivenessStatus{
		"live":          parser.StatusLive,
		"deleted":       parser.StatusDeleted,
		"superseded":    parser.StatusSuperseded,
		"orphaned":      parser.StatusOrphaned,
		"indeterminate": parser.StatusIndeterminate,
		"unclassified":  parser.StatusUnclassified,
	}
	out := make(map[parser.LivenessStatus]bool)
	for _, part := range strings.Split(spec, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		st, ok := canonical[tok]
		if !ok {
			return nil, fmt.Errorf("unknown -state value %q (valid: Live,Deleted,Superseded,Orphaned,Indeterminate,Unclassified)", part)
		}
		out[st] = true
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func buildRecordRow(rec parser.Record, maxValueBytes int, full bool, includeKind bool) recordRow {
	keyPreview, keyExact := formatPreview(rec.Key)
	row := recordRow{
		File:          rec.File,
		FileNumber:    rec.FileNumber,
		FileType:      rec.FileType,
		Offset:        rec.Offset,
		BatchIndex:    rec.BatchIndex,
		Sequence:      rec.Sequence,
		SequenceValid: rec.SequenceValid,
		Type:          rec.Type.String(),
		Status:        string(rec.Status),
		InManifest:    rec.InManifest,
		Key:           keyPreview,
		CRCValid:      rec.CRCValid,
	}
	if includeKind {
		row.Kind = "record"
	}
	if rec.InManifest && rec.FileType != "log" && rec.Level >= 0 {
		lvl := rec.Level
		row.Level = &lvl
	}
	if !keyExact || full {
		row.KeyB64 = base64.StdEncoding.EncodeToString(rec.Key)
	}
	if rec.Value != nil {
		vLen := len(rec.Value)
		row.ValueLen = &vLen
		slice := rec.Value
		if !full && maxValueBytes > 0 && vLen > maxValueBytes {
			slice = truncateUTF8Boundary(rec.Value, maxValueBytes)
			row.ValueTruncated = true
		}
		valPreview, valExact := formatPreview(slice)
		row.Value = &valPreview
		if full {
			row.ValueB64 = base64.StdEncoding.EncodeToString(rec.Value)
		} else if !valExact {
			row.ValueB64 = base64.StdEncoding.EncodeToString(slice)
		}
	}
	return row
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("go-leveldb", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dirFlag := fs.String("dir", "", "Path to LevelDB directory or single file")
	pathFlag := fs.String("path", "", "Alias for -dir")
	rawOnly := fs.Bool("raw", false, "Single-pass Unclassified scan without MANIFEST reconciliation")
	skipOrphans := fs.Bool("skip-orphans", false, "Skip .ldb/.sst/.log files not referenced by active MANIFEST")
	manifestOnly := fs.Bool("manifest-only", false, "Emit store summary and warnings only")
	stateSpec := fs.String("state", "", "Comma-separated status filter (e.g. Live,Deleted)")
	maxValueBytes := fs.Int("max-value-bytes", 4096, "Truncate value preview in CLI output (0 or -full disables)")
	fullValues := fs.Bool("full", false, "Emit untruncated values and always include key_b64/value_b64")
	eventsToStdout := fs.Bool("events", false, "Include kind=warning and kind=summary NDJSON rows on stdout")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if (*dirFlag != "" && *pathFlag != "") || ((*dirFlag != "" || *pathFlag != "") && fs.NArg() > 0) || fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: go-leveldb [flags] <leveldb_dir_or_file>")
		fs.PrintDefaults()
		return 2
	}
	target := *dirFlag
	if target == "" {
		target = *pathFlag
	}
	if target == "" && fs.NArg() == 1 {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(stderr, "usage: go-leveldb [flags] <leveldb_dir_or_file>")
		fs.PrintDefaults()
		return 2
	}

	stateFilter, err := parseStateFilter(*stateSpec)
	if err != nil {
		fmt.Fprintf(stderr, "go-leveldb: %v\n", err)
		return 2
	}

	info, err := os.Stat(target)
	if err != nil {
		fmt.Fprintf(stderr, "go-leveldb: stat %s: %v\n", target, err)
		return 1
	}

	bw := bufio.NewWriterSize(stdout, 64<<10)
	outEnc := json.NewEncoder(bw)
	outEnc.SetEscapeHTML(false)

	errEnc := json.NewEncoder(stderr)
	errEnc.SetEscapeHTML(false)

	writeOut := func(v any) error {
		if wErr := outEnc.Encode(v); wErr != nil {
			if isBrokenPipe(wErr) {
				return errBrokenPipe
			}
			return wErr
		}
		return nil
	}

	emitWarning := func(w parser.Warning) {
		row := warningRow{
			Kind:   "warning",
			Code:   w.Code,
			File:   w.File,
			Offset: w.Offset,
			Msg:    w.Msg,
		}
		if *eventsToStdout {
			_ = writeOut(row)
			return
		}
		_ = errEnc.Encode(row)
	}

	if !info.IsDir() {
		return runSingleFile(target, info.Size(), *manifestOnly, *maxValueBytes, *fullValues, *eventsToStdout, stateFilter, bw, writeOut, emitWarning, stderr)
	}

	store, err := parser.OpenOSStore(target)
	if err != nil {
		fmt.Fprintf(stderr, "go-leveldb: open store: %v\n", err)
		return 1
	}
	defer store.Close()

	opts := parser.Options{
		RawOnly:     *rawOnly,
		SkipOrphans: *skipOrphans,
		OnWarning:   emitWarning,
	}

	summary, walkErr := parser.WalkStore(context.Background(), store, opts, func(rec parser.Record) error {
		if *manifestOnly {
			return nil
		}
		if stateFilter != nil && !stateFilter[rec.Status] {
			return nil
		}
		row := buildRecordRow(rec, *maxValueBytes, *fullValues, *eventsToStdout)
		return writeOut(row)
	})
	if isBrokenPipe(walkErr) {
		return 0
	}

	sRow := summaryRow{
		Kind:                  "summary",
		Schema:                1,
		Complete:              walkErr == nil,
		CurrentManifest:       summary.CurrentManifest,
		Comparator:            summary.Comparator,
		LogNumber:             summary.LogNumber,
		PrevLogNumber:         summary.PrevLogNumber,
		NextFileNumber:        summary.NextFileNumber,
		LastSequence:          summary.LastSequence,
		ManifestIndeterminate: summary.ManifestIndeterminate,
		ActiveSSTables:        summary.ActiveSSTables,
		ActiveLogs:            summary.ActiveLogs,
		OrphanFiles:           summary.OrphanFiles,
		RecordsEmitted:        summary.RecordsEmitted,
		WarningsEmitted:       summary.WarningsEmitted,
	}
	if *eventsToStdout || *manifestOnly {
		if fErr := writeOut(sRow); fErr != nil && !isBrokenPipe(fErr) {
			fmt.Fprintf(stderr, "go-leveldb: write summary: %v\n", fErr)
			return 1
		}
	} else {
		_ = errEnc.Encode(sRow)
	}

	if fErr := bw.Flush(); fErr != nil {
		if isBrokenPipe(fErr) {
			return 0
		}
		fmt.Fprintf(stderr, "go-leveldb: flush stdout: %v\n", fErr)
		return 1
	}
	if walkErr != nil {
		fmt.Fprintf(stderr, "go-leveldb: walk store: %v\n", walkErr)
		return 1
	}
	return 0
}

func runSingleFile(
	path string,
	size int64,
	manifestOnly bool,
	maxValueBytes int,
	fullValues bool,
	eventsToStdout bool,
	stateFilter map[parser.LivenessStatus]bool,
	bw *bufio.Writer,
	writeOut func(any) error,
	emitWarning func(parser.Warning),
	stderr io.Writer,
) int {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(stderr, "go-leveldb: open %s: %v\n", path, err)
		return 1
	}
	defer f.Close()

	base := filepath.Base(path)
	if base == "CURRENT" {
		if size < 0 || size > 4096 {
			fmt.Fprintf(stderr, "go-leveldb: CURRENT size %d exceeds 4096 bytes\n", size)
			return 1
		}
		raw, rErr := io.ReadAll(io.LimitReader(f, 4096))
		if rErr != nil {
			fmt.Fprintf(stderr, "go-leveldb: read CURRENT: %v\n", rErr)
			return 1
		}
		view := currentView{
			Kind:   "current",
			Schema: 1,
			Target: strings.TrimSpace(string(raw)),
		}
		if wErr := writeOut(view); wErr != nil && !isBrokenPipe(wErr) {
			fmt.Fprintf(stderr, "go-leveldb: encode CURRENT: %v\n", wErr)
			return 1
		}
		if fErr := bw.Flush(); fErr != nil && !isBrokenPipe(fErr) {
			fmt.Fprintf(stderr, "go-leveldb: flush: %v\n", fErr)
			return 1
		}
		return 0
	}
	if strings.HasPrefix(base, "MANIFEST-") {
		var warns []warningRow
		st, mErr := parser.ParseManifest(context.Background(), f, size, base, parser.Options{
			OnWarning: func(w parser.Warning) {
				warns = append(warns, warningRow{Kind: "warning", Code: w.Code, File: w.File, Offset: w.Offset, Msg: w.Msg})
			},
		})
		view := manifestView{
			Kind:           "manifest",
			Schema:         1,
			ManifestFile:   st.ManifestFile,
			Comparator:     st.Comparator,
			LogNumber:      st.LogNumber,
			PrevLogNumber:  st.PrevLogNumber,
			NextFileNumber: st.NextFileNumber,
			LastSequence:   st.LastSequence,
			Indeterminate:  st.Indeterminate,
			ActiveFiles:    st.ActiveFiles,
			Warnings:       warns,
		}
		if wErr := writeOut(view); wErr != nil && !isBrokenPipe(wErr) {
			fmt.Fprintf(stderr, "go-leveldb: encode manifest: %v\n", wErr)
			return 1
		}
		if fErr := bw.Flush(); fErr != nil && !isBrokenPipe(fErr) {
			fmt.Fprintf(stderr, "go-leveldb: flush: %v\n", fErr)
			return 1
		}
		if mErr != nil {
			fmt.Fprintf(stderr, "go-leveldb: parse manifest: %v\n", mErr)
			return 1
		}
		return 0
	}

	opts := parser.Options{
		OnWarning: emitWarning,
	}
	scanErr := parser.ScanFile(context.Background(), f, size, base, opts, func(rec parser.Record) error {
		if manifestOnly {
			return nil
		}
		if stateFilter != nil && !stateFilter[rec.Status] {
			return nil
		}
		row := buildRecordRow(rec, maxValueBytes, fullValues, eventsToStdout)
		return writeOut(row)
	})
	if isBrokenPipe(scanErr) {
		return 0
	}
	if fErr := bw.Flush(); fErr != nil {
		if isBrokenPipe(fErr) {
			return 0
		}
		fmt.Fprintf(stderr, "go-leveldb: flush stdout: %v\n", fErr)
		return 1
	}
	if scanErr != nil {
		fmt.Fprintf(stderr, "go-leveldb: scan %s: %v\n", base, scanErr)
		return 1
	}
	return 0
}

func main() {
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}
