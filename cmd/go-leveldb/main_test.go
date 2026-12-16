package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Velocidex/go-leveldb/parser"
)

func TestFormatPreviewAndRecordRowSchema(t *testing.T) {
	// 1. Clean printable UTF-8 stays exact without redundant base64.
	prev, exact := formatPreview([]byte("META:https://example.com"))
	if !exact || prev != "META:https://example.com" {
		t.Fatalf("expected exact clean UTF-8, got exact=%v prev=%q", exact, prev)
	}

	// 2. Binary Chromium idb_cmp1 / LocalStorage key escapes NUL and invalid UTF-8 without U+FFFD.
	binKey := []byte("_https://slack.com\x00\x01token\\path\xff")
	prev2, exact2 := formatPreview(binKey)
	if exact2 {
		t.Fatalf("expected non-exact for binary key")
	}
	if strings.ContainsRune(prev2, '\ufffd') {
		t.Fatalf("preview leaked U+FFFD: %q", prev2)
	}
	want := `_https://slack.com\x00\x01token\\path\xff`
	if prev2 != want {
		t.Fatalf("preview mismatch: want %q, got %q", want, prev2)
	}

	// 3. Empty Value ("") vs Deletion (nil): empty Value must emit value="" and value_len=0, while Deletion omits value.
	emptyRow := buildRecordRow(parser.Record{
		File:       "000001.ldb",
		FileType:   "ldb",
		InManifest: true,
		Level:      0,
		Type:       parser.RecordTypeValue,
		Status:     parser.StatusLive,
		Key:        []byte("empty_key"),
		Value:      []byte{},
		CRCValid:   true,
	}, 64, false, false)

	rawEmpty, err := json.Marshal(emptyRow)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawEmpty), `"value":""`) || !strings.Contains(string(rawEmpty), `"value_len":0`) || !strings.Contains(string(rawEmpty), `"level":0`) || !strings.Contains(string(rawEmpty), `"batch_index":0`) {
		t.Fatalf("empty value row missing fields: %s", rawEmpty)
	}

	delRow := buildRecordRow(parser.Record{
		File:     "000002.log",
		FileType: "log",
		Level:    -1,
		Type:     parser.RecordTypeDeletion,
		Status:   parser.StatusDeleted,
		Key:      binKey,
		Value:    nil,
		CRCValid: true,
	}, 64, false, false)

	rawDel, err := json.Marshal(delRow)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDel), `"value"`) || strings.Contains(string(rawDel), `"level"`) {
		t.Fatalf("deletion/WAL row should omit value and level=-1: %s", rawDel)
	}
	if !strings.Contains(string(rawDel), `"key_b64"`) {
		t.Fatalf("binary key row should include key_b64: %s", rawDel)
	}

	// 4. Value truncation sets value_truncated and preserves full value_len.
	bigRow := buildRecordRow(parser.Record{
		File:     "000003.ldb",
		FileType: "ldb",
		Type:     parser.RecordTypeValue,
		Status:   parser.StatusLive,
		Key:      []byte("blob"),
		Value:    bytes.Repeat([]byte("X"), 100),
		CRCValid: true,
	}, 16, false, false)
	if !bigRow.ValueTruncated || bigRow.ValueLen == nil || *bigRow.ValueLen != 100 || len(*bigRow.Value) != 16 {
		t.Fatalf("value truncation failed: %+v", bigRow)
	}
}

func TestRunCLIStateFilterAndBrokenPipe(t *testing.T) {
	tmp := t.TempDir()
	// Unknown -state must fail with exit code 2.
	var out, errBuf bytes.Buffer
	if rc := runCLI([]string{"-state", "bogus", tmp}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected exit 2 on invalid -state, got %d", rc)
	}

	// Empty directory runs cleanly and writes summary to stderr.
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{tmp}, &out, &errBuf); rc != 0 {
		t.Fatalf("expected exit 0 on empty dir, got %d (stderr=%s)", rc, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"kind":"summary"`) {
		t.Fatalf("expected summary on stderr, got %s", errBuf.String())
	}

	// Single empty .log file runs cleanly via positional path.
	emptyLog := filepath.Join(tmp, "000001.log")
	if err := os.WriteFile(emptyLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := runCLI([]string{emptyLog}, &out, &errBuf); rc != 0 {
		t.Fatalf("expected exit 0 on single empty log, got %d (stderr=%s)", rc, errBuf.String())
	}
}

type brokenPipeWriter struct{}

func (brokenPipeWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func TestCLIUTF8WithBackslashTruncationCurrentAndEPIPE(t *testing.T) {
	// 1. Multilingual UTF-8 JSON value containing escaped quotes \" and \\ must remain exact UTF-8 (no \xe4\xb8 hex shattering, no redundant value_b64).
	jsonVal := `{"title":"中文会话记录","quote":"hello \"world\"","path":"C:\\Users\\Alice"}`
	row := buildRecordRow(parser.Record{
		File:       "000005.ldb",
		FileNumber: 5,
		FileType:   "ldb",
		InManifest: true,
		Level:      1,
		Type:       parser.RecordTypeValue,
		Status:     parser.StatusLive,
		Key:        []byte("chat_draft"),
		Value:      []byte(jsonVal),
		CRCValid:   true,
	}, 4096, false, false)
	if row.Value == nil || *row.Value != jsonVal || row.ValueB64 != "" {
		t.Fatalf("UTF-8 JSON with backslash corrupted: val=%v b64=%q", row.Value, row.ValueB64)
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var decoded recordRow
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Value == nil || *decoded.Value != jsonVal {
		t.Fatalf("JSON round-trip mismatch: got %v, want %q", decoded.Value, jsonVal)
	}

	// 2. Mixed binary + Chinese key preserves printable Chinese runes without U+FFFD while escaping NUL/backslash/0xff.
	mixedKey := []byte("_https://example.cn\x00\x01中文键\\path\xff")
	prev, exact := formatPreview(mixedKey)
	if exact || strings.ContainsRune(prev, '\ufffd') {
		t.Fatalf("expected non-exact U+FFFD-free preview, got exact=%v prev=%q", exact, prev)
	}
	if prev != `_https://example.cn\x00\x01中文键\\path\xff` {
		t.Fatalf("unexpected mixed preview: %q", prev)
	}

	// 3. -max-value-bytes cutting inside a 3-byte UTF-8 character steps back cleanly to rune boundary.
	cjkRow := buildRecordRow(parser.Record{
		File:     "000006.ldb",
		FileType: "ldb",
		Type:     parser.RecordTypeValue,
		Status:   parser.StatusLive,
		Key:      []byte("cjk"),
		Value:    []byte("中文测试"), // 12 bytes (3 bytes per rune)
		CRCValid: true,
	}, 4, false, false) // 4 bytes cuts inside second rune '文' -> must align to 3 bytes ("中")
	if !cjkRow.ValueTruncated || cjkRow.Value == nil || *cjkRow.Value != "中" || *cjkRow.ValueLen != 12 {
		t.Fatalf("UTF-8 rune-boundary truncation failed: val=%q len=%v", *cjkRow.Value, *cjkRow.ValueLen)
	}

	// 4. Single-file CURRENT inspection and EPIPE exit 0.
	tmp := t.TempDir()
	curPath := filepath.Join(tmp, "CURRENT")
	if err := os.WriteFile(curPath, []byte("MANIFEST-000007\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if rc := runCLI([]string{curPath}, &out, &errBuf); rc != 0 {
		t.Fatalf("CURRENT single-file exit %d (stderr=%s)", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), `"kind":"current"`) || !strings.Contains(out.String(), `"target":"MANIFEST-000007"`) {
		t.Fatalf("unexpected CURRENT output: %s", out.String())
	}
	if rc := runCLI([]string{"-max-value-bytes", "1", curPath}, brokenPipeWriter{}, &errBuf); rc != 0 {
		t.Fatalf("broken pipe must return exit 0, got %d", rc)
	}
}
