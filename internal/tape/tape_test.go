package tape

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateBodyPreservesValidUTF8(t *testing.T) {
	raw := json.RawMessage(`{"text":"中文测试字符串内容非常长超过截断长度限制"}`)
	// Choose a byte cut point that lands inside a 3-byte UTF-8 rune.
	out, truncated := TruncateBody(raw, 14)
	if !truncated {
		t.Fatalf("expected truncation")
	}
	var obj struct {
		Truncated bool   `json:"_mcp_vcr_truncated"`
		Bytes     int    `json:"original_bytes"`
		Preview   string `json:"preview"`
	}
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("truncated output must be valid JSON: %v", err)
	}
	if !obj.Truncated || obj.Bytes != len(raw) {
		t.Fatalf("unexpected metadata: %+v", obj)
	}
	if !utf8.ValidString(obj.Preview) || strings.ContainsRune(obj.Preview, utf8.RuneError) {
		t.Fatalf("preview corrupted UTF-8 boundary: %q", obj.Preview)
	}
}

func TestSafeJSONWrapsMalformedPayload(t *testing.T) {
	valid := SafeJSON([]byte(`{"ok":true}`))
	if string(valid) != `{"ok":true}` {
		t.Fatalf("unexpected valid passthrough: %s", string(valid))
	}

	malformed := SafeJSON([]byte(`not-valid-json`))
	if !json.Valid(malformed) {
		t.Fatalf("expected valid JSON wrapper, got: %s", string(malformed))
	}
	var obj map[string]string
	if err := json.Unmarshal(malformed, &obj); err != nil || obj["_mcp_vcr_raw"] != "not-valid-json" {
		t.Fatalf("unexpected wrapped content: %+v (err=%v)", obj, err)
	}
}

func TestReadAllHandlesBOMAndBlankLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bom.jsonl")
	content := "\xEF\xBB\xBF{\"seq\":1,\"dir\":\"c2s\",\"framing\":\"ndjson\",\"bytes\":2,\"message\":{}}\r\n   \r\n{\"seq\":2,\"dir\":\"s2c\",\"framing\":\"ndjson\",\"bytes\":2,\"message\":{}}\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadAll(path)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if len(recs) != 2 || recs[0].Seq != 1 || recs[1].Seq != 2 {
		t.Fatalf("unexpected records: %+v", recs)
	}
}
