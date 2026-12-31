package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactJSONAllPatterns(t *testing.T) {
	engine := NewEngine(true)

	payload := map[string]any{
		"openai":    "sk-proj-1234567890abcdefghijklmnop",
		"anthropic": "sk-ant-1234567890abcdefghijklmnop",
		"github":    "ghp_1234567890abcdefghijklmnop",
		"aws":       "AKIAIOSFODNN7EXAMPLE",
		"google":    "AIzaSyD-1234567890abcdefghijklmnopqrstuvwxyz",
		"bearer":    "Bearer supersecrettokenvalue123456",
		"jwt":       "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"pem":       "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----",
		"db":        "postgres://admin:secretpass@localhost:5432/prod",
		"win_path":  `C:\Users\Alice\project\secret.env`,
		"unix_path": "/Users/bob/secrets/id_rsa",
		"safe":      "hello world",
	}
	raw, _ := json.Marshal(payload)

	out, changed, rules := engine.RedactJSON(raw)
	if !changed {
		t.Fatalf("expected redaction to occur")
	}
	if len(rules) < 9 {
		t.Fatalf("expected >= 9 rules matched, got %v", rules)
	}

	var decoded map[string]string
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("redacted output is not valid JSON: %v\n%s", err, string(out))
	}

	checks := map[string]string{
		"openai":    "<REDACTED:OPENAI_KEY>",
		"anthropic": "<REDACTED:ANTHROPIC_KEY>",
		"github":    "<REDACTED:GITHUB_TOKEN>",
		"aws":       "<REDACTED:AWS_ACCESS_KEY>",
		"google":    "<REDACTED:GOOGLE_API_KEY>",
		"bearer":    "Bearer <REDACTED:BEARER_TOKEN>",
		"jwt":       "<REDACTED:JWT>",
		"pem":       "<REDACTED:PEM_PRIVATE_KEY>",
		"db":        "<REDACTED:DB_CONN>",
		"win_path":  "<REDACTED:LOCAL_PATH>",
		"unix_path": "<REDACTED:LOCAL_PATH>",
		"safe":      "hello world",
	}
	for k, want := range checks {
		if decoded[k] != want {
			t.Errorf("field %q: got %q, want %q", k, decoded[k], want)
		}
	}

	if engine.TotalHits() < 11 {
		t.Fatalf("expected total hits >= 11, got %d", engine.TotalHits())
	}
}

func TestScanDoesNotMutate(t *testing.T) {
	engine := NewEngine(false)
	raw := json.RawMessage(`{"note":"token sk-proj-1234567890abcdefghijklmnop","path":"C:\\Users\\Alice\\a.txt"}`)
	orig := string(raw)

	findings := engine.ScanJSON(raw)
	if len(findings) != 1 || findings[0].Rule != "OPENAI_KEY" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if string(raw) != orig {
		t.Fatalf("scan mutated input")
	}
	if !strings.Contains(findings[0].Sample, "...") {
		t.Fatalf("expected masked sample, got %q", findings[0].Sample)
	}
}

func TestRedactJSONPreserves64BitIntegers(t *testing.T) {
	engine := NewEngine(false)
	raw := json.RawMessage(`{"id":9007199254740993,"token":"sk-proj-1234567890abcdefghijklmnop"}`)

	out, changed, _ := engine.RedactJSON(raw)
	if !changed {
		t.Fatalf("expected redaction")
	}
	if !strings.Contains(string(out), `"id":9007199254740993`) {
		t.Fatalf("64-bit integer lost precision during redaction: %s", string(out))
	}
}
