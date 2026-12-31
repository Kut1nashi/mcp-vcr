package audit

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kut1nashi/mcp-vcr/internal/tape"
)

func TestAuditPercentilesTokensAndSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.jsonl")

	w, err := tape.NewWriter(path)
	if err != nil {
		t.Fatal(err)
	}

	lats := []float64{10, 20, 30, 40, 100}
	for i, lat := range lats {
		idBytes, _ := json.Marshal(i + 1)
		l := lat
		w.Write(tape.Record{
			Seq:     int64(i*2 + 1),
			Dir:     tape.DirClientToServer,
			Method:  "tools/call",
			Tool:    "search",
			ID:      idBytes,
			Bytes:   80,
			Message: json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`),
		})
		msg := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`
		isErr := false
		if i == 4 {
			msg = `{"jsonrpc":"2.0","id":5,"result":{"content":[{"type":"text","text":"leaked sk-proj-1234567890abcdefghijklmnop"}],"isError":true}}`
			isErr = true
		}
		w.Write(tape.Record{
			Seq:       int64(i*2 + 2),
			Dir:       tape.DirServerToClient,
			Method:    "tools/call",
			Tool:      "search",
			ID:        idBytes,
			LatencyMS: &l,
			Bytes:     len(msg),
			IsError:   isErr,
			Message:   json.RawMessage(msg),
		})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	rep, err := AuditFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Methods) != 1 {
		t.Fatalf("expected 1 method bucket, got %d", len(rep.Methods))
	}
	m := rep.Methods[0]
	if m.Calls != 5 || m.Errors != 1 {
		t.Fatalf("unexpected counts: %+v", m)
	}
	if m.P50LatencyMS != 30 || m.MaxLatencyMS != 100 || m.P95LatencyMS <= 30 {
		t.Fatalf("unexpected latency percentiles: %+v", m)
	}
	if rep.EstimatedTokens <= 0 || !strings.Contains(rep.TokenHeuristicNote, "4 chars/token") {
		t.Fatalf("unexpected token heuristic: tokens=%d note=%q", rep.EstimatedTokens, rep.TokenHeuristicNote)
	}
	if len(rep.SecretAlerts) != 1 || rep.SecretAlerts[0].Rule != "OPENAI_KEY" {
		t.Fatalf("expected 1 OPENAI_KEY alert, got %+v", rep.SecretAlerts)
	}
}

func TestAuditCountsUnmatchedServerError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "parse_err.jsonl")

	w, err := tape.NewWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(tape.Record{
		Seq:     1,
		Dir:     tape.DirServerToClient,
		Bytes:   70,
		IsError: true,
		Message: json.RawMessage(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}`),
	})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	rep, err := AuditFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalErrors != 1 {
		t.Fatalf("expected TotalErrors=1 for unmatched server parse error, got %d", rep.TotalErrors)
	}
}
