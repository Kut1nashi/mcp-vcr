package protocol

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestReaderNDJSONAndCRLFAndBOM(t *testing.T) {
	input := "\r\n" +
		"\xEF\xBB\xBF{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\r\n" +
		"{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"tools/list\"}\n" +
		"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"

	r := NewReader(strings.NewReader(input))

	f1, err := r.ReadFrame()
	if err != nil {
		t.Fatalf("f1 err: %v", err)
	}
	if f1.Format != FormatNDJSON {
		t.Fatalf("expected ndjson, got %s", f1.Format)
	}
	m1 := ParseMeta(f1.Payload)
	if !m1.IsRequest || m1.IDKey != "n:1" || m1.Method != "initialize" {
		t.Fatalf("unexpected m1: %+v", m1)
	}

	f2, err := r.ReadFrame()
	if err != nil {
		t.Fatalf("f2 err: %v", err)
	}
	m2 := ParseMeta(f2.Payload)
	if !m2.IsRequest || m2.IDKey != "s:1" || m2.Method != "tools/list" {
		t.Fatalf("unexpected m2: %+v", m2)
	}
	if m1.IDKey == m2.IDKey {
		t.Fatalf("numeric 1 and string \"1\" must have distinct IDKeys")
	}

	f3, err := r.ReadFrame()
	if err != nil {
		t.Fatalf("f3 err: %v", err)
	}
	m3 := ParseMeta(f3.Payload)
	if !m3.IsNotification || m3.Method != "notifications/initialized" {
		t.Fatalf("unexpected m3: %+v", m3)
	}

	if _, err := r.ReadFrame(); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestReaderContentLengthCoalescedAndLarge(t *testing.T) {
	largeText := strings.Repeat("a", 200*1024)
	p1, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	p2, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "result": map[string]any{"blob": largeText}})

	var wire bytes.Buffer
	if err := WriteFrame(&wire, FormatContentLength, p1); err != nil {
		t.Fatalf("write p1: %v", err)
	}
	if err := WriteFrame(&wire, FormatContentLength, p2); err != nil {
		t.Fatalf("write p2: %v", err)
	}

	r := NewReader(&wire)
	f1, err := r.ReadFrame()
	if err != nil {
		t.Fatalf("read f1: %v", err)
	}
	if f1.Format != FormatContentLength || !bytes.Equal(f1.Payload, p1) {
		t.Fatalf("f1 mismatch: fmt=%s len=%d", f1.Format, len(f1.Payload))
	}

	f2, err := r.ReadFrame()
	if err != nil {
		t.Fatalf("read f2: %v", err)
	}
	if f2.Format != FormatContentLength || len(f2.Payload) != len(p2) {
		t.Fatalf("f2 mismatch: fmt=%s len=%d want=%d", f2.Format, len(f2.Payload), len(p2))
	}
}

func TestWriteFrameNDJSONNoCRLF(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FormatNDJSON, []byte("{\"a\":1}\r\n")); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte{'\r'}) {
		t.Fatalf("NDJSON output must not contain CR: %q", buf.String())
	}
	if !bytes.Equal(buf.Bytes(), []byte("{\"a\":1}\n")) {
		t.Fatalf("unexpected output: %q", buf.String())
	}
}

func TestReaderContentTypeBeforeContentLength(t *testing.T) {
	payload := `{"jsonrpc":"2.0","id":7,"method":"ping"}`
	wire := "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n" +
		"Content-Length: 40\r\n\r\n" +
		payload

	r := NewReader(strings.NewReader(wire))
	f, err := r.ReadFrame()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.Format != FormatContentLength {
		t.Fatalf("expected content-length format, got %s", f.Format)
	}
	if string(f.Payload) != payload {
		t.Fatalf("payload mismatch: got %q, want %q", string(f.Payload), payload)
	}
	if string(f.Raw) != wire {
		t.Fatalf("raw wire bytes altered")
	}

	// Missing Content-Length after Content-Type must error clearly.
	badWire := "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{}"
	if _, err := NewReader(strings.NewReader(badWire)).ReadFrame(); err == nil {
		t.Fatalf("expected error when Content-Length header is missing")
	}
}
