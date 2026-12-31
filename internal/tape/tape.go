package tape

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DirClientToServer marks messages flowing from the MCP client to the server.
	DirClientToServer = "c2s"
	// DirServerToClient marks messages flowing from the MCP server to the client.
	DirServerToClient = "s2c"
)

// Record represents a single captured JSON-RPC frame stored as one JSONL line.
type Record struct {
	Seq        int64           `json:"seq"`
	TS         time.Time       `json:"ts"`
	Dir        string          `json:"dir"`
	Framing    string          `json:"framing"`
	ID         json.RawMessage `json:"id,omitempty"`
	Method     string          `json:"method,omitempty"`
	Tool       string          `json:"tool,omitempty"`
	LatencyMS  *float64        `json:"latency_ms,omitempty"`
	Bytes      int             `json:"bytes"`
	IsError    bool            `json:"is_error,omitempty"`
	Truncated  bool            `json:"truncated,omitempty"`
	Redacted   bool            `json:"redacted,omitempty"`
	Redactions []string        `json:"redactions,omitempty"`
	Message    json.RawMessage `json:"message"`
}

// Writer asynchronously writes Record entries as JSONL lines to disk.
type Writer struct {
	file   *os.File
	bw     *bufio.Writer
	ch     chan Record
	done   chan struct{}
	errMu  sync.Mutex
	err    error
	closed bool
	mu     sync.Mutex
}

// NewWriter opens (or creates/truncates) path and starts the background writer goroutine.
func NewWriter(path string) (*Writer, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create tape directory: %w", err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("create tape file: %w", err)
	}
	w := &Writer{
		file: f,
		bw:   bufio.NewWriterSize(f, 64*1024),
		ch:   make(chan Record, 256),
		done: make(chan struct{}),
	}
	go w.loop()
	return w, nil
}

func (w *Writer) loop() {
	defer close(w.done)
	enc := json.NewEncoder(w.bw)
	enc.SetEscapeHTML(false)
	for rec := range w.ch {
		if err := enc.Encode(rec); err != nil {
			w.setErr(fmt.Errorf("write tape record seq=%d: %w", rec.Seq, err))
		}
	}
}

func (w *Writer) setErr(err error) {
	w.errMu.Lock()
	defer w.errMu.Unlock()
	if w.err == nil {
		w.err = err
	}
}

// Write queues a record for asynchronous persistence.
func (w *Writer) Write(rec Record) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.ch <- rec
}

// Close flushes all queued records and closes the underlying file.
func (w *Writer) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	close(w.ch)
	w.mu.Unlock()

	<-w.done

	flushErr := w.bw.Flush()
	closeErr := w.file.Close()

	w.errMu.Lock()
	writeErr := w.err
	w.errMu.Unlock()

	if writeErr != nil {
		return writeErr
	}
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}

// ReadAll reads all JSONL records from path, supporting very large lines.
func ReadAll(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open tape %s: %w", path, err)
	}
	defer f.Close()

	var records []Record
	scanner := bufio.NewScanner(f)
	// Allow lines up to 64 MiB for large tool payloads.
	scanner.Buffer(make([]byte, 64*1024), 64*1024*1024)

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Bytes()
		if lineNo == 1 {
			line = bytes.TrimPrefix(line, []byte{0xEF, 0xBB, 0xBF})
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("parse tape %s line %d: %w", path, lineNo, err)
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan tape %s: %w", path, err)
	}
	return records, nil
}

// SafeJSON ensures raw is valid JSON for JSONL persistence.
// If raw is malformed JSON, it wraps the raw payload in a valid JSON envelope.
func SafeJSON(raw []byte) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		cp := make([]byte, len(trimmed))
		copy(cp, trimmed)
		return json.RawMessage(cp)
	}
	wrapped, err := json.Marshal(map[string]any{
		"_mcp_vcr_raw": string(raw),
	})
	if err != nil {
		return json.RawMessage(`{"_mcp_vcr_raw":""}`)
	}
	return json.RawMessage(wrapped)
}

// TruncateBody limits a JSON message payload when maxBody > 0.
// When truncated, it replaces the payload with a valid JSON object summarizing the truncation.
func TruncateBody(raw json.RawMessage, maxBody int) (json.RawMessage, bool) {
	if maxBody <= 0 || len(raw) <= maxBody {
		return raw, false
	}
	previewLen := maxBody
	if previewLen > len(raw) {
		previewLen = len(raw)
	}
	// Avoid cutting in the middle of a multi-byte UTF-8 sequence.
	for previewLen > 0 && !utf8.Valid(raw[:previewLen]) && maxBody-previewLen < utf8.UTFMax {
		previewLen--
	}
	placeholder := map[string]any{
		"_mcp_vcr_truncated": true,
		"original_bytes":     len(raw),
		"preview":            string(raw[:previewLen]),
	}
	b, err := json.Marshal(placeholder)
	if err != nil {
		return raw, false
	}
	return b, true
}
