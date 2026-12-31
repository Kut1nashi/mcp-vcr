package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Format identifies the stdio wire framing used for a JSON-RPC message.
type Format string

const (
	// FormatNDJSON represents newline-delimited JSON (the standard MCP stdio transport).
	FormatNDJSON Format = "ndjson"
	// FormatContentLength represents LSP-style "Content-Length: N\r\n\r\n" framing.
	FormatContentLength Format = "content-length"

	// MaxContentLength caps a single Content-Length frame to prevent OOM on corrupted streams.
	MaxContentLength = 64 * 1024 * 1024
)

// Frame holds a single decoded JSON-RPC message together with its exact raw wire bytes.
type Frame struct {
	Format  Format
	Payload []byte // JSON payload without framing headers or trailing newlines
	Raw     []byte // Exact wire bytes read from the stream for lossless forwarding
}

// Reader auto-detects and reads both NDJSON and Content-Length JSON-RPC frames
// from an io.Reader without a fixed 64KB token limit.
type Reader struct {
	br *bufio.Reader
}

// NewReader creates a Reader wrapping r with a generous read buffer.
func NewReader(r io.Reader) *Reader {
	return &Reader{
		br: bufio.NewReaderSize(r, 64*1024),
	}
}

// ReadFrame reads the next JSON-RPC frame from the underlying stream.
// Leading blank lines between NDJSON frames are skipped cleanly.
// Returns io.EOF when the stream ends before a new frame begins.
func (r *Reader) ReadFrame() (*Frame, error) {
	for {
		line, err := r.br.ReadBytes('\n')
		if len(line) == 0 && err != nil {
			return nil, err
		}

		// Handle Content-Length / LSP header framing (case-insensitive per HTTP/LSP conventions).
		trimmed := trimLineEnding(line)
		if isContentLengthHeader(trimmed) || isContentTypeHeader(trimmed) {
			return r.readContentLengthFrame(line, trimmed)
		}

		// Skip empty/whitespace-only lines before a frame.
		if len(bytes.TrimSpace(trimmed)) == 0 {
			if err != nil {
				return nil, err
			}
			continue
		}

		// Strip UTF-8 BOM only on payload parsing while keeping Raw untouched for lossless pass-through.
		payload := bytes.TrimPrefix(trimmed, []byte{0xEF, 0xBB, 0xBF})
		raw := make([]byte, len(line))
		copy(raw, line)
		payloadCopy := make([]byte, len(payload))
		copy(payloadCopy, payload)

		frame := &Frame{
			Format:  FormatNDJSON,
			Payload: payloadCopy,
			Raw:     raw,
		}
		// If we hit EOF without a trailing newline, return this last frame;
		// the next call will return io.EOF.
		return frame, nil
	}
}

func (r *Reader) readContentLengthFrame(firstLine, firstTrimmed []byte) (*Frame, error) {
	var rawBuf bytes.Buffer
	rawBuf.Write(firstLine)

	var contentLen int
	hasContentLength := false
	if isContentLengthHeader(firstTrimmed) {
		n, err := parseContentLength(string(firstTrimmed))
		if err != nil {
			return nil, err
		}
		contentLen = n
		hasContentLength = true
	}

	// Read remaining headers until the blank separator line (\r\n or \n).
	for {
		hline, err := r.br.ReadBytes('\n')
		if len(hline) > 0 {
			rawBuf.Write(hline)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		htrimmed := trimLineEnding(hline)
		if len(htrimmed) == 0 {
			break
		}
		if isContentLengthHeader(htrimmed) {
			n, err := parseContentLength(string(htrimmed))
			if err != nil {
				return nil, err
			}
			contentLen = n
			hasContentLength = true
		}
	}

	if !hasContentLength {
		return nil, fmt.Errorf("missing Content-Length header in framed message")
	}
	if contentLen < 0 {
		return nil, fmt.Errorf("invalid negative Content-Length: %d", contentLen)
	}
	if contentLen > MaxContentLength {
		return nil, fmt.Errorf("Content-Length %d exceeds maximum allowed %d bytes", contentLen, MaxContentLength)
	}

	payload := make([]byte, contentLen)
	if _, err := io.ReadFull(r.br, payload); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	rawBuf.Write(payload)

	cleanPayload := bytes.TrimPrefix(payload, []byte{0xEF, 0xBB, 0xBF})
	return &Frame{
		Format:  FormatContentLength,
		Payload: cleanPayload,
		Raw:     rawBuf.Bytes(),
	}, nil
}

// WriteFrame serializes payload using the specified wire framing format.
// For NDJSON, it guarantees a single LF terminator with no CR/CRLF pollution.
func WriteFrame(w io.Writer, format Format, payload []byte) error {
	clean := trimLineEnding(payload)
	switch format {
	case FormatContentLength:
		header := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(clean))
		if _, err := io.WriteString(w, header); err != nil {
			return err
		}
		_, err := w.Write(clean)
		return err
	default:
		if _, err := w.Write(clean); err != nil {
			return err
		}
		_, err := w.Write([]byte{'\n'})
		return err
	}
}

func trimLineEnding(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte{'\n'})
	b = bytes.TrimSuffix(b, []byte{'\r'})
	return b
}

func isContentLengthHeader(line []byte) bool {
	if len(line) < len("content-length:") {
		return false
	}
	return strings.EqualFold(string(line[:len("content-length:")]), "content-length:")
}

func isContentTypeHeader(line []byte) bool {
	if len(line) < len("content-type:") {
		return false
	}
	return strings.EqualFold(string(line[:len("content-type:")]), "content-type:")
}

func parseContentLength(line string) (int, error) {
	idx := strings.IndexByte(line, ':')
	if idx < 0 {
		return 0, fmt.Errorf("malformed header: %q", line)
	}
	val := strings.TrimSpace(line[idx+1:])
	n, err := strconv.Atoi(val)
	if err != nil {
		return 0, fmt.Errorf("invalid Content-Length %q: %w", val, err)
	}
	return n, nil
}
