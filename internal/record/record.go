package record

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Kut1nashi/mcp-vcr/internal/proc"
	"github.com/Kut1nashi/mcp-vcr/internal/protocol"
	"github.com/Kut1nashi/mcp-vcr/internal/redact"
	"github.com/Kut1nashi/mcp-vcr/internal/tape"
)

// Options configures a transparent stdio recording session.
type Options struct {
	TapePath    string
	Redact      bool
	RedactPaths bool
	MaxBody     int
	Quiet       bool
	Command     []string
	Env         []string
	Dir         string
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	// ShutdownGrace controls how long to wait for the server after stdin closes before terminating the tree.
	ShutdownGrace time.Duration
}

// Summary reports session statistics after recording finishes.
type Summary struct {
	TapePath      string
	TotalFrames   int64
	ClientFrames  int64
	ServerFrames  int64
	RedactionHits int
	RedactionByID map[string]int
}

type pendingRequest struct {
	Method string
	Tool   string
	Start  time.Time
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// Run starts the target MCP server, transparently proxies stdio JSON-RPC frames,
// and records structured metadata + payloads to the configured JSONL tape.
func Run(opts Options) (*Summary, error) {
	if opts.TapePath == "" {
		return nil, fmt.Errorf("tape path is required")
	}
	if len(opts.Command) == 0 {
		return nil, fmt.Errorf("server command is required")
	}
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = 2 * time.Second
	}

	tw, err := tape.NewWriter(opts.TapePath)
	if err != nil {
		return nil, err
	}

	var redactor *redact.Engine
	if opts.Redact || opts.RedactPaths {
		redactor = redact.NewEngine(opts.RedactPaths)
	}

	child, err := proc.Start(proc.Options{
		Command: opts.Command,
		Env:     opts.Env,
		Dir:     opts.Dir,
	})
	if err != nil {
		_ = tw.Close()
		return nil, fmt.Errorf("start mcp server: %w", err)
	}

	stderrW := &syncWriter{w: opts.Stderr}

	logStderr := func(format string, args ...any) {
		if opts.Quiet {
			return
		}
		_, _ = fmt.Fprintf(stderrW, "[mcp-vcr] "+format+"\n", args...)
	}

	logStderr("recording to %s", opts.TapePath)

	var (
		seqCounter   atomic.Int64
		clientFrames atomic.Int64
		serverFrames atomic.Int64
		pendingMu    sync.Mutex
		pending      = make(map[string]pendingRequest)
		stdoutMu     sync.Mutex
	)

	// Pass server stderr straight through to proxy stderr.
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(stderrW, child.Stderr)
	}()

	// Proxy c2s (client stdin -> server stdin).
	c2sDone := make(chan error, 1)
	go func() {
		reader := protocol.NewReader(opts.Stdin)
		defer func() { _ = child.Stdin.Close() }()

		for {
			frame, err := reader.ReadFrame()
			if err != nil {
				if err == io.EOF {
					c2sDone <- nil
					return
				}
				c2sDone <- fmt.Errorf("read client stdin: %w", err)
				return
			}

			// Forward raw wire bytes immediately without any mutation or redaction.
			if _, werr := child.Stdin.Write(frame.Raw); werr != nil {
				c2sDone <- fmt.Errorf("write server stdin: %w", werr)
				return
			}

			now := time.Now()
			meta := protocol.ParseMeta(frame.Payload)
			if meta.IsRequest && meta.HasID {
				pendingMu.Lock()
				pending[meta.IDKey] = pendingRequest{
					Method: meta.Method,
					Tool:   meta.Tool,
					Start:  now,
				}
				pendingMu.Unlock()
			}

			rec := buildRecord(seqCounter.Add(1), now, tape.DirClientToServer, frame, meta, nil, opts.MaxBody, redactor)
			tw.Write(rec)
			clientFrames.Add(1)
		}
	}()

	// Proxy s2c (server stdout -> client stdout).
	s2cDone := make(chan error, 1)
	go func() {
		reader := protocol.NewReader(child.Stdout)
		for {
			frame, err := reader.ReadFrame()
			if err != nil {
				if err == io.EOF {
					s2cDone <- nil
					return
				}
				s2cDone <- fmt.Errorf("read server stdout: %w", err)
				return
			}

			// CRITICAL: Forward raw wire bytes untouched to stdout. Never emit logs to stdout.
			stdoutMu.Lock()
			_, werr := opts.Stdout.Write(frame.Raw)
			stdoutMu.Unlock()
			if werr != nil {
				s2cDone <- fmt.Errorf("write client stdout: %w", werr)
				return
			}

			now := time.Now()
			meta := protocol.ParseMeta(frame.Payload)
			var latencyPtr *float64
			if meta.IsResponse && meta.HasID {
				pendingMu.Lock()
				if req, ok := pending[meta.IDKey]; ok {
					delete(pending, meta.IDKey)
					lat := float64(now.Sub(req.Start).Microseconds()) / 1000.0
					latencyPtr = &lat
					if meta.Method == "" {
						meta.Method = req.Method
					}
					if meta.Tool == "" {
						meta.Tool = req.Tool
					}
				}
				pendingMu.Unlock()
			}

			rec := buildRecord(seqCounter.Add(1), now, tape.DirServerToClient, frame, meta, latencyPtr, opts.MaxBody, redactor)
			tw.Write(rec)
			serverFrames.Add(1)
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	// Wait for client stdin to close, server stdout to close early, or an OS interrupt signal.
	var c2sErr, s2cErr error
	interrupted := false
	s2cFinished := false
	select {
	case c2sErr = <-c2sDone:
	case s2cErr = <-s2cDone:
		s2cFinished = true
		_ = child.Stdin.Close()
	case sig := <-sigCh:
		interrupted = true
		logStderr("received signal %v, flushing tape and stopping server tree", sig)
		_ = child.Stdin.Close()
		_ = child.KillTree()
	}

	// Give server a grace period to flush final responses after stdin closes.
	if !s2cFinished {
		if interrupted {
			s2cErr = <-s2cDone
			if s2cErr != nil {
				s2cErr = nil
			}
		} else {
			timer := time.NewTimer(opts.ShutdownGrace)
			select {
			case s2cErr = <-s2cDone:
				timer.Stop()
			case <-timer.C:
				_ = child.KillTree()
				s2cErr = <-s2cDone
			}
		}
	}

	// Ensure the entire process tree (including grandchildren) is terminated.
	_ = child.KillTree()
	_ = child.Wait()
	<-stderrDone

	// If server exited before stdin closed, allow a brief window for an already-completed c2s goroutine
	// to finish flushing its final record before closing the tape writer (without hanging on open stdin).
	if s2cFinished {
		drainTimer := time.NewTimer(50 * time.Millisecond)
		select {
		case err := <-c2sDone:
			drainTimer.Stop()
			if c2sErr == nil && err != nil {
				c2sErr = err
			}
		case <-drainTimer.C:
		}
	}

	tapeErr := tw.Close()

	summary := &Summary{
		TapePath:     opts.TapePath,
		TotalFrames:  seqCounter.Load(),
		ClientFrames: clientFrames.Load(),
		ServerFrames: serverFrames.Load(),
	}
	if redactor != nil {
		summary.RedactionHits = redactor.TotalHits()
		summary.RedactionByID = redactor.Stats()
	}

	logStderr("recorded %d frames (c2s=%d, s2c=%d, redactions=%d) -> %s",
		summary.TotalFrames, summary.ClientFrames, summary.ServerFrames, summary.RedactionHits, opts.TapePath)

	if c2sErr != nil {
		return summary, c2sErr
	}
	if s2cErr != nil {
		return summary, s2cErr
	}
	if tapeErr != nil {
		return summary, tapeErr
	}
	return summary, nil
}

func buildRecord(
	seq int64,
	ts time.Time,
	dir string,
	frame *protocol.Frame,
	meta protocol.Meta,
	latencyMS *float64,
	maxBody int,
	redactor *redact.Engine,
) tape.Record {
	msg := json.RawMessage(frame.Payload)
	rawBytes := len(frame.Payload)

	var (
		redacted   bool
		redactions []string
		truncated  bool
	)

	// Redact only the on-disk tape copy, never live traffic.
	if redactor != nil {
		msg, redacted, redactions = redactor.RedactJSON(msg)
	}
	msg = tape.SafeJSON(msg)
	if maxBody > 0 {
		msg, truncated = tape.TruncateBody(msg, maxBody)
	}

	return tape.Record{
		Seq:        seq,
		TS:         ts.UTC(),
		Dir:        dir,
		Framing:    string(frame.Format),
		ID:         meta.ID,
		Method:     meta.Method,
		Tool:       meta.Tool,
		LatencyMS:  latencyMS,
		Bytes:      rawBytes,
		IsError:    meta.HasError,
		Truncated:  truncated,
		Redacted:   redacted,
		Redactions: redactions,
		Message:    msg,
	}
}
