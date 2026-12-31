package record_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kut1nashi/mcp-vcr/internal/record"
	"github.com/Kut1nashi/mcp-vcr/internal/replay"
	"github.com/Kut1nashi/mcp-vcr/internal/tape"
	"github.com/Kut1nashi/mcp-vcr/internal/testutil"
)

func TestHelperFakeMCPProcess(t *testing.T) {
	if os.Getenv("MCP_VCR_TEST_HELPER") != "1" {
		return
	}
	if err := testutil.RunFakeMCPServer(os.Getenv("FAKE_MCP_MODE")); err != nil {
		fmt.Fprintf(os.Stderr, "fake mcp error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func helperCmd(mode string, extraEnv ...string) ([]string, []string) {
	cmd := []string{os.Args[0], "-test.run=TestHelperFakeMCPProcess"}
	env := append(os.Environ(), "MCP_VCR_TEST_HELPER=1", "FAKE_MCP_MODE="+mode)
	env = append(env, extraEnv...)
	return cmd, env
}

const sampleSession = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"query":"mcp"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fail_tool","arguments":{}}}
`

func TestRecordAndReplayEndToEnd(t *testing.T) {
	dir := t.TempDir()
	tapePath := filepath.Join(dir, "baseline.jsonl")
	replayOut := filepath.Join(dir, "replay.jsonl")

	cmd, env := helperCmd("normal")
	var stdout, stderr bytes.Buffer

	summary, err := record.Run(record.Options{
		TapePath: tapePath,
		Quiet:    true,
		Command:  cmd,
		Env:      env,
		Stdin:    strings.NewReader(sampleSession),
		Stdout:   &stdout,
		Stderr:   &stderr,
	})
	if err != nil {
		t.Fatalf("record failed: %v (stderr=%s)", err, stderr.String())
	}
	if summary.ClientFrames != 5 || summary.ServerFrames != 4 {
		t.Fatalf("unexpected frame counts: %+v", summary)
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected quiet stderr, got %q", stderr.String())
	}
	// Verify stdout contains ONLY valid JSON-RPC 2.0 lines (zero proxy log contamination).
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		var env struct {
			JSONRPC string `json:"jsonrpc"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil || env.JSONRPC != "2.0" {
			t.Fatalf("stdout polluted with non-MCP line: %q (err=%v)", line, err)
		}
	}

	// Replay against the same normal server -> PASS.
	repOK, err := replay.Run(replay.Options{
		TapePath: tapePath,
		OutPath:  replayOut,
		Timeout:  5 * time.Second,
		Quiet:    true,
		Command:  cmd,
		Env:      env,
	})
	if err != nil {
		t.Fatalf("replay normal failed: %v", err)
	}
	if repOK.HasRegression || repOK.FailedCount != 0 {
		t.Fatalf("expected clean replay, got %s", repOK.FormatText())
	}

	// Replay against breaking server -> FAIL with regressions detected.
	bCmd, bEnv := helperCmd("breaking")
	repBreak, err := replay.Run(replay.Options{
		TapePath: tapePath,
		Timeout:  5 * time.Second,
		Quiet:    true,
		Command:  bCmd,
		Env:      bEnv,
	})
	if err != nil {
		t.Fatalf("replay breaking failed: %v", err)
	}
	if !repBreak.HasRegression || len(repBreak.Findings) == 0 {
		t.Fatalf("expected regressions against breaking server, got %s", repBreak.FormatText())
	}
}

func TestRecordRedactsTapeButNotLiveTraffic(t *testing.T) {
	dir := t.TempDir()
	tapePath := filepath.Join(dir, "secrets.jsonl")

	cmd, env := helperCmd("secrets")
	var stdout bytes.Buffer

	summary, err := record.Run(record.Options{
		TapePath:    tapePath,
		Redact:      true,
		RedactPaths: true,
		Quiet:       true,
		Command:     cmd,
		Env:         env,
		Stdin:       strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"query":"x"}}}` + "\n"),
		Stdout:      &stdout,
	})
	if err != nil {
		t.Fatalf("record secrets failed: %v", err)
	}
	if summary.RedactionHits == 0 {
		t.Fatalf("expected redaction hits > 0")
	}

	// Live stdout MUST remain untouched (original fake secrets intact).
	live := stdout.String()
	if !strings.Contains(live, "sk-proj-1234567890abcdefghijklmnop") || !strings.Contains(live, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("live traffic was unexpectedly modified: %s", live)
	}

	// On-disk tape MUST be fully redacted.
	recs, err := tape.ReadAll(tapePath)
	if err != nil {
		t.Fatal(err)
	}
	rawTape, _ := os.ReadFile(tapePath)
	tapeText := string(rawTape)
	for _, forbidden := range []string{
		"sk-proj-1234567890abcdefghijklmnop",
		"sk-ant-1234567890abcdefghijklmnop",
		"ghp_1234567890abcdefghijklmnop",
		"AKIAIOSFODNN7EXAMPLE",
		"postgres://admin:secretpass@localhost:5432/prod",
		`C:\\Users\\Alice\\secrets\\config.yaml`,
	} {
		if strings.Contains(tapeText, forbidden) {
			t.Fatalf("tape leaked unredacted value %q", forbidden)
		}
	}
	if !strings.Contains(tapeText, "<REDACTED:OPENAI_KEY>") || !strings.Contains(tapeText, "<REDACTED:LOCAL_PATH>") {
		t.Fatalf("expected deterministic redaction tags in tape: %s", tapeText)
	}
	if len(recs) < 2 || !recs[1].Redacted {
		t.Fatalf("expected server record to be flagged redacted=true: %+v", recs)
	}
}

func TestReplayIgnoreDynamicFields(t *testing.T) {
	dir := t.TempDir()
	tapePath := filepath.Join(dir, "dynamic.jsonl")

	cmd, env := helperCmd("dynamic")
	_, err := record.Run(record.Options{
		TapePath: tapePath,
		Quiet:    true,
		Command:  cmd,
		Env:      env,
		Stdin:    strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"query":"x"}}}` + "\n"),
		Stdout:   &bytes.Buffer{},
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := replay.Run(replay.Options{
		TapePath:     tapePath,
		Strict:       true,
		IgnoreFields: []string{"timestamp", "requestId"},
		Timeout:      5 * time.Second,
		Quiet:        true,
		Command:      cmd,
		Env:          env,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.HasRegression {
		t.Fatalf("expected ignore-fields to pass strict replay, got %s", rep.FormatText())
	}
}

func TestProcessTreeCleanupGrandchild(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "grandchild.pid")
	tapePath := filepath.Join(dir, "grandchild.jsonl")

	cmd, env := helperCmd("grandchild", "FAKE_MCP_PID_FILE="+pidFile)
	_, err := record.Run(record.Options{
		TapePath:      tapePath,
		Quiet:         true,
		Command:       cmd,
		Env:           env,
		ShutdownGrace: 2 * time.Second,
		Stdin:         strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n"),
		Stdout:        &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("record grandchild failed: %v", err)
	}

	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read grandchild pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid grandchild pid %q: %v", string(data), err)
	}

	// Give OS a brief moment to finalize process termination.
	time.Sleep(300 * time.Millisecond)

	if processAlive(pid) {
		t.Fatalf("grandchild process pid=%d is still alive after record exit (GOOS=%s)", pid, runtime.GOOS)
	}
}

func TestRecordEarlyServerExitDoesNotHang(t *testing.T) {
	dir := t.TempDir()
	tapePath := filepath.Join(dir, "early_exit.jsonl")

	// Open stdin pipe that intentionally never closes while server exits immediately.
	pr, pw := io.Pipe()
	defer pw.Close()

	// Reuse helper binary with exit_early mode so it crashes immediately on startup.
	cmd, env := helperCmd("exit_early")

	done := make(chan error, 1)
	go func() {
		_, err := record.Run(record.Options{
			TapePath:      tapePath,
			Quiet:         true,
			Command:       cmd,
			Env:           env,
			ShutdownGrace: 200 * time.Millisecond,
			Stdin:         pr,
			Stdout:        &bytes.Buffer{},
			Stderr:        &bytes.Buffer{},
		})
		done <- err
	}()

	select {
	case <-done:
		// Returned promptly instead of hanging on open stdin.
	case <-time.After(3 * time.Second):
		t.Fatalf("record.Run hung when server exited early while stdin remained open")
	}
}
