package replay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Kut1nashi/mcp-vcr/internal/diff"
	"github.com/Kut1nashi/mcp-vcr/internal/proc"
	"github.com/Kut1nashi/mcp-vcr/internal/protocol"
	"github.com/Kut1nashi/mcp-vcr/internal/tape"
)

// Options configures deterministic offline tape replay and regression checking.
type Options struct {
	TapePath     string
	OutPath      string
	Strict       bool
	Timeout      time.Duration
	IgnoreFields []string
	ReportJSON   bool
	Quiet        bool
	Command      []string
	Env          []string
	Dir          string
	Stderr       io.Writer
}

// Finding represents a single replay regression or warning.
type Finding struct {
	Kind    string `json:"kind"` // timeout, new_error, schema_change, is_error_change, key_drift, content_mismatch
	Method  string `json:"method"`
	Tool    string `json:"tool,omitempty"`
	ID      string `json:"id,omitempty"`
	Message string `json:"message"`
}

// Report summarizes the outcome of a replay run.
type Report struct {
	TapePath      string    `json:"tape_path"`
	OutPath       string    `json:"out_path,omitempty"`
	ReplayedCount int       `json:"replayed_count"`
	PassedCount   int       `json:"passed_count"`
	FailedCount   int       `json:"failed_count"`
	HasRegression bool      `json:"has_regression"`
	Findings      []Finding `json:"findings"`
}

// Run replays all recorded c2s requests/notifications against opts.Command
// and verifies responses against the recorded baseline tape.
func Run(opts Options) (*Report, error) {
	if opts.TapePath == "" {
		return nil, fmt.Errorf("tape path is required")
	}
	if len(opts.Command) == 0 {
		return nil, fmt.Errorf("server command is required")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}

	records, err := tape.ReadAll(opts.TapePath)
	if err != nil {
		return nil, err
	}

	expectedByID := make(map[string]tape.Record)
	var c2sMessages []tape.Record
	for _, rec := range records {
		switch rec.Dir {
		case tape.DirClientToServer:
			c2sMessages = append(c2sMessages, rec)
		case tape.DirServerToClient:
			meta := protocol.ParseMeta(rec.Message)
			if meta.IsResponse && meta.HasID {
				expectedByID[meta.IDKey] = rec
			}
		}
	}

	var outWriter *tape.Writer
	if opts.OutPath != "" {
		outWriter, err = tape.NewWriter(opts.OutPath)
		if err != nil {
			return nil, err
		}
		defer func() {
			if outWriter != nil {
				_ = outWriter.Close()
			}
		}()
	}

	child, err := proc.Start(proc.Options{
		Command: opts.Command,
		Env:     opts.Env,
		Dir:     opts.Dir,
	})
	if err != nil {
		return nil, fmt.Errorf("start mcp server: %w", err)
	}
	// Discard or forward server stderr depending on Quiet.
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		if opts.Quiet {
			_, _ = io.Copy(io.Discard, child.Stderr)
		} else {
			_, _ = io.Copy(opts.Stderr, child.Stderr)
		}
	}()

	// Single LIFO-safe teardown defer: close stdin and kill process tree BEFORE waiting for stderr EOF.
	defer func() {
		_ = child.Stdin.Close()
		_ = child.KillTree()
		_ = child.Wait()
		<-stderrDone
	}()

	// Background reader pushes decoded s2c frames onto a channel so we can apply per-request timeouts.
	type frameEvent struct {
		frame *protocol.Frame
		err   error
		ts    time.Time
	}
	frameCh := make(chan frameEvent, 64)
	go func() {
		reader := protocol.NewReader(child.Stdout)
		for {
			f, rerr := reader.ReadFrame()
			frameCh <- frameEvent{frame: f, err: rerr, ts: time.Now()}
			if rerr != nil {
				return
			}
		}
	}()

	ignoreSet := make(map[string]bool)
	for _, f := range opts.IgnoreFields {
		f = strings.TrimSpace(f)
		if f != "" {
			ignoreSet[f] = true
		}
	}

	report := &Report{
		TapePath: opts.TapePath,
		OutPath:  opts.OutPath,
	}

	var seq atomic.Int64
	bufferedByID := make(map[string]frameEvent)

	for _, req := range c2sMessages {
		if req.Truncated {
			report.Findings = append(report.Findings, Finding{
				Kind:    "truncated_request",
				Method:  req.Method,
				Tool:    req.Tool,
				ID:      string(req.ID),
				Message: "recorded request was truncated by --max-body and cannot be replayed accurately",
			})
			report.FailedCount++
			report.HasRegression = true
			continue
		}

		meta := protocol.ParseMeta(req.Message)
		framing := protocol.Format(req.Framing)
		if framing == "" {
			framing = protocol.FormatNDJSON
		}

		sendTime := time.Now()
		if err := protocol.WriteFrame(child.Stdin, framing, req.Message); err != nil {
			report.Findings = append(report.Findings, Finding{
				Kind:    "new_error",
				Method:  meta.Method,
				Tool:    meta.Tool,
				ID:      string(req.ID),
				Message: fmt.Sprintf("failed to write request: %v", err),
			})
			report.FailedCount++
			report.HasRegression = true
			continue
		}

		if outWriter != nil {
			outWriter.Write(tape.Record{
				Seq:     seq.Add(1),
				TS:      sendTime.UTC(),
				Dir:     tape.DirClientToServer,
				Framing: string(framing),
				ID:      meta.ID,
				Method:  meta.Method,
				Tool:    meta.Tool,
				Bytes:   len(req.Message),
				Message: req.Message,
			})
		}

		report.ReplayedCount++

		// Notifications do not expect a response.
		if meta.IsNotification || !meta.HasID {
			continue
		}

		var ev frameEvent
		var ok bool
		if cached, exists := bufferedByID[meta.IDKey]; exists {
			delete(bufferedByID, meta.IDKey)
			ev = cached
			ok = true
		} else {
			timer := time.NewTimer(opts.Timeout)
		waitLoop:
			for {
				select {
				case got := <-frameCh:
					if got.err != nil {
						timer.Stop()
						report.Findings = append(report.Findings, Finding{
							Kind:    "new_error",
							Method:  meta.Method,
							Tool:    meta.Tool,
							ID:      string(meta.ID),
							Message: fmt.Sprintf("server closed before response: %v", got.err),
						})
						report.FailedCount++
						report.HasRegression = true
						break waitLoop
					}
					respMeta := protocol.ParseMeta(got.frame.Payload)
					if respMeta.IsResponse && respMeta.HasID && respMeta.IDKey == meta.IDKey {
						timer.Stop()
						ev = got
						ok = true
						break waitLoop
					}
					// Record unsolicited server notifications or server-to-client requests,
					// and buffer out-of-order responses for later requests.
					if respMeta.IsResponse && respMeta.HasID {
						bufferedByID[respMeta.IDKey] = got
					} else if outWriter != nil {
						outWriter.Write(tape.Record{
							Seq:     seq.Add(1),
							TS:      got.ts.UTC(),
							Dir:     tape.DirServerToClient,
							Framing: string(got.frame.Format),
							ID:      respMeta.ID,
							Method:  respMeta.Method,
							Bytes:   len(got.frame.Payload),
							Message: tape.SafeJSON(got.frame.Payload),
						})
					}
				case <-timer.C:
					report.Findings = append(report.Findings, Finding{
						Kind:    "timeout",
						Method:  meta.Method,
						Tool:    meta.Tool,
						ID:      string(meta.ID),
						Message: fmt.Sprintf("timed out after %s waiting for response", opts.Timeout),
					})
					report.FailedCount++
					report.HasRegression = true
					break waitLoop
				}
			}
		}

		if !ok {
			continue
		}

		lat := float64(ev.ts.Sub(sendTime).Microseconds()) / 1000.0
		respMeta := protocol.ParseMeta(ev.frame.Payload)
		if outWriter != nil {
			outWriter.Write(tape.Record{
				Seq:       seq.Add(1),
				TS:        ev.ts.UTC(),
				Dir:       tape.DirServerToClient,
				Framing:   string(ev.frame.Format),
				ID:        respMeta.ID,
				Method:    meta.Method,
				Tool:      meta.Tool,
				LatencyMS: &lat,
				Bytes:     len(ev.frame.Payload),
				IsError:   respMeta.HasError,
				Message:   ev.frame.Payload,
			})
		}

		exp, hasExpected := expectedByID[meta.IDKey]
		if !hasExpected {
			report.PassedCount++
			continue
		}
		if exp.Truncated {
			report.Findings = append(report.Findings, Finding{
				Kind:    "truncated_baseline",
				Method:  meta.Method,
				Tool:    meta.Tool,
				ID:      string(meta.ID),
				Message: "baseline response was truncated by --max-body and cannot be compared reliably",
			})
			report.FailedCount++
			report.HasRegression = true
			continue
		}

		findings := compareResponse(meta.Method, meta.Tool, string(meta.ID), exp.Message, ev.frame.Payload, opts.Strict, ignoreSet)
		if len(findings) > 0 {
			report.Findings = append(report.Findings, findings...)
			report.FailedCount++
			report.HasRegression = true
		} else {
			report.PassedCount++
		}
	}

	if outWriter != nil {
		if err := outWriter.Close(); err != nil {
			return report, err
		}
		outWriter = nil
	}

	return report, nil
}

// FormatText returns a human-readable replay summary.
func (r *Report) FormatText() string {
	var b strings.Builder
	status := "PASS"
	if r.HasRegression {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "mcp-vcr replay [%s]: %s\n", status, r.TapePath)
	fmt.Fprintf(&b, "Replayed: %d | Passed: %d | Failed: %d\n", r.ReplayedCount, r.PassedCount, r.FailedCount)
	if len(r.Findings) > 0 {
		b.WriteString("\n[Regressions]\n")
		for _, f := range r.Findings {
			target := f.Method
			if f.Tool != "" {
				target = fmt.Sprintf("%s(%s)", f.Method, f.Tool)
			}
			fmt.Fprintf(&b, "  - [%s] %s id=%s: %s\n", f.Kind, target, f.ID, f.Message)
		}
	}
	return b.String()
}

// FormatJSON returns the JSON representation of the replay report.
func (r *Report) FormatJSON() (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	return string(b), err
}

func compareResponse(method, tool, id string, expectedRaw, actualRaw json.RawMessage, strict bool, ignoreFields map[string]bool) []Finding {
	var findings []Finding

	var expEnv, actEnv struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	_ = json.Unmarshal(expectedRaw, &expEnv)
	_ = json.Unmarshal(actualRaw, &actEnv)

	expHasErr := len(bytes.TrimSpace(expEnv.Error)) > 0 && !bytes.Equal(bytes.TrimSpace(expEnv.Error), []byte("null"))
	actHasErr := len(bytes.TrimSpace(actEnv.Error)) > 0 && !bytes.Equal(bytes.TrimSpace(actEnv.Error), []byte("null"))

	if !expHasErr && actHasErr {
		findings = append(findings, Finding{
			Kind:    "new_error",
			Method:  method,
			Tool:    tool,
			ID:      id,
			Message: fmt.Sprintf("new JSON-RPC error returned: %s", string(actEnv.Error)),
		})
		return findings
	}
	if expHasErr && actHasErr {
		var expErrObj, actErrObj struct {
			Code int `json:"code"`
		}
		if json.Unmarshal(expEnv.Error, &expErrObj) == nil && json.Unmarshal(actEnv.Error, &actErrObj) == nil && expErrObj.Code != actErrObj.Code {
			findings = append(findings, Finding{
				Kind:    "error_code_change",
				Method:  method,
				Tool:    tool,
				ID:      id,
				Message: fmt.Sprintf("JSON-RPC error code changed (%d -> %d)", expErrObj.Code, actErrObj.Code),
			})
		}
	}

	// Special semantic assertions for tools/list, resources/list, and prompts/list.
	if method == "tools/list" && len(expEnv.Result) > 0 && len(actEnv.Result) > 0 {
		var expList, actList struct {
			Tools []diff.ToolDef `json:"tools"`
		}
		if json.Unmarshal(expEnv.Result, &expList) == nil && json.Unmarshal(actEnv.Result, &actList) == nil {
			expMap := make(map[string]diff.ToolDef, len(expList.Tools))
			actMap := make(map[string]diff.ToolDef, len(actList.Tools))
			for _, t := range expList.Tools {
				expMap[t.Name] = t
			}
			for _, t := range actList.Tools {
				actMap[t.Name] = t
			}
			changes := diff.DiffTools(expMap, actMap)
			for _, ch := range changes {
				if ch.Severity == diff.SeverityBreaking || strict {
					findings = append(findings, Finding{
						Kind:    "schema_change",
						Method:  method,
						Tool:    ch.Name,
						ID:      id,
						Message: fmt.Sprintf("[%s] %s", ch.Severity, ch.Detail),
					})
				}
			}
		}
	}

	if method == "resources/list" && len(expEnv.Result) > 0 && len(actEnv.Result) > 0 {
		var expList, actList struct {
			Resources []diff.ResourceDef `json:"resources"`
		}
		if json.Unmarshal(expEnv.Result, &expList) == nil && json.Unmarshal(actEnv.Result, &actList) == nil {
			expMap := make(map[string]diff.ResourceDef, len(expList.Resources))
			actMap := make(map[string]diff.ResourceDef, len(actList.Resources))
			for _, r := range expList.Resources {
				expMap[r.URI] = r
			}
			for _, r := range actList.Resources {
				actMap[r.URI] = r
			}
			for _, ch := range diff.DiffResources(expMap, actMap) {
				if ch.Severity == diff.SeverityBreaking || strict {
					findings = append(findings, Finding{
						Kind:    "schema_change",
						Method:  method,
						Tool:    ch.Name,
						ID:      id,
						Message: fmt.Sprintf("[%s] %s", ch.Severity, ch.Detail),
					})
				}
			}
		}
	}

	if method == "prompts/list" && len(expEnv.Result) > 0 && len(actEnv.Result) > 0 {
		var expList, actList struct {
			Prompts []diff.PromptDef `json:"prompts"`
		}
		if json.Unmarshal(expEnv.Result, &expList) == nil && json.Unmarshal(actEnv.Result, &actList) == nil {
			expMap := make(map[string]diff.PromptDef, len(expList.Prompts))
			actMap := make(map[string]diff.PromptDef, len(actList.Prompts))
			for _, p := range expList.Prompts {
				expMap[p.Name] = p
			}
			for _, p := range actList.Prompts {
				actMap[p.Name] = p
			}
			for _, ch := range diff.DiffPrompts(expMap, actMap) {
				if ch.Severity == diff.SeverityBreaking || strict {
					findings = append(findings, Finding{
						Kind:    "schema_change",
						Method:  method,
						Tool:    ch.Name,
						ID:      id,
						Message: fmt.Sprintf("[%s] %s", ch.Severity, ch.Detail),
					})
				}
			}
		}
	}

	// Check tools/call isError changes and JSON structural key drift.
	if method == "tools/call" && len(expEnv.Result) > 0 && len(actEnv.Result) > 0 {
		var expRes, actRes struct {
			IsError bool `json:"isError"`
		}
		_ = json.Unmarshal(expEnv.Result, &expRes)
		_ = json.Unmarshal(actEnv.Result, &actRes)
		if expRes.IsError != actRes.IsError {
			findings = append(findings, Finding{
				Kind:    "is_error_change",
				Method:  method,
				Tool:    tool,
				ID:      id,
				Message: fmt.Sprintf("isError changed (%v -> %v)", expRes.IsError, actRes.IsError),
			})
		}
	}

	// Compare structural keys (after removing ignored dynamic fields), preserving integer precision.
	expVal, err1 := decodeJSONWithNumber(expectedRaw)
	actVal, err2 := decodeJSONWithNumber(actualRaw)
	if err1 == nil && err2 == nil {
		expClean := stripIgnoredFields(expVal, ignoreFields)
		actClean := stripIgnoredFields(actVal, ignoreFields)

		if method == "tools/call" || strict {
			if strict {
				if !reflect.DeepEqual(expClean, actClean) {
					findings = append(findings, Finding{
						Kind:    "content_mismatch",
						Method:  method,
						Tool:    tool,
						ID:      id,
						Message: "response payload differs from baseline (strict mode)",
					})
				}
			} else {
				expKeys := collectKeys(expClean, "")
				actKeys := collectKeys(actClean, "")
				if !equalStringSlices(expKeys, actKeys) {
					findings = append(findings, Finding{
						Kind:    "key_drift",
						Method:  method,
						Tool:    tool,
						ID:      id,
						Message: fmt.Sprintf("JSON key structure drifted (expected %v, got %v)", expKeys, actKeys),
					})
				}
			}
		}
	}

	return findings
}

func decodeJSONWithNumber(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func stripIgnoredFields(v any, ignore map[string]bool) any {
	if len(ignore) == 0 {
		return v
	}
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if ignore[k] {
				continue
			}
			out[k] = stripIgnoredFields(item, ignore)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = stripIgnoredFields(item, ignore)
		}
		return out
	default:
		return v
	}
}

func collectKeys(v any, prefix string) []string {
	var keys []string
	switch val := v.(type) {
	case map[string]any:
		ks := make([]string, 0, len(val))
		for k := range val {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			keys = append(keys, path)
			keys = append(keys, collectKeys(val[k], path)...)
		}
	case []any:
		for _, item := range val {
			keys = append(keys, collectKeys(item, prefix+"[]")...)
		}
	}
	// Deduplicate while keeping sorted order.
	if len(keys) <= 1 {
		return keys
	}
	sort.Strings(keys)
	out := keys[:1]
	for _, k := range keys[1:] {
		if k != out[len(out)-1] {
			out = append(out, k)
		}
	}
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
