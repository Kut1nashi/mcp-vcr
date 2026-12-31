package diff

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/Kut1nashi/mcp-vcr/internal/protocol"
	"github.com/Kut1nashi/mcp-vcr/internal/tape"
)

// Severity classifies a schema or contract change.
type Severity string

const (
	SeverityBreaking    Severity = "BREAKING"
	SeverityNonBreaking Severity = "NON-BREAKING"
)

// SchemaChange describes a single semantic difference in MCP tools, resources, or prompts.
type SchemaChange struct {
	Severity Severity `json:"severity"`
	Category string   `json:"category"` // tool, resource, prompt
	Name     string   `json:"name"`
	Field    string   `json:"field,omitempty"`
	Detail   string   `json:"detail"`
}

// CallStatDelta compares invocation volume, error rate, latency, and payload size for a method or tool.
type CallStatDelta struct {
	Key              string  `json:"key"`
	OldCalls         int     `json:"old_calls"`
	NewCalls         int     `json:"new_calls"`
	OldErrors        int     `json:"old_errors"`
	NewErrors        int     `json:"new_errors"`
	OldErrorRate     float64 `json:"old_error_rate"`
	NewErrorRate     float64 `json:"new_error_rate"`
	OldAvgLatencyMS  float64 `json:"old_avg_latency_ms"`
	NewAvgLatencyMS  float64 `json:"new_avg_latency_ms"`
	LatencyDeltaPct  float64 `json:"latency_delta_pct,omitempty"`
	LatencyRegressed bool    `json:"latency_regressed,omitempty"`
	OldAvgBytes      float64 `json:"old_avg_bytes"`
	NewAvgBytes      float64 `json:"new_avg_bytes"`
	BytesDeltaPct    float64 `json:"bytes_delta_pct,omitempty"`
	PayloadBloated   bool    `json:"payload_bloated,omitempty"`
}

// Report contains the complete semantic diff between two MCP tapes.
type Report struct {
	OldTape       string          `json:"old_tape"`
	NewTape       string          `json:"new_tape"`
	BreakingCount int             `json:"breaking_count"`
	NonBreakCount int             `json:"non_breaking_count"`
	SchemaChanges []SchemaChange  `json:"schema_changes"`
	CallDeltas    []CallStatDelta `json:"call_deltas"`
}

// ToolDef represents an MCP tool definition from tools/list.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ResourceDef represents an MCP resource definition from resources/list.
type ResourceDef struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

// PromptArgDef represents a prompt argument definition.
type PromptArgDef struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

// PromptDef represents an MCP prompt definition from prompts/list.
type PromptDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Arguments   []PromptArgDef `json:"arguments"`
}

// Snapshot holds extracted MCP contract schemas and call stats from a tape.
type Snapshot struct {
	Tools     map[string]ToolDef
	Resources map[string]ResourceDef
	Prompts   map[string]PromptDef
	Stats     map[string]*aggStat
}

type aggStat struct {
	Calls      int
	Errors     int
	Latencies  []float64
	TotalBytes int
}

// CompareFiles loads two JSONL tapes and computes their semantic MCP diff.
func CompareFiles(oldPath, newPath string) (*Report, error) {
	oldRecs, err := tape.ReadAll(oldPath)
	if err != nil {
		return nil, err
	}
	newRecs, err := tape.ReadAll(newPath)
	if err != nil {
		return nil, err
	}
	rep := Compare(oldRecs, newRecs)
	rep.OldTape = oldPath
	rep.NewTape = newPath
	return rep, nil
}

// Compare computes the semantic MCP diff between two sets of tape records.
func Compare(oldRecs, newRecs []tape.Record) *Report {
	oldSnap := ExtractSnapshot(oldRecs)
	newSnap := ExtractSnapshot(newRecs)

	var changes []SchemaChange
	changes = append(changes, DiffTools(oldSnap.Tools, newSnap.Tools)...)
	changes = append(changes, DiffResources(oldSnap.Resources, newSnap.Resources)...)
	changes = append(changes, DiffPrompts(oldSnap.Prompts, newSnap.Prompts)...)

	rep := &Report{
		SchemaChanges: changes,
		CallDeltas:    diffCallStats(oldSnap.Stats, newSnap.Stats),
	}
	for _, ch := range changes {
		if ch.Severity == SeverityBreaking {
			rep.BreakingCount++
		} else {
			rep.NonBreakCount++
		}
	}
	return rep
}

// ExtractSnapshot parses MCP schemas and call statistics from a tape record slice.
func ExtractSnapshot(records []tape.Record) *Snapshot {
	snap := &Snapshot{
		Tools:     make(map[string]ToolDef),
		Resources: make(map[string]ResourceDef),
		Prompts:   make(map[string]PromptDef),
		Stats:     make(map[string]*aggStat),
	}

	reqMethod := make(map[string]string)
	reqTool := make(map[string]string)

	for _, rec := range records {
		meta := protocol.ParseMeta(rec.Message)
		method := rec.Method
		if method == "" {
			method = meta.Method
		}
		tool := rec.Tool
		if tool == "" {
			tool = meta.Tool
		}

		if rec.Dir == tape.DirClientToServer && meta.HasID && method != "" {
			reqMethod[meta.IDKey] = method
			if tool != "" {
				reqTool[meta.IDKey] = tool
			}
			continue
		}

		if rec.Dir != tape.DirServerToClient {
			continue
		}

		if method == "" && meta.HasID {
			method = reqMethod[meta.IDKey]
		}
		if tool == "" && meta.HasID {
			tool = reqTool[meta.IDKey]
		}

		key := method
		if tool != "" {
			key = "tools/call:" + tool
		}
		if key != "" {
			st, ok := snap.Stats[key]
			if !ok {
				st = &aggStat{}
				snap.Stats[key] = st
			}
			st.Calls++
			if rec.IsError || meta.HasError {
				st.Errors++
			}
			if rec.LatencyMS != nil {
				st.Latencies = append(st.Latencies, *rec.LatencyMS)
			}
			st.TotalBytes += rec.Bytes
		}

		// Extract schema lists from JSON-RPC response payloads.
		var env struct {
			Result json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(rec.Message, &env); err != nil || len(env.Result) == 0 {
			continue
		}

		switch method {
		case "tools/list":
			var res struct {
				Tools []ToolDef `json:"tools"`
			}
			if err := json.Unmarshal(env.Result, &res); err == nil {
				for _, t := range res.Tools {
					snap.Tools[t.Name] = t
				}
			}
		case "resources/list":
			var res struct {
				Resources []ResourceDef `json:"resources"`
			}
			if err := json.Unmarshal(env.Result, &res); err == nil {
				for _, r := range res.Resources {
					snap.Resources[r.URI] = r
				}
			}
		case "prompts/list":
			var res struct {
				Prompts []PromptDef `json:"prompts"`
			}
			if err := json.Unmarshal(env.Result, &res); err == nil {
				for _, p := range res.Prompts {
					snap.Prompts[p.Name] = p
				}
			}
		}
	}

	return snap
}

// DiffTools detects BREAKING and NON-BREAKING changes across MCP tool definitions.
func DiffTools(oldTools, newTools map[string]ToolDef) []SchemaChange {
	var changes []SchemaChange

	oldNames := sortedKeys(oldTools)
	for _, name := range oldNames {
		if _, ok := newTools[name]; !ok {
			changes = append(changes, SchemaChange{
				Severity: SeverityBreaking,
				Category: "tool",
				Name:     name,
				Detail:   "tool removed",
			})
		}
	}

	newNames := sortedKeys(newTools)
	for _, name := range newNames {
		nt := newTools[name]
		ot, ok := oldTools[name]
		if !ok {
			changes = append(changes, SchemaChange{
				Severity: SeverityNonBreaking,
				Category: "tool",
				Name:     name,
				Detail:   "tool added",
			})
			continue
		}
		if ot.Description != nt.Description {
			changes = append(changes, SchemaChange{
				Severity: SeverityNonBreaking,
				Category: "tool",
				Name:     name,
				Field:    "description",
				Detail:   fmt.Sprintf("description updated (%q -> %q)", ot.Description, nt.Description),
			})
		}
		changes = append(changes, diffInputSchema(name, ot.InputSchema, nt.InputSchema)...)
	}

	return changes
}

func diffInputSchema(toolName string, oldSchema, newSchema map[string]any) []SchemaChange {
	var changes []SchemaChange

	oldReq := toStringSet(oldSchema["required"])
	newReq := toStringSet(newSchema["required"])
	for _, req := range sortedBoolKeys(newReq) {
		if !oldReq[req] {
			changes = append(changes, SchemaChange{
				Severity: SeverityBreaking,
				Category: "tool",
				Name:     toolName,
				Field:    "inputSchema.required." + req,
				Detail:   fmt.Sprintf("new required field %q added", req),
			})
		}
	}
	for _, req := range sortedBoolKeys(oldReq) {
		if !newReq[req] {
			changes = append(changes, SchemaChange{
				Severity: SeverityNonBreaking,
				Category: "tool",
				Name:     toolName,
				Field:    "inputSchema.required." + req,
				Detail:   fmt.Sprintf("required constraint removed from %q", req),
			})
		}
	}

	oldProps, _ := oldSchema["properties"].(map[string]any)
	newProps, _ := newSchema["properties"].(map[string]any)

	oldPropKeys := sortedKeysAny(oldProps)
	for _, k := range oldPropKeys {
		np, ok := newProps[k]
		if !ok {
			changes = append(changes, SchemaChange{
				Severity: SeverityBreaking,
				Category: "tool",
				Name:     toolName,
				Field:    "inputSchema.properties." + k,
				Detail:   fmt.Sprintf("parameter %q removed", k),
			})
			continue
		}
		opMap, _ := oldProps[k].(map[string]any)
		npMap, _ := np.(map[string]any)
		oldType := fmt.Sprint(opMap["type"])
		newType := fmt.Sprint(npMap["type"])
		if oldType != newType {
			changes = append(changes, SchemaChange{
				Severity: SeverityBreaking,
				Category: "tool",
				Name:     toolName,
				Field:    "inputSchema.properties." + k + ".type",
				Detail:   fmt.Sprintf("parameter %q type changed (%s -> %s)", k, oldType, newType),
			})
		}
		oldDesc := fmt.Sprint(opMap["description"])
		newDesc := fmt.Sprint(npMap["description"])
		if oldDesc != newDesc && (opMap["description"] != nil || npMap["description"] != nil) {
			changes = append(changes, SchemaChange{
				Severity: SeverityNonBreaking,
				Category: "tool",
				Name:     toolName,
				Field:    "inputSchema.properties." + k + ".description",
				Detail:   fmt.Sprintf("parameter %q description updated", k),
			})
		}
	}

	newPropKeys := sortedKeysAny(newProps)
	for _, k := range newPropKeys {
		if _, ok := oldProps[k]; !ok {
			if newReq[k] {
				// Already reported above as BREAKING new required field.
				continue
			}
			changes = append(changes, SchemaChange{
				Severity: SeverityNonBreaking,
				Category: "tool",
				Name:     toolName,
				Field:    "inputSchema.properties." + k,
				Detail:   fmt.Sprintf("optional parameter %q added", k),
			})
		}
	}

	return changes
}

// DiffResources compares MCP resource lists.
func DiffResources(oldRes, newRes map[string]ResourceDef) []SchemaChange {
	var changes []SchemaChange
	for _, uri := range sortedKeysRes(oldRes) {
		if _, ok := newRes[uri]; !ok {
			changes = append(changes, SchemaChange{
				Severity: SeverityBreaking,
				Category: "resource",
				Name:     uri,
				Detail:   "resource removed",
			})
		}
	}
	for _, uri := range sortedKeysRes(newRes) {
		nr := newRes[uri]
		or, ok := oldRes[uri]
		if !ok {
			changes = append(changes, SchemaChange{
				Severity: SeverityNonBreaking,
				Category: "resource",
				Name:     uri,
				Detail:   "resource added",
			})
			continue
		}
		if or.MimeType != nr.MimeType {
			changes = append(changes, SchemaChange{
				Severity: SeverityBreaking,
				Category: "resource",
				Name:     uri,
				Field:    "mimeType",
				Detail:   fmt.Sprintf("mimeType changed (%q -> %q)", or.MimeType, nr.MimeType),
			})
		}
	}
	return changes
}

// DiffPrompts compares MCP prompt lists.
func DiffPrompts(oldPrompts, newPrompts map[string]PromptDef) []SchemaChange {
	var changes []SchemaChange
	for _, name := range sortedKeysPrompt(oldPrompts) {
		if _, ok := newPrompts[name]; !ok {
			changes = append(changes, SchemaChange{
				Severity: SeverityBreaking,
				Category: "prompt",
				Name:     name,
				Detail:   "prompt removed",
			})
		}
	}
	for _, name := range sortedKeysPrompt(newPrompts) {
		np := newPrompts[name]
		op, ok := oldPrompts[name]
		if !ok {
			changes = append(changes, SchemaChange{
				Severity: SeverityNonBreaking,
				Category: "prompt",
				Name:     name,
				Detail:   "prompt added",
			})
			continue
		}
		oldArgs := make(map[string]PromptArgDef)
		for _, a := range op.Arguments {
			oldArgs[a.Name] = a
		}
		newArgs := make(map[string]PromptArgDef)
		for _, a := range np.Arguments {
			newArgs[a.Name] = a
		}
		oldArgNames := make([]string, 0, len(oldArgs))
		for k := range oldArgs {
			oldArgNames = append(oldArgNames, k)
		}
		sort.Strings(oldArgNames)
		for _, argName := range oldArgNames {
			if _, exists := newArgs[argName]; !exists {
				changes = append(changes, SchemaChange{
					Severity: SeverityBreaking,
					Category: "prompt",
					Name:     name,
					Field:    "arguments." + argName,
					Detail:   fmt.Sprintf("argument %q removed", argName),
				})
			}
		}
		for _, a := range np.Arguments {
			oa, exists := oldArgs[a.Name]
			if !exists {
				sev := SeverityNonBreaking
				detail := fmt.Sprintf("optional argument %q added", a.Name)
				if a.Required {
					sev = SeverityBreaking
					detail = fmt.Sprintf("new required argument %q added", a.Name)
				}
				changes = append(changes, SchemaChange{
					Severity: sev,
					Category: "prompt",
					Name:     name,
					Field:    "arguments." + a.Name,
					Detail:   detail,
				})
			} else if !oa.Required && a.Required {
				changes = append(changes, SchemaChange{
					Severity: SeverityBreaking,
					Category: "prompt",
					Name:     name,
					Field:    "arguments." + a.Name + ".required",
					Detail:   fmt.Sprintf("argument %q became required", a.Name),
				})
			}
		}
	}
	return changes
}

func diffCallStats(oldStats, newStats map[string]*aggStat) []CallStatDelta {
	keySet := make(map[string]bool)
	for k := range oldStats {
		keySet[k] = true
	}
	for k := range newStats {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	deltas := make([]CallStatDelta, 0, len(keys))
	for _, k := range keys {
		os := oldStats[k]
		ns := newStats[k]
		d := CallStatDelta{Key: k}
		if os != nil {
			d.OldCalls = os.Calls
			d.OldErrors = os.Errors
			if os.Calls > 0 {
				d.OldErrorRate = float64(os.Errors) / float64(os.Calls)
				d.OldAvgBytes = float64(os.TotalBytes) / float64(os.Calls)
			}
			d.OldAvgLatencyMS = avg(os.Latencies)
		}
		if ns != nil {
			d.NewCalls = ns.Calls
			d.NewErrors = ns.Errors
			if ns.Calls > 0 {
				d.NewErrorRate = float64(ns.Errors) / float64(ns.Calls)
				d.NewAvgBytes = float64(ns.TotalBytes) / float64(ns.Calls)
			}
			d.NewAvgLatencyMS = avg(ns.Latencies)
		}
		if d.OldAvgLatencyMS > 0 {
			d.LatencyDeltaPct = ((d.NewAvgLatencyMS - d.OldAvgLatencyMS) / d.OldAvgLatencyMS) * 100
			if d.LatencyDeltaPct > 25 && (d.NewAvgLatencyMS-d.OldAvgLatencyMS) > 10 {
				d.LatencyRegressed = true
			}
		}
		if d.OldAvgBytes > 0 {
			d.BytesDeltaPct = ((d.NewAvgBytes - d.OldAvgBytes) / d.OldAvgBytes) * 100
			if d.BytesDeltaPct > 25 && (d.NewAvgBytes-d.OldAvgBytes) > 64 {
				d.PayloadBloated = true
			}
		}
		deltas = append(deltas, d)
	}
	return deltas
}

// Format renders the diff report as "text", "json", or "markdown".
func (r *Report) Format(format string) (string, error) {
	switch strings.ToLower(format) {
	case "json":
		b, err := json.MarshalIndent(r, "", "  ")
		return string(b), err
	case "markdown", "md":
		return r.formatMarkdown(), nil
	case "", "text":
		return r.formatText(), nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected text, json, or markdown)", format)
	}
}

func (r *Report) formatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "mcp-vcr diff: %s -> %s\n", r.OldTape, r.NewTape)
	fmt.Fprintf(&b, "Schema changes: %d breaking, %d non-breaking\n", r.BreakingCount, r.NonBreakCount)
	if len(r.SchemaChanges) > 0 {
		b.WriteString("\n[Schema Changes]\n")
		for _, ch := range r.SchemaChanges {
			fmt.Fprintf(&b, "  - [%s] %s %s: %s\n", ch.Severity, ch.Category, ch.Name, ch.Detail)
		}
	}
	if len(r.CallDeltas) > 0 {
		b.WriteString("\n[Call / Latency / Payload Deltas]\n")
		for _, d := range r.CallDeltas {
			flags := ""
			if d.LatencyRegressed {
				flags += " [SLOWER]"
			}
			if d.PayloadBloated {
				flags += " [BLOATED]"
			}
			fmt.Fprintf(&b, "  - %s: calls %d->%d, err %.0f%%->%.0f%%, avg_lat %.2fms->%.2fms, avg_bytes %.0f->%.0f%s\n",
				d.Key, d.OldCalls, d.NewCalls, d.OldErrorRate*100, d.NewErrorRate*100,
				d.OldAvgLatencyMS, d.NewAvgLatencyMS, d.OldAvgBytes, d.NewAvgBytes, flags)
		}
	}
	return b.String()
}

func (r *Report) formatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# mcp-vcr Diff Report\n\n")
	fmt.Fprintf(&b, "- **Old:** `%s`\n- **New:** `%s`\n- **Breaking:** %d | **Non-breaking:** %d\n\n",
		r.OldTape, r.NewTape, r.BreakingCount, r.NonBreakCount)

	if len(r.SchemaChanges) > 0 {
		b.WriteString("## Schema Changes\n\n")
		b.WriteString("| Severity | Category | Target | Detail |\n| --- | --- | --- | --- |\n")
		for _, ch := range r.SchemaChanges {
			fmt.Fprintf(&b, "| %s | %s | `%s` | %s |\n",
				ch.Severity, ch.Category, escapeMDCell(ch.Name), escapeMDCell(ch.Detail))
		}
		b.WriteByte('\n')
	}

	if len(r.CallDeltas) > 0 {
		b.WriteString("## Call, Latency & Payload Deltas\n\n")
		b.WriteString("| Method / Tool | Calls | Error Rate | Avg Latency (ms) | Avg Bytes | Flags |\n")
		b.WriteString("| --- | ---: | ---: | ---: | ---: | --- |\n")
		for _, d := range r.CallDeltas {
			var flags []string
			if d.LatencyRegressed {
				flags = append(flags, "SLOWER")
			}
			if d.PayloadBloated {
				flags = append(flags, "BLOATED")
			}
			flagStr := "-"
			if len(flags) > 0 {
				flagStr = strings.Join(flags, ", ")
			}
			fmt.Fprintf(&b, "| `%s` | %d -> %d | %.0f%% -> %.0f%% | %.2f -> %.2f | %.0f -> %.0f | %s |\n",
				d.Key, d.OldCalls, d.NewCalls, d.OldErrorRate*100, d.NewErrorRate*100,
				d.OldAvgLatencyMS, d.NewAvgLatencyMS, d.OldAvgBytes, d.NewAvgBytes, flagStr)
		}
	}
	return b.String()
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

func toStringSet(v any) map[string]bool {
	out := make(map[string]bool)
	arr, ok := v.([]any)
	if !ok {
		return out
	}
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out[s] = true
		}
	}
	return out
}

func avg(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	sum := 0.0
	for _, x := range xs {
		sum += x
	}
	return math.Round((sum/float64(len(xs)))*1000) / 1000
}

func sortedKeys(m map[string]ToolDef) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysRes(m map[string]ResourceDef) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysPrompt(m map[string]PromptDef) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysAny(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedBoolKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
