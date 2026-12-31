package diff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Kut1nashi/mcp-vcr/internal/tape"
)

func TestCompareBreakingAndNonBreaking(t *testing.T) {
	latOld := 10.0
	latNew := 50.0

	oldRecs := []tape.Record{
		{
			Seq:     1,
			Dir:     tape.DirClientToServer,
			Method:  "tools/list",
			ID:      json.RawMessage(`1`),
			Message: json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
		},
		{
			Seq:       2,
			Dir:       tape.DirServerToClient,
			Method:    "tools/list",
			ID:        json.RawMessage(`1`),
			LatencyMS: &latOld,
			Bytes:     200,
			Message: json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"search","description":"old","inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}},
				{"name":"delete_item","description":"del","inputSchema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}}
			]}}`),
		},
	}

	newRecs := []tape.Record{
		{
			Seq:     1,
			Dir:     tape.DirClientToServer,
			Method:  "tools/list",
			ID:      json.RawMessage(`1`),
			Message: json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
		},
		{
			Seq:       2,
			Dir:       tape.DirServerToClient,
			Method:    "tools/list",
			ID:        json.RawMessage(`1`),
			LatencyMS: &latNew,
			Bytes:     500,
			Message: json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"search","description":"new","inputSchema":{"type":"object","properties":{"query":{"type":"integer"},"region":{"type":"string"},"limit":{"type":"integer"}},"required":["query","region"]}},
				{"name":"summarize","description":"sum","inputSchema":{"type":"object","properties":{"text":{"type":"string"}}}}
			]}}`),
		},
	}

	rep := Compare(oldRecs, newRecs)
	if rep.BreakingCount != 3 {
		t.Fatalf("expected 3 breaking changes (removed tool, new required field, type change), got %d: %+v", rep.BreakingCount, rep.SchemaChanges)
	}
	if rep.NonBreakCount != 3 {
		t.Fatalf("expected 3 non-breaking changes (added tool, desc update, optional param), got %d: %+v", rep.NonBreakCount, rep.SchemaChanges)
	}

	if len(rep.CallDeltas) != 1 || !rep.CallDeltas[0].LatencyRegressed || !rep.CallDeltas[0].PayloadBloated {
		t.Fatalf("expected latency regression and payload bloat flags, got %+v", rep.CallDeltas)
	}

	for _, fmtName := range []string{"text", "json", "markdown"} {
		out, err := rep.Format(fmtName)
		if err != nil || strings.TrimSpace(out) == "" {
			t.Fatalf("format %s failed: err=%v len=%d", fmtName, err, len(out))
		}
	}
}

func TestDiffPromptsRemovedArgumentAndMarkdownEscape(t *testing.T) {
	oldPrompts := map[string]PromptDef{
		"review": {
			Name: "review",
			Arguments: []PromptArgDef{
				{Name: "diff", Required: true},
				{Name: "style", Required: false},
			},
		},
	}
	newPrompts := map[string]PromptDef{
		"review": {
			Name: "review",
			Arguments: []PromptArgDef{
				{Name: "diff", Required: true},
			},
		},
	}

	changes := DiffPrompts(oldPrompts, newPrompts)
	if len(changes) != 1 || changes[0].Severity != SeverityBreaking || changes[0].Field != "arguments.style" {
		t.Fatalf("expected BREAKING removal of prompt arg 'style', got %+v", changes)
	}

	rep := &Report{
		OldTape:       "a.jsonl",
		NewTape:       "b.jsonl",
		BreakingCount: 1,
		SchemaChanges: []SchemaChange{
			{Severity: SeverityBreaking, Category: "tool", Name: "calc", Detail: "a | b\nnext"},
		},
	}
	md, err := rep.Format("markdown")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, `a \| b next`) {
		t.Fatalf("markdown table cell did not escape pipe/newline: %s", md)
	}
}
