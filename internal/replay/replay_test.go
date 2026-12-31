package replay

import (
	"encoding/json"
	"testing"
)

func TestCompareResponseDetectsErrorCodeChange(t *testing.T) {
	exp := json.RawMessage(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid params"}}`)
	act := json.RawMessage(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"Internal error"}}`)

	findings := compareResponse("tools/call", "search", "1", exp, act, false, nil)
	found := false
	for _, f := range findings {
		if f.Kind == "error_code_change" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected error_code_change finding, got %+v", findings)
	}
}

func TestCompareResponseChecksResourcesAndPromptsLists(t *testing.T) {
	expRes := json.RawMessage(`{"jsonrpc":"2.0","id":2,"result":{"resources":[{"uri":"file:///a.txt","name":"a","mimeType":"text/plain"}]}}`)
	actRes := json.RawMessage(`{"jsonrpc":"2.0","id":2,"result":{"resources":[{"uri":"file:///a.txt","name":"a","mimeType":"application/json"}]}}`)

	resFindings := compareResponse("resources/list", "", "2", expRes, actRes, false, nil)
	if len(resFindings) != 1 || resFindings[0].Kind != "schema_change" {
		t.Fatalf("expected resources/list schema_change, got %+v", resFindings)
	}

	expPrompt := json.RawMessage(`{"jsonrpc":"2.0","id":3,"result":{"prompts":[{"name":"summarize","arguments":[{"name":"text","required":true}]}]}}`)
	actPrompt := json.RawMessage(`{"jsonrpc":"2.0","id":3,"result":{"prompts":[{"name":"summarize","arguments":[]}]}}`)

	promptFindings := compareResponse("prompts/list", "", "3", expPrompt, actPrompt, false, nil)
	if len(promptFindings) != 1 || promptFindings[0].Kind != "schema_change" {
		t.Fatalf("expected prompts/list schema_change, got %+v", promptFindings)
	}
}

func TestCompareResponseStrictPreserves64BitIntegers(t *testing.T) {
	exp := json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":{"snowflake":9007199254740993}}`)
	act := json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":{"snowflake":9007199254740992}}`)

	findings := compareResponse("tools/call", "lookup", "1", exp, act, true, nil)
	if len(findings) == 0 || findings[0].Kind != "content_mismatch" {
		t.Fatalf("expected strict mode to distinguish 64-bit integers 9007199254740993 vs 9007199254740992, got %+v", findings)
	}
}
