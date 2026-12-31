package testutil

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/Kut1nashi/mcp-vcr/internal/protocol"
)

// RunFakeMCPServer runs a controllable stdio MCP server for unit, integration, and E2E tests.
// Modes are selected via the FAKE_MCP_MODE environment variable:
//   - normal (default): standard initialize, tools/list, tools/call, error handling
//   - slow: adds 60ms delay before responding to tools/call
//   - breaking: removes a tool and adds a required parameter with a changed type
//   - nonbreaking: adds a new tool and an optional parameter
//   - secrets: returns synthetic credentials and local absolute paths
//   - dynamic: returns changing requestId/timestamp fields
//   - grandchild: spawns a long-lived child process and writes its PID to FAKE_MCP_PID_FILE
//   - contentlength: replies using Content-Length framing
func RunFakeMCPServer(mode string) error {
	if mode == "" {
		mode = "normal"
	}
	if mode == "exit_early" {
		return fmt.Errorf("simulated immediate startup crash")
	}
	if mode == "sleep_grandchild" {
		time.Sleep(60 * time.Second)
		return nil
	}

	if mode == "grandchild" {
		if err := spawnGrandchild(os.Getenv("FAKE_MCP_PID_FILE")); err != nil {
			fmt.Fprintf(os.Stderr, "failed to spawn grandchild: %v\n", err)
		}
	}

	outFormat := protocol.FormatNDJSON
	if mode == "contentlength" {
		outFormat = protocol.FormatContentLength
	}

	reader := protocol.NewReader(os.Stdin)
	for {
		frame, err := reader.ReadFrame()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}

		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(frame.Payload, &req); err != nil {
			continue
		}

		// Notifications have no ID; do not send a response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		if mode == "slow" && req.Method == "tools/call" {
			time.Sleep(60 * time.Millisecond)
		}

		resp := handleRequest(mode, req.ID, req.Method, req.Params)
		data, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		if err := protocol.WriteFrame(os.Stdout, outFormat, data); err != nil {
			return err
		}
	}
}

func handleRequest(mode string, id json.RawMessage, method string, params json.RawMessage) map[string]any {
	switch method {
	case "initialize":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result": map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "fake-mcp", "version": "1.0.0"},
			},
		}

	case "tools/list":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result":  map[string]any{"tools": buildToolsList(mode)},
		}

	case "tools/call":
		var tp struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(params, &tp)

		if tp.Name == "fail_tool" {
			return map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"error": map[string]any{
					"code":    -32000,
					"message": "simulated tool failure",
				},
			}
		}

		if mode == "secrets" {
			secretText := "openai=sk-proj-1234567890abcdefghijklmnop " +
				"anthropic=sk-ant-1234567890abcdefghijklmnop " +
				"github=ghp_1234567890abcdefghijklmnop " +
				"aws=AKIAIOSFODNN7EXAMPLE " +
				"google=AIzaSyD-1234567890abcdefghijklmnopqrstuvwxyz " +
				"bearer=Bearer supersecrettokenvalue123456 " +
				"jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U " +
				"db=postgres://admin:secretpass@localhost:5432/prod " +
				"path=C:\\Users\\Alice\\secrets\\config.yaml"
			return map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": secretText},
					},
					"isError": false,
				},
			}
		}

		if mode == "dynamic" {
			return map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": "ok"},
					},
					"timestamp": time.Now().UnixNano(),
					"requestId": fmt.Sprintf("req-%d", time.Now().UnixNano()),
					"isError":   false,
				},
			}
		}

		if mode == "breaking" {
			return map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": "changed"},
					},
					"extra_unexpected_key": true,
					"isError":              true,
				},
			}
		}

		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result": map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": "ok"},
				},
				"isError": false,
			},
		}

	default:
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"error": map[string]any{
				"code":    -32601,
				"message": "method not found: " + method,
			},
		}
	}
}

func buildToolsList(mode string) []map[string]any {
	switch mode {
	case "breaking":
		return []map[string]any{
			{
				"name":        "search",
				"description": "Search items",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query":  map[string]any{"type": "integer"}, // changed string -> integer
						"region": map[string]any{"type": "string"},
					},
					"required": []string{"query", "region"}, // added required field
				},
			},
			// "delete_item" intentionally removed
		}
	case "nonbreaking":
		return []map[string]any{
			{
				"name":        "search",
				"description": "Search items (updated)",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query": map[string]any{"type": "string"},
						"limit": map[string]any{"type": "integer"},
					},
					"required": []string{"query"},
				},
			},
			{
				"name":        "delete_item",
				"description": "Delete an item",
				"inputSchema": map[string]any{
					"type":       "object",
					"properties": map[string]any{"id": map[string]any{"type": "string"}},
					"required":   []string{"id"},
				},
			},
			{
				"name":        "summarize",
				"description": "Summarize text",
				"inputSchema": map[string]any{
					"type":       "object",
					"properties": map[string]any{"text": map[string]any{"type": "string"}},
				},
			},
		}
	default:
		return []map[string]any{
			{
				"name":        "search",
				"description": "Search items",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query": map[string]any{"type": "string"},
					},
					"required": []string{"query"},
				},
			},
			{
				"name":        "delete_item",
				"description": "Delete an item",
				"inputSchema": map[string]any{
					"type":       "object",
					"properties": map[string]any{"id": map[string]any{"type": "string"}},
					"required":   []string{"id"},
				},
			},
		}
	}
}

func spawnGrandchild(pidFile string) error {
	var cmd *exec.Cmd
	if os.Getenv("MCP_VCR_TEST_HELPER") == "1" {
		cmd = exec.Command(os.Args[0], "-test.run=TestHelperFakeMCPProcess")
		cmd.Env = append(os.Environ(), "MCP_VCR_TEST_HELPER=1", "FAKE_MCP_MODE=sleep_grandchild")
	} else if runtime.GOOS == "windows" {
		cmd = exec.Command("powershell.exe", "-NoProfile", "-Command", "Start-Sleep -Seconds 60")
	} else {
		cmd = exec.Command("sleep", "60")
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if pidFile != "" {
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o644); err != nil {
			return err
		}
	}
	return nil
}
