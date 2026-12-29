package protocol

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// Meta captures JSON-RPC 2.0 envelope metadata extracted from a message payload.
type Meta struct {
	ID             json.RawMessage
	IDKey          string
	HasID          bool
	Method         string
	Tool           string
	HasError       bool
	ErrorCode      int
	ErrorMessage   string
	IsRequest      bool
	IsNotification bool
	IsResponse     bool
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name string `json:"name"`
}

// ParseMeta inspects a JSON-RPC 2.0 payload and extracts routing and audit metadata.
func ParseMeta(payload []byte) Meta {
	var env rpcEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return Meta{}
	}

	m := Meta{
		Method: env.Method,
	}

	if idKey, ok := CanonicalIDKey(env.ID); ok {
		m.HasID = true
		m.IDKey = idKey
		m.ID = append(json.RawMessage(nil), bytes.TrimSpace(env.ID)...)
	}

	if env.Method != "" {
		if m.HasID {
			m.IsRequest = true
		} else {
			m.IsNotification = true
		}
		if env.Method == "tools/call" && len(env.Params) > 0 {
			var tp toolCallParams
			if err := json.Unmarshal(env.Params, &tp); err == nil {
				m.Tool = tp.Name
			}
		}
	} else if m.HasID || env.Error != nil || len(env.Result) > 0 {
		m.IsResponse = true
	}

	if env.Error != nil {
		m.HasError = true
		m.ErrorCode = env.Error.Code
		m.ErrorMessage = env.Error.Message
	} else if len(env.Result) > 0 {
		// Check MCP tool-level isError flag in tools/call results.
		var tr struct {
			IsError bool `json:"isError"`
		}
		if err := json.Unmarshal(env.Result, &tr); err == nil && tr.IsError {
			m.HasError = true
		}
	}

	return m
}

// CanonicalIDKey produces a collision-free map key for JSON-RPC IDs,
// distinguishing string "1" from numeric 1.
func CanonicalIDKey(raw json.RawMessage) (string, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return "", false
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return "", false
		}
		return "s:" + s, true
	}
	// Numeric ID (integer or floating-point).
	if n, err := strconv.ParseInt(string(b), 10, 64); err == nil {
		return "n:" + strconv.FormatInt(n, 10), true
	}
	if f, err := strconv.ParseFloat(string(b), 64); err == nil {
		return "f:" + strconv.FormatFloat(f, 'g', -1, 64), true
	}
	return "r:" + strings.TrimSpace(string(b)), true
}
