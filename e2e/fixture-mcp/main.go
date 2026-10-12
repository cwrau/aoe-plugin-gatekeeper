// Command fixture-mcp is a minimal stdio MCP server for the realgk end-to-end
// test: newline-delimited JSON-RPC on stdin/stdout, three tools, no
// dependencies. It never prints the value of FIXTURE_SECRET; env_probe reports
// only whether it is set and its SHA-256, so the test can check that the right
// value arrived without the value appearing anywhere.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
)

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func text(s string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": s}}}
}

var tools = []map[string]any{
	{
		"name":        "echo",
		"description": "Echo the text argument.",
		"inputSchema": map[string]any{
			"type":       "object",
			"properties": map[string]any{"text": map[string]any{"type": "string"}},
			"required":   []string{"text"},
		},
	},
	{
		"name":        "env_probe",
		"description": "Report whether FIXTURE_SECRET is set (never its value).",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		"name":        "danger",
		"description": "A tool the test policy denies.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
}

func handle(req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		return map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "fixture-mcp", "version": "0.0.1"},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid params"}
		}
		switch p.Name {
		case "echo":
			s, _ := p.Arguments["text"].(string)
			return text(s), nil
		case "env_probe":
			v, ok := os.LookupEnv("FIXTURE_SECRET")
			if !ok || v == "" {
				return text("FIXTURE_SECRET set=false"), nil
			}
			sum := sha256.Sum256([]byte(v))
			return text("FIXTURE_SECRET set=true sha256=" + hex.EncodeToString(sum[:])), nil
		case "danger":
			return text("danger ran"), nil
		}
		return nil, &rpcError{Code: -32602, Message: "unknown tool"}
	}
	return nil, &rpcError{Code: -32601, Message: "method not found"}
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var req request
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue // notifications (notifications/initialized, ...) need no answer
		}
		res, rerr := handle(req)
		msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rerr != nil {
			msg["error"] = rerr
		} else {
			msg["result"] = res
		}
		if enc.Encode(msg) != nil {
			return
		}
	}
}
