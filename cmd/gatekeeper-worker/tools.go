package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
)

const methodToolsList = "mcp.gateway.tools.list"

type listedTool struct {
	Name        string `json:"name"`
	Annotations struct {
		ReadOnlyHint bool `json:"readOnlyHint"`
	} `json:"annotations"`
}

func gatewayTools(call callFunc, getenv func(string) string, logger *slog.Logger) func(context.Context, json.RawMessage) (any, error) {
	return func(ctx context.Context, params json.RawMessage) (any, error) {
		var req struct {
			Server string `json:"server"`
			Type   string `json:"type"`
			URL    string `json:"url"`
		}
		if err := json.Unmarshal(params, &req); err != nil || req.Server == "" {
			return nil, errors.New("malformed tool list request")
		}
		remote, err := loadRemote(ctx, call)
		if err != nil {
			return nil, err
		}
		if remote {
			return nil, errors.New("tool lists are not available in remote mode")
		}
		sock, err := loadAdminSocket(ctx, call, getenv)
		if err != nil {
			return nil, err
		}
		tools, err := gkclient.New(sock).Tools(ctx, req.Server, req.Type, req.URL)
		if err != nil {
			logger.Warn("gatekeeper could not list a server's tools", "server", req.Server, "error", err)
			return nil, errors.New("gatekeeper could not list the tools")
		}
		out := make([]listedTool, len(tools))
		for i, t := range tools {
			out[i].Name, out[i].Annotations.ReadOnlyHint = t.Name, t.ReadOnly
		}
		return map[string]any{"tools": out}, nil
	}
}
