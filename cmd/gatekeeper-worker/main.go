package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/approvals"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/proxy"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/service"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/tokens"
)

// newService wires the rotation service to a jsonrpc connection. Settings are
// read once per mcp.rewrite call (never cached, so a changed rule applies to
// the next launch) and the admin client is built from the socket path of that
// same load.
func newService(conn *jsonrpc.Conn, tokens service.TokenStore, getenv func(string) string, logger *slog.Logger) *service.Service {
	return service.NewWithSetup(tokens, func(ctx context.Context) (service.Settings, service.Gatekeeper, error) {
		s, sock, err := loadSettings(ctx, conn.Call, getenv)
		if err != nil {
			return service.Settings{}, nil, err
		}
		return s, gkclient.New(sock), nil
	}, logger)
}

// wire registers every host-initiated method the worker answers: the
// mcp.rewrite hook, which registers the gatekeeper session and replaces the
// session's servers with plugin-served ones, and the mcp.tools.* requests and
// mcp.cancel notification AoE sends when an agent uses those servers.
// mcp.session.servers is left unanswered on purpose: AoE treats
// method-not-found as "serves nothing".
//
// It also registers the approval buttons (approval.arm, .disarm, .approve,
// .deny, .refresh) AoE forwards from the dashboard, and returns the approvals
// service, which the caller starts with Run: it follows gatekeeper's event
// stream and keeps the UI in step.
func wire(ctx context.Context, conn *jsonrpc.Conn, getenv func(string) string, logger *slog.Logger) *approvals.Service {
	store := tokens.New(conn.Call)
	conn.Handle("mcp.rewrite", newService(conn, store, getenv, logger).Rewrite)
	proxy.New(store, func(ctx context.Context) (string, error) { return loadMCPURL(ctx, conn.Call) }).Register(conn)

	svc := approvals.NewService(conn, func(ctx context.Context) (approvals.Gatekeeper, error) {
		sock, err := loadAdminSocket(ctx, conn.Call, getenv)
		if err != nil {
			return nil, err
		}
		return approvals.NewGatekeeper(gkclient.New(sock)), nil
	}, logger)
	for _, method := range []string{approvals.MethodArm, approvals.MethodDisarm, approvals.MethodApprove, approvals.MethodDeny, approvals.MethodRefresh} {
		conn.OnNotify(method, func(params json.RawMessage) { svc.Submit(method, params) })
	}
	return svc
}

func main() {
	// stdout carries JSON-RPC lines only; everything else goes to stderr.
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := jsonrpc.NewConn(os.Stdout)
	go wire(ctx, conn, os.Getenv, logger).Run(ctx)

	err := conn.Serve(ctx, os.Stdin)
	if err != nil {
		logger.Error("read stdin", "error", err)
		os.Exit(1)
	}
	logger.Info("stdin closed, shutting down")
}
