package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/approvals"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/proxy"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/service"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/titles"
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
		if s.Remote {
			return s, gkclient.NewRemote(sock), nil
		}
		return s, gkclient.New(sock), nil
	}, logger)
}

type listedServer struct {
	Name   string `json:"name"`
	Prefix bool   `json:"prefix"`
}

func listServers(context.Context, json.RawMessage) (any, error) {
	return []listedServer{{Name: rewrite.CoreName}}, nil
}

func runApprovals(ctx context.Context, svc *approvals.Service, call callFunc, logger *slog.Logger) {
	cctx, cancel := context.WithTimeout(ctx, settingsTimeout)
	remote, err := loadRemote(cctx, call)
	cancel()
	if err != nil {
		logger.Warn("read the mode setting, following approvals", "error", err)
	}
	if remote {
		logger.Info("remote mode: approvals are decided where the main gatekeeper runs")
		return
	}
	svc.Run(ctx)
}

// wire registers every host-initiated method the worker answers: the
// mcp.rewrite hook, which registers the gatekeeper session and replaces the
// session's servers with plugin-served ones, and the mcp.tools.* requests and
// mcp.cancel notification AoE sends when an agent uses those servers.
// mcp.session.servers is left unanswered on purpose: AoE treats
// method-not-found as "serves nothing".
//
// It returns the approvals service, which the caller starts with Run: it
// follows gatekeeper's event stream and keeps the UI in step.
func wire(conn *jsonrpc.Conn, getenv func(string) string, logger *slog.Logger) (*approvals.Service, *service.Service, *titles.Syncer) {
	store := tokens.New(conn.Call)
	sessions := newService(conn, store, getenv, logger)
	sessions.Status = service.NewRowStatus(conn.Call, logger)
	names := newTitles(conn, getenv, logger)
	conn.Handle("mcp.rewrite", func(ctx context.Context, params json.RawMessage) (any, error) {
		defer names.Kick()
		return sessions.Rewrite(ctx, params)
	})
	conn.OnNotify("session.lifecycle.changed", func(params json.RawMessage) {
		names.Kick()
		sessions.Lifecycle(context.Background(), params)
	})
	conn.Handle("mcp.servers.list", listServers)
	conn.Handle(methodToolsList, gatewayTools(conn.Call, getenv, logger))
	proxy.New(store, func(ctx context.Context) (string, error) { return loadMCPURL(ctx, conn.Call) }).Register(conn)

	svc := approvals.NewService(conn, func(ctx context.Context) (approvals.Gatekeeper, error) {
		sock, err := loadAdminSocket(ctx, conn.Call, getenv)
		if err != nil {
			return nil, err
		}
		return approvals.NewGatekeeper(gkclient.New(sock)), nil
	}, logger)
	conn.OnNotify(approvals.MethodOpen, func(params json.RawMessage) {
		ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
		defer cancel()
		svc.Open(ctx, params)
	})
	conn.OnNotify(approvals.MethodOpenAction, func(params json.RawMessage) {
		ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
		defer cancel()
		svc.OpenAction(ctx, params)
	})
	return svc, sessions, names
}

func newTitles(conn *jsonrpc.Conn, getenv func(string) string, logger *slog.Logger) *titles.Syncer {
	return titles.New(conn.Call, func(ctx context.Context) (titles.Gatekeeper, error) {
		remote, err := loadRemote(ctx, conn.Call)
		if err != nil || remote {
			return nil, err
		}
		sock, err := loadAdminSocket(ctx, conn.Call, getenv)
		if err != nil {
			return nil, err
		}
		return gkclient.New(sock), nil
	}, logger)
}

const (
	openTimeout   = 5 * time.Second
	renewInterval = time.Minute
	sweepEvery    = 10
	listTimeout   = 5 * time.Second
)

func runRenewal(ctx context.Context, sessions *service.Service, call callFunc) {
	t := time.NewTicker(renewInterval)
	defer t.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sessions.Renew(ctx)
		if i%sweepEvery == 0 {
			sessions.Sweep(ctx, func(ctx context.Context) (service.Listing, error) { return liveSessions(ctx, call) })
		}
	}
}

func liveSessions(ctx context.Context, call callFunc) (service.Listing, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	raw, err := call(ctx, "sessions.list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Sessions []struct {
			ID      string `json:"id"`
			Trashed bool   `json:"trashed"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, errors.New("malformed sessions.list reply")
	}
	out := make(service.Listing, len(res.Sessions))
	for _, s := range res.Sessions {
		if s.ID != "" {
			out[s.ID] = service.Listed{Trashed: s.Trashed}
		}
	}
	return out, nil
}

func main() {
	// stdout carries JSON-RPC lines only; everything else goes to stderr.
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := jsonrpc.NewConn(os.Stdout)
	approvalsSvc, sessions, names := wire(conn, os.Getenv, logger)
	go names.Run(ctx, renewInterval)
	go runApprovals(ctx, approvalsSvc, conn.Call, logger)
	go runRenewal(ctx, sessions, conn.Call)

	err := conn.Serve(ctx, os.Stdin)
	if err != nil {
		logger.Error("read stdin", "error", err)
		os.Exit(1)
	}
	logger.Info("stdin closed, shutting down")
}
