package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/service"
)

// newService wires the rotation service to a jsonrpc connection. Settings are
// read once per mcp.rewrite call (never cached, so a changed rule applies to
// the next launch) and the admin client is built from the socket path of that
// same load.
func newService(conn *jsonrpc.Conn, getenv func(string) string, logger *slog.Logger) *service.Service {
	return service.NewWithSetup(func(ctx context.Context) (service.Settings, service.Gatekeeper, error) {
		s, sock, err := loadSettings(ctx, conn.Call, getenv)
		if err != nil {
			return service.Settings{}, nil, err
		}
		return s, gkclient.New(sock), nil
	}, logger)
}

func main() {
	// stdout carries JSON-RPC lines only; everything else goes to stderr.
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	conn := jsonrpc.NewConn(os.Stdout)
	conn.Handle("mcp.rewrite", newService(conn, os.Getenv, logger).Rewrite)

	err := conn.Serve(ctx, os.Stdin)
	stop()
	if err != nil {
		logger.Error("read stdin", "error", err)
		os.Exit(1)
	}
	logger.Info("stdin closed, shutting down")
}
