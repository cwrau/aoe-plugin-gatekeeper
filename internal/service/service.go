// Package service orchestrates one mcp.rewrite call: plan, register a fresh
// gatekeeper session, register upstreams, revoke the previous sessions, answer.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rules"
)

// cleanupTimeout bounds the calls made after a successful Register, which must
// complete even if the hook context was cancelled.
const cleanupTimeout = 5 * time.Second

// maxExpiry is the longest session lifetime the plugin will request.
const maxExpiry = 720 * time.Hour

// rewriteBudget bounds one Rewrite (settings, List, Register, SetUpstreams) well
// below the manifest hook timeout of 10 s, so the worker never keeps working on
// a call AoE already gave up on. Cleanup is not bound by it.
const rewriteBudget = 8 * time.Second

var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)

// cleanupCtx returns a fresh context that outlives cancellation of ctx.
func cleanupCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// Gatekeeper is the subset of the gatekeeper admin API the service needs.
type Gatekeeper interface {
	Register(ctx context.Context, label, profile string, paths []pathmap.Pair, expiresIn time.Duration) (id, token string, err error)
	SetUpstreams(ctx context.Context, id string, defs map[string]rewrite.Server) error
	List(ctx context.Context) ([]gkclient.Session, error)
	Revoke(ctx context.Context, id string) error
}

// Settings are the per-call plugin settings.
type Settings struct {
	GatewayURL string
	Profile    string
	Expiry     time.Duration
	Rules      []rules.Rule
}

// Service implements the mcp.rewrite hook.
type Service struct {
	setup  func(context.Context) (Settings, Gatekeeper, error)
	logger *slog.Logger
	budget time.Duration

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// New builds a Service around a fixed Gatekeeper.
func New(gk Gatekeeper, settings func(context.Context) (Settings, error), logger *slog.Logger) *Service {
	return NewWithSetup(func(ctx context.Context) (Settings, Gatekeeper, error) {
		cfg, err := settings(ctx)
		return cfg, gk, err
	}, logger)
}

// NewWithSetup builds a Service whose settings and Gatekeeper come from one
// per-call setup function, so settings are loaded exactly once per Rewrite.
func NewWithSetup(setup func(context.Context) (Settings, Gatekeeper, error), logger *slog.Logger) *Service {
	return &Service{setup: setup, logger: logger, budget: rewriteBudget, locks: map[string]*sync.Mutex{}}
}

func (s *Service) lockFor(id string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.locks[id]
	if l == nil {
		l = &sync.Mutex{}
		s.locks[id] = l
	}
	return l
}

func label(sessionID string) string { return "aoe:" + sessionID }

// Rewrite is the jsonrpc.Handler for mcp.rewrite. Every error path leaves the
// host to forward zero servers; nothing here ever returns an original server.
// Returned errors travel to the host verbatim and must stay secret-free.
func (s *Service) Rewrite(ctx context.Context, params json.RawMessage) (any, error) {
	ctx, cancelBudget := context.WithTimeout(ctx, s.budget)
	defer cancelBudget()
	var req rewrite.Request
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, errors.New("invalid mcp.rewrite request")
	}
	if req.SessionID == "" {
		return nil, errors.New("mcp.rewrite request has no session_id")
	}
	if !sessionIDPattern.MatchString(req.SessionID) {
		return nil, errors.New("mcp.rewrite request has an invalid session_id")
	}
	if !req.Sandboxed {
		return nil, errors.New("gatekeeper plugin only serves sandboxed sessions")
	}
	cfg, gk, err := s.setup(ctx)
	if err != nil {
		return nil, fmt.Errorf("plugin settings: %w", err)
	}
	if cfg.Expiry <= 0 || cfg.Expiry > maxExpiry {
		return nil, errors.New("plugin settings: session expiry must be positive and at most 720h")
	}
	plan, err := rewrite.MakePlan(req, cfg.Rules)
	if err != nil {
		return nil, err
	}
	var mounts []pathmap.Mount
	if req.Sandbox != nil {
		mounts = req.Sandbox.Mounts
	}
	paths, err := pathmap.Pairs(mounts)
	if err != nil {
		return nil, err
	}

	l := s.lockFor(req.SessionID)
	l.Lock()
	defer l.Unlock()

	existing, err := gk.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list gatekeeper sessions: %w", err)
	}
	var old []string
	for _, sess := range existing {
		if sess.Label == label(req.SessionID) {
			old = append(old, sess.ID)
		}
	}
	id, token, err := gk.Register(ctx, label(req.SessionID), cfg.Profile, paths, cfg.Expiry)
	if err != nil {
		return nil, fmt.Errorf("register gatekeeper session: %w", err)
	}

	// From here on a session exists; each cleanup phase gets a fresh context
	// so it completes even if ctx is cancelled or SetUpstreams ate the time.
	if err := gk.SetUpstreams(ctx, id, plan.Upstreams); err != nil {
		ctx2, cancel := cleanupCtx(ctx)
		defer cancel()
		if rerr := gk.Revoke(ctx2, id); rerr != nil {
			s.logger.Warn("revoke unused gatekeeper session", "session", id)
		}
		return nil, fmt.Errorf("register upstreams: %w", err)
	}
	ctx3, cancel := cleanupCtx(ctx)
	defer cancel()
	for _, oldID := range old {
		if err := gk.Revoke(ctx3, oldID); err != nil {
			s.logger.Warn("revoke previous gatekeeper session", "session", oldID)
		}
	}
	s.logger.Info("mcp.rewrite", "aoe_session", req.SessionID, "proxied", plan.Proxied, "dropped", plan.Dropped)
	return plan.Response(cfg.GatewayURL, token), nil
}
