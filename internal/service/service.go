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
)

// cleanupTimeout bounds the revoke of an unused NEW session after SetUpstreams
// failed; it must complete even if the hook context was cancelled.
const cleanupTimeout = 5 * time.Second

// totalBudget is the wall-clock limit for one whole Rewrite, success-path
// revokes included, below the manifest hook timeout of 10 s.
const totalBudget = 9 * time.Second

// minRevokeBudget is the least time left that is worth spending on revoking old
// sessions after success; below it they are skipped and swept by label on the
// next launch.
const minRevokeBudget = 200 * time.Millisecond

// maxExpiry is the longest session lifetime the plugin will request.
const maxExpiry = 720 * time.Hour

// rewriteBudget bounds one Rewrite (settings, List, Register, SetUpstreams) well
// below the manifest hook timeout of 10 s, so the worker never keeps working on
// a call AoE already gave up on. Cleanup is not bound by it.
const rewriteBudget = 8 * time.Second

var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)

func validSessionID(id string) bool {
	return sessionIDPattern.MatchString(id) && id != "." && id != ".."
}

// cleanupCtx returns a fresh context that outlives cancellation of ctx.
func (s *Service) cleanupCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), s.cleanup)
}

// Gatekeeper is the subset of the gatekeeper admin API the service needs.
type Gatekeeper interface {
	Register(ctx context.Context, label, profile string, paths []pathmap.Pair, expiresIn time.Duration, sandboxed bool) (id, token string, err error)
	SetUpstreams(ctx context.Context, id string, defs map[string]rewrite.Server) error
	List(ctx context.Context) ([]gkclient.Session, error)
	Revoke(ctx context.Context, id string) error
}

// NamedRegistrar is a Gatekeeper that takes the upstream names together with
// the registration, so a session is created once instead of being replaced when
// its upstreams are set.
type NamedRegistrar interface {
	RegisterNamed(ctx context.Context, label, profile string, paths []pathmap.Pair, expiresIn time.Duration, names []string) (id, token string, err error)
}

// TokenStore remembers the gatekeeper token of each AoE session for the tool
// proxy, which runs long after this hook has returned.
type TokenStore interface {
	Put(ctx context.Context, sessionID, token string, expires time.Time) error
	Delete(ctx context.Context, sessionID string) error
}

// Status shows on a host session's row why it started without servers, and
// on every session which servers it does not get.
type Status interface {
	Failed(ctx context.Context, sessionID, reason string)
	Registered(ctx context.Context, sessionID string)
	Removed(ctx context.Context, sessionID string, removed []rewrite.Removal)
}

// Prober finds the servers among candidates that need an OAuth login.
type Prober interface {
	Probe(ctx context.Context, candidates []rewrite.Server) map[string]bool
}

// Settings are the per-call plugin settings.
type Settings struct {
	Profile  string
	Remote   bool
	Expiry   time.Duration
	StateDir string
}

// Service implements the mcp.rewrite hook.
type Service struct {
	setup     func(context.Context) (Settings, Gatekeeper, error)
	tokens    TokenStore
	logger    *slog.Logger
	budget    time.Duration // settings, List, Register, SetUpstreams
	total     time.Duration // whole Rewrite including success-path revokes
	cleanup   time.Duration // revoke of an unused new session on failure
	minRevoke time.Duration
	now       func() time.Time

	Status Status
	OAuth  Prober

	mu    sync.Mutex
	locks map[string]*sync.Mutex

	regMu   sync.Mutex
	regs    map[string]*registration
	seen    map[string]bool
	pending map[string]bool
}

// New builds a Service around a fixed Gatekeeper.
func New(gk Gatekeeper, tokens TokenStore, settings func(context.Context) (Settings, error), logger *slog.Logger) *Service {
	return NewWithSetup(tokens, func(ctx context.Context) (Settings, Gatekeeper, error) {
		cfg, err := settings(ctx)
		return cfg, gk, err
	}, logger)
}

// NewWithSetup builds a Service whose settings and Gatekeeper come from one
// per-call setup function, so settings are loaded exactly once per Rewrite.
func NewWithSetup(tokens TokenStore, setup func(context.Context) (Settings, Gatekeeper, error), logger *slog.Logger) *Service {
	return &Service{setup: setup, tokens: tokens, logger: logger, budget: rewriteBudget, total: totalBudget, cleanup: cleanupTimeout, minRevoke: minRevokeBudget, now: time.Now, locks: map[string]*sync.Mutex{}, regs: map[string]*registration{}, seen: map[string]bool{}, pending: map[string]bool{}}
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

func unchanged() rewrite.Response {
	return rewrite.Response{Drop: []string{}, Add: []rewrite.Server{}}
}

type dropAll struct {
	Drop string           `json:"drop"`
	Add  []rewrite.Server `json:"add"`
}

func noServers() dropAll {
	return dropAll{Drop: "*", Add: []rewrite.Server{}}
}

// Rewrite is the jsonrpc.Handler for mcp.rewrite. Every error path leaves the
// host to forward zero servers; nothing here ever returns an original server.
// Returned errors travel to the host verbatim and must stay secret-free.
func (s *Service) Rewrite(ctx context.Context, params json.RawMessage) (any, error) {
	start := time.Now()
	var sessionID string
	var host bool
	res, err := s.rewrite(ctx, start, params, &sessionID, &host)
	if err == nil {
		if host && s.Status != nil && sessionID != "" {
			s.Status.Registered(ctx, sessionID)
		}
		return res, nil
	}
	// AoE discards the error text and only records a rejection, so this log
	// is the only place the reason survives. Errors are secret-free by
	// construction; never log params or anything derived from them.
	args := []any{"error", err}
	if sessionID != "" {
		args = append([]any{"aoe_session", sessionID}, args...)
	}
	s.logger.Warn("mcp.rewrite failed", args...)
	if !host {
		return nil, err
	}
	if s.Status != nil && sessionID != "" {
		s.Status.Failed(ctx, sessionID, "gatekeeper registration failed, the session started without MCP servers: "+err.Error())
	}
	return noServers(), nil
}

func (s *Service) rewrite(ctx context.Context, start time.Time, params json.RawMessage, sessionID *string, host *bool) (any, error) {
	ctx, cancelBudget := context.WithTimeout(ctx, s.budget)
	defer cancelBudget()
	var req rewrite.Request
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, errors.New("invalid mcp.rewrite request")
	}
	*host = !req.Sandboxed
	if req.SessionID == "" {
		return nil, errors.New("mcp.rewrite request has no session_id")
	}
	if !validSessionID(req.SessionID) {
		return nil, errors.New("mcp.rewrite request has an invalid session_id")
	}
	*sessionID = req.SessionID

	l := s.lockFor(req.SessionID)
	l.Lock()
	defer l.Unlock()

	reg, res, err := s.register(ctx, start, req)
	s.setReg(req.SessionID, reg)
	return res, err
}

func (s *Service) register(ctx context.Context, start time.Time, req rewrite.Request) (*registration, any, error) {
	cfg, gk, err := s.setup(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("plugin settings: %w", err)
	}
	if cfg.Expiry <= 0 || cfg.Expiry > maxExpiry {
		return nil, nil, errors.New("plugin settings: session expiry must be positive and at most 720h")
	}
	if !req.Sandboxed && cfg.Remote {
		return nil, unchanged(), nil
	}
	r := &registration{
		gk: gk, session: req.SessionID, label: label(req.SessionID), profile: cfg.Profile,
		sandboxed: req.Sandboxed, expiry: cfg.Expiry,
	}
	opts := rewrite.Options{Remote: cfg.Remote}
	if !cfg.Remote && s.OAuth != nil {
		if c := rewrite.OAuthCandidates(req); len(c) > 0 {
			opts.OAuth = s.OAuth.Probe(ctx, c)
		}
	}
	plan := rewrite.MakePlan(req, opts)
	r.names, r.defs = plan.Proxied, plan.Upstreams
	if req.Sandboxed {
		var mounts []pathmap.Mount
		if req.Sandbox != nil {
			mounts = req.Sandbox.Mounts
		}
		if r.paths, err = pathmap.Pairs(mounts); err != nil {
			return nil, nil, err
		}
	} else if usableDir(req.Cwd) {
		r.paths = identity(req.Cwd)
	} else if r.paths, err = emptyFolder(cfg.StateDir, req.SessionID); err != nil {
		return nil, nil, err
	}

	existing, err := gk.List(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("list gatekeeper sessions: %w", err)
	}
	var old []string
	for _, sess := range existing {
		if sess.Label == r.label {
			old = append(old, sess.ID)
		}
	}
	err = s.create(ctx, r)
	if !req.Sandboxed && refusedHostDir(err) && usableDir(req.Cwd) {
		if r.paths, err = emptyFolder(cfg.StateDir, req.SessionID); err != nil {
			return nil, nil, err
		}
		err = s.create(ctx, r)
	}
	if err != nil {
		return nil, nil, err
	}
	s.revokeOld(ctx, r.gk, old, start.Add(s.total))
	removed := make([]string, 0, len(plan.Removed))
	for _, rm := range plan.Removed {
		removed = append(removed, rm.Name+": "+rm.Reason)
	}
	s.logger.Info("mcp.rewrite", "aoe_session", req.SessionID, "sandboxed", req.Sandboxed, "proxied", plan.Proxied, "dropped", plan.Dropped, "removed", removed)
	if s.Status != nil {
		s.Status.Removed(ctx, req.SessionID, plan.Removed)
	}
	return r, plan.Response(), nil
}

func (s *Service) create(ctx context.Context, r *registration) error {
	var id, token string
	var err error
	if nr, ok := r.gk.(NamedRegistrar); ok {
		if id, token, err = nr.RegisterNamed(ctx, r.label, r.profile, r.paths, r.expiry, r.names); err != nil {
			return fmt.Errorf("register gatekeeper session: %w", err)
		}
	} else {
		if id, token, err = r.gk.Register(ctx, r.label, r.profile, r.paths, r.expiry, r.sandboxed); err != nil {
			return fmt.Errorf("register gatekeeper session: %w", err)
		}
		// From here on a session exists; each cleanup phase gets a fresh context
		// so it completes even if ctx is cancelled or SetUpstreams ate the time.
		if r.defs != nil {
			if err := r.gk.SetUpstreams(ctx, id, r.defs); err != nil {
				s.revokeUnused(ctx, r.gk, id)
				return fmt.Errorf("register upstreams: %w", err)
			}
		}
	}
	now := s.now()
	// The token goes into the store before the old session is revoked. A
	// session nobody can proxy for is useless, so a store failure fails.
	if err := s.tokens.Put(ctx, r.session, token, now.Add(r.expiry)); err != nil {
		s.revokeUnused(ctx, r.gk, id)
		return fmt.Errorf("store gatekeeper token: %w", err)
	}
	r.id, r.registered, r.expires = id, now, now.Add(r.expiry)
	r.due, r.retry = now.Add(r.expiry*renewAt/100), 0
	return nil
}

// revokeUnused revokes a session registered by a Rewrite that then failed.
func (s *Service) revokeUnused(ctx context.Context, gk Gatekeeper, id string) {
	ctx, cancel := s.cleanupCtx(ctx)
	defer cancel()
	if err := gk.Revoke(ctx, id); err != nil {
		s.logger.Warn("revoke unused gatekeeper session", "session", id, "error", err)
	}
}

// revokeOld revokes the previous sessions on the success path. It outlives
// cancellation of ctx but never the overall deadline, so the reply still
// reaches AoE before its hook timeout; sessions left over are swept by label
// on the next launch.
func (s *Service) revokeOld(ctx context.Context, gk Gatekeeper, old []string, deadline time.Time) {
	if len(old) == 0 {
		return
	}
	if time.Until(deadline) < s.minRevoke {
		s.logger.Warn("skipping revoke of previous gatekeeper sessions, out of time", "sessions", old)
		return
	}
	rctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()
	for _, oldID := range old {
		if err := gk.Revoke(rctx, oldID); err != nil {
			s.logger.Warn("revoke previous gatekeeper session", "session", oldID, "error", err)
		}
	}
}
