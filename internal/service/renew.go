package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

const (
	renewAt       = 80
	renewRetryMin = time.Minute
	renewRetryMax = 30 * time.Minute
)

type registration struct {
	gk        Gatekeeper
	session   string
	label     string
	profile   string
	sandboxed bool
	paths     []pathmap.Pair
	names     []string
	defs      map[string]rewrite.Server
	expiry    time.Duration
	putToken  bool

	id         string
	registered time.Time
	expires    time.Time
	due        time.Time
	retry      time.Duration
}

func (s *Service) setReg(sessionID string, r *registration) {
	s.regMu.Lock()
	defer s.regMu.Unlock()
	if r == nil {
		delete(s.regs, sessionID)
		return
	}
	s.regs[sessionID] = r
}

func (s *Service) getReg(sessionID string) *registration {
	s.regMu.Lock()
	defer s.regMu.Unlock()
	return s.regs[sessionID]
}

// Renew re-registers every session past 80% of its lifetime.
func (s *Service) Renew(ctx context.Context) {
	now := s.now()
	s.regMu.Lock()
	var due []string
	for id, r := range s.regs {
		if !now.Before(r.due) {
			due = append(due, id)
		}
	}
	s.regMu.Unlock()
	slices.Sort(due)
	for _, id := range due {
		if ctx.Err() != nil {
			return
		}
		s.renew(ctx, id)
	}
}

func (s *Service) renew(ctx context.Context, sessionID string) {
	l := s.lockFor(sessionID)
	l.Lock()
	defer l.Unlock()
	cur := s.getReg(sessionID)
	now := s.now()
	if cur == nil || now.Before(cur.due) {
		return
	}
	if !now.Before(cur.expires) {
		s.setReg(sessionID, nil)
		s.logger.Warn("gatekeeper session expired before it could be renewed", "aoe_session", sessionID, "session", cur.id)
		if !cur.sandboxed && s.Status != nil {
			s.Status.Failed(ctx, sessionID, "gatekeeper registration expired, restart the session")
		}
		return
	}
	next := *cur
	rctx, cancel := context.WithTimeout(ctx, s.budget)
	err := s.create(rctx, &next)
	cancel()
	if err != nil {
		next = *cur
		next.retry = min(max(cur.retry*2, renewRetryMin), renewRetryMax)
		next.due = now.Add(next.retry)
		s.setReg(sessionID, &next)
		s.logger.Warn("renew gatekeeper session", "aoe_session", sessionID, "retry_in", next.retry, "error", err)
		return
	}
	s.setReg(sessionID, &next)
	s.revokeUnused(ctx, cur.gk, cur.id)
	s.logger.Info("renewed gatekeeper session", "aoe_session", sessionID, "sandboxed", cur.sandboxed)
}

// Sweep forgets the renewals and empty folders of sessions AoE no longer lists.
func (s *Service) Sweep(ctx context.Context, live func(context.Context) (map[string]bool, error)) {
	cut := s.now()
	alive, err := live(ctx)
	if err != nil {
		s.logger.Warn("list AoE sessions for the sweep", "error", err)
		return
	}
	if len(alive) == 0 {
		return
	}
	s.regMu.Lock()
	var gone []string
	for id, r := range s.regs {
		if !alive[id] && !r.registered.After(cut) {
			gone = append(gone, id)
		}
	}
	s.regMu.Unlock()
	for _, id := range gone {
		s.forgetIfStale(id, cut)
	}

	cfg, _, err := s.setup(ctx)
	if err != nil || cfg.StateDir == "" {
		return
	}
	base := filepath.Join(cfg.StateDir, emptyDirName)
	ents, err := os.ReadDir(base)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.logger.Warn("read the empty folders", "error", err)
		}
		return
	}
	for _, e := range ents {
		id := e.Name()
		if alive[id] || !validSessionID(id) {
			continue
		}
		s.removeEmptyFolder(base, id)
	}
}

func (s *Service) forgetIfStale(sessionID string, cut time.Time) {
	l := s.lockFor(sessionID)
	l.Lock()
	defer l.Unlock()
	if r := s.getReg(sessionID); r != nil && !r.registered.After(cut) {
		s.setReg(sessionID, nil)
	}
}

func (s *Service) removeEmptyFolder(base, sessionID string) {
	l := s.lockFor(sessionID)
	l.Lock()
	defer l.Unlock()
	if s.getReg(sessionID) != nil {
		return
	}
	if err := os.RemoveAll(filepath.Join(base, sessionID)); err != nil {
		s.logger.Warn("remove empty folder", "aoe_session", sessionID, "error", err)
	}
}

const emptyDirName = "empty"

func usableDir(dir string) bool {
	return filepath.IsAbs(dir) && filepath.Clean(dir) == dir
}

func identity(dir string) []pathmap.Pair {
	return []pathmap.Pair{{Container: dir, Host: dir}}
}

func emptyFolder(stateDir, sessionID string) ([]pathmap.Pair, error) {
	if !usableDir(stateDir) {
		return nil, errors.New("no usable state directory for the empty session folder")
	}
	parent := filepath.Join(stateDir, emptyDirName)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("create the empty session folder: %w", err)
	}
	dir := filepath.Join(parent, sessionID)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create the empty session folder: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("create the empty session folder: %w", err)
	}
	if !fi.IsDir() {
		return nil, errors.New("the empty session folder is not a directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create the empty session folder: %w", err)
	}
	return identity(dir), nil
}

func refusedHostDir(err error) bool {
	var se *gkclient.StatusError
	return errors.As(err, &se) && se.Code == http.StatusBadRequest && strings.HasPrefix(se.Msg, "path_map[0].host ")
}
