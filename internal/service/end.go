package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
)

// Listing is AoE's session list: every session of the host's profile.
type Listing map[string]Listed

// Listed is what the sweep needs of one listed session.
type Listed struct {
	Trashed bool
}

// Lifecycle handles AoE's session.lifecycle.changed notification: a deleted
// or trashed session loses its gatekeeper registrations.
func (s *Service) Lifecycle(ctx context.Context, params json.RawMessage) {
	var ev struct {
		SessionID string `json:"session_id"`
		Kind      string `json:"kind"`
		At        string `json:"at"`
	}
	if json.Unmarshal(params, &ev) != nil || !validSessionID(ev.SessionID) {
		return
	}
	if ev.Kind != "deleted" && ev.Kind != "trashed" {
		return
	}
	at, err := time.Parse(time.RFC3339Nano, ev.At)
	if err != nil {
		at = s.now()
	}
	if r := s.getReg(ev.SessionID); r != nil && r.registered.After(at) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, s.budget)
	defer cancel()
	s.markPending(ev.SessionID)
	cfg, gk, err := s.setup(ctx)
	if err != nil {
		s.logger.Warn("plugin settings for an ended session", "aoe_session", ev.SessionID, "error", err)
		return
	}
	existing, err := gk.List(ctx)
	if err != nil {
		s.logger.Warn("list gatekeeper sessions for an ended session", "aoe_session", ev.SessionID, "error", err)
		s.forgetRegistration(ev.SessionID, at)
		return
	}
	s.end(ctx, cfg, gk, existing, ev.SessionID, at)
}

func (s *Service) markPending(sessionID string) {
	s.regMu.Lock()
	defer s.regMu.Unlock()
	s.pending[sessionID] = true
}

func (s *Service) forgetRegistration(sessionID string, at time.Time) {
	l := s.lockFor(sessionID)
	l.Lock()
	defer l.Unlock()
	if r := s.getReg(sessionID); r != nil && !r.registered.After(at) {
		s.setReg(sessionID, nil)
	}
}

func (s *Service) end(ctx context.Context, cfg Settings, gk Gatekeeper, existing []gkclient.Session, sessionID string, at time.Time) {
	l := s.lockFor(sessionID)
	l.Lock()
	defer l.Unlock()
	if r := s.getReg(sessionID); r != nil && r.registered.After(at) {
		s.settle(sessionID)
		return
	}
	s.setReg(sessionID, nil)
	rctx, cancel := s.cleanupCtx(ctx)
	defer cancel()
	revoked := true
	for _, sess := range existing {
		if sess.Label != label(sessionID) {
			continue
		}
		if err := gk.Revoke(rctx, sess.ID); err != nil {
			revoked = false
			s.logger.Warn("revoke an ended session's gatekeeper session", "aoe_session", sessionID, "session", sess.ID, "error", err)
		}
	}
	if err := s.tokens.Delete(rctx, sessionID); err != nil {
		s.logger.Warn("forget an ended session's token", "aoe_session", sessionID, "error", err)
	}
	if usableDir(cfg.StateDir) {
		if err := os.RemoveAll(filepath.Join(cfg.StateDir, emptyDirName, sessionID)); err != nil {
			s.logger.Warn("remove empty folder", "aoe_session", sessionID, "error", err)
		}
	}
	if revoked {
		s.settle(sessionID)
		s.logger.Info("ended gatekeeper registration", "aoe_session", sessionID)
	}
}

func (s *Service) settle(sessionID string) {
	s.regMu.Lock()
	defer s.regMu.Unlock()
	delete(s.pending, sessionID)
	delete(s.seen, sessionID)
}
