package titles

import (
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"slices"
	"time"
)

const (
	maxRunes   = 128
	maxEntries = 1000
	maxBody    = 60 << 10
	timeout    = 5 * time.Second
)

var validID = regexp.MustCompile(`^[0-9a-f]{16}$`)

type Gatekeeper interface {
	SetTitles(ctx context.Context, titles map[string]string) error
}

type Syncer struct {
	call   func(ctx context.Context, method string, params any) (json.RawMessage, error)
	target func(ctx context.Context) (Gatekeeper, error)
	log    *slog.Logger
	kick   chan struct{}
}

func New(call func(context.Context, string, any) (json.RawMessage, error), target func(context.Context) (Gatekeeper, error), log *slog.Logger) *Syncer {
	return &Syncer{call: call, target: target, log: log, kick: make(chan struct{}, 1)}
}

func (s *Syncer) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Syncer) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.Sync(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

type session struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Archived bool   `json:"archived"`
	Trashed  bool   `json:"trashed"`
}

func (s *Syncer) Sync(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	gk, err := s.target(ctx)
	if err != nil {
		s.log.Warn("session titles: no gatekeeper", "error", err)
		return
	}
	if gk == nil {
		return
	}
	raw, err := s.call(ctx, "sessions.list", map[string]any{})
	if err != nil {
		s.log.Warn("session titles: list sessions", "error", err)
		return
	}
	var res struct {
		Sessions []session `json:"sessions"`
	}
	if json.Unmarshal(raw, &res) != nil || res.Sessions == nil {
		s.log.Warn("session titles: malformed sessions.list reply")
		return
	}
	if err := gk.SetTitles(ctx, fit(res.Sessions)); err != nil {
		s.log.Warn("session titles: send to gatekeeper", "error", err)
	}
}

func fit(sessions []session) map[string]string {
	slices.Reverse(sessions)
	slices.SortStableFunc(sessions, func(a, b session) int {
		switch {
		case a.Archived == b.Archived:
			return 0
		case a.Archived:
			return 1
		}
		return -1
	})
	out := map[string]string{}
	size := len("{}")
	for _, s := range sessions {
		if s.Trashed || s.Title == "" || !validID.MatchString(s.ID) {
			continue
		}
		if r := []rune(s.Title); len(r) > maxRunes {
			s.Title = string(r[:maxRunes])
		}
		id, _ := json.Marshal(s.ID)
		title, _ := json.Marshal(s.Title)
		size += len(id) + len(title) + len(":,")
		if size > maxBody || len(out) == maxEntries {
			break
		}
		out[s.ID] = s.Title
	}
	return out
}
