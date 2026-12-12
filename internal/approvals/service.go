package approvals

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
)

// EventSource is a gatekeeper event stream.
type EventSource interface {
	Next() (gkclient.Event, error)
	Close() error
}

// Gatekeeper is the part of gatekeeper's admin API the service uses.
type Gatekeeper interface {
	Events(ctx context.Context, lastEventID string) (EventSource, error)
}

// Host is the worker's request channel to AoE.
type Host interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
}

type adminClient struct{ c *gkclient.Client }

// NewGatekeeper adapts the admin socket client.
func NewGatekeeper(c *gkclient.Client) Gatekeeper { return adminClient{c} }

func (a adminClient) Events(ctx context.Context, last string) (EventSource, error) {
	return a.c.Events(ctx, last)
}

// Service keeps AoE's approval surfaces in step with gatekeeper: it follows the
// event stream, mirrors it into a Store, pushes the header chip, session
// badges and panes and the page state, and toasts new approvals.
type Service struct {
	Host  Host
	Dial  func(ctx context.Context) (Gatekeeper, error)
	Log   *slog.Logger
	Store *Store
	Now   func() time.Time
	// After returns a channel that fires after d; the reconnect backoff waits on it.
	After func(d time.Duration) <-chan time.Time
	// Refresh is how often the panes are rebuilt while approvals wait, so their
	// "expires in" text keeps moving. Zero disables it.
	Refresh time.Duration

	mu            sync.Mutex // guards the fields below and serializes pushes
	connected     bool
	everConnected bool
	pushed        map[string]string // "slot/id/session" -> last payload JSON
	sessions      map[string]bool   // AoE sessions with a pushed badge and pane
	notified      map[string]bool

	openMu sync.Mutex
	opened map[string]time.Time
}

const openRepeat = 5 * time.Second

func NewService(host Host, dial func(ctx context.Context) (Gatekeeper, error), log *slog.Logger) *Service {
	return &Service{
		Host: host, Dial: dial, Log: log, Store: NewStore(), Now: time.Now,
		After: time.After, Refresh: time.Minute,
		pushed: map[string]string{}, sessions: map[string]bool{}, notified: map[string]bool{},
		opened: map[string]time.Time{},
	}
}

func backoff(attempt int) time.Duration {
	return min(30*time.Second, time.Second<<min(attempt-1, 5))
}

// Run follows gatekeeper until ctx ends, reconnecting with a growing pause and
// resuming from the last event it applied.
func (s *Service) Run(ctx context.Context) {
	if s.Refresh > 0 {
		go s.refreshLoop(ctx)
	}
	attempt := 0
	for ctx.Err() == nil {
		if s.follow(ctx) {
			attempt = 1
		} else {
			attempt++
		}
		select {
		case <-ctx.Done():
			return
		case <-s.After(backoff(attempt)):
		}
	}
}

func (s *Service) refreshLoop(ctx context.Context) {
	t := time.NewTicker(s.Refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if len(s.Store.Items()) > 0 {
				s.publish(ctx)
			}
		}
	}
}

func (s *Service) setConnected(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = v
	if v {
		s.everConnected = true
	}
}

// follow runs one connection. It reports whether the stream was opened.
func (s *Service) follow(ctx context.Context) bool {
	gk, err := s.Dial(ctx)
	if err != nil {
		s.Log.Warn("gatekeeper approvals unavailable", "error", err)
		s.setConnected(false)
		s.publish(ctx)
		return false
	}
	src, err := gk.Events(ctx, s.Store.LastEventID())
	if err != nil {
		s.Log.Warn("gatekeeper event stream failed to open", "error", err)
		s.setConnected(false)
		s.publish(ctx)
		return false
	}
	// A blocked Next must return when the context ends.
	defer context.AfterFunc(ctx, func() { _ = src.Close() })()
	defer func() { _ = src.Close() }()

	s.setConnected(true)
	// Connected is itself a change the surfaces show (the offline chip), and the
	// first event may be late or rejected, so do not wait for one.
	s.publish(ctx)
	for {
		ev, err := src.Next()
		if err != nil {
			if ctx.Err() == nil {
				s.Log.Warn("gatekeeper event stream ended", "error", err)
			}
			s.setConnected(false)
			s.publish(ctx)
			return true
		}
		s.handleEvent(ctx, ev)
	}
}

func (s *Service) handleEvent(ctx context.Context, ev gkclient.Event) {
	if err := s.Store.Apply(ev.Kind, ev.ID, ev.Data); err != nil {
		// The error names the event kind and the JSON problem, never the data.
		s.Log.Warn("ignored a gatekeeper event", "kind", ev.Kind, "error", err)
		return
	}
	s.toastNew(ctx)
	s.publish(ctx)
}

// toastNew announces approvals that were not announced yet, once each.
func (s *Service) toastNew(ctx context.Context) {
	var fresh []Item
	s.mu.Lock()
	for _, it := range s.Store.Items() {
		if !s.notified[it.ID] {
			s.notified[it.ID] = true
			fresh = append(fresh, it)
		}
	}
	s.mu.Unlock()
	if len(fresh) == 0 {
		return
	}
	titles := s.sessionTitles(ctx)
	for _, it := range fresh {
		if _, err := s.Host.Call(ctx, "ui.notify", Toast(it, titles[it.Session])); err != nil {
			s.Log.Warn("toast failed", "error", err)
		}
	}
}

// sessionTitles maps AoE session ids to titles; it is empty when the host
// cannot say.
func (s *Service) sessionTitles(ctx context.Context) map[string]string {
	out := map[string]string{}
	raw, err := s.Host.Call(ctx, "sessions.list", map[string]any{})
	if err != nil {
		return out
	}
	var res struct {
		Sessions []struct{ ID, Title string } `json:"sessions"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return out
	}
	for _, se := range res.Sessions {
		out[se.ID] = se.Title
	}
	return out
}

func (s *Service) Open(ctx context.Context, params json.RawMessage) {
	var p struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(params, &p) != nil {
		s.Log.Warn("ignored an open request without a usable id")
		return
	}
	url, it, listed := s.Store.PageURL(p.ID)
	if url == "" {
		s.Log.Warn("no gatekeeper page known for an open request")
		return
	}
	if !s.claimOpen(p.ID) {
		return
	}
	title := "Open approval " + p.ID + " on gatekeeper"
	if listed {
		title = clip("Decide on gatekeeper: "+Summary(it), 200)
	}
	req := map[string]any{"url": url, "title": title}
	if it.Session != "" {
		req["session_id"] = it.Session
	}
	if _, err := s.Host.Call(ctx, "ui.open_url", req); err != nil {
		s.Log.Warn("opening gatekeeper's page failed", "error", err)
	}
}

func (s *Service) claimOpen(id string) bool {
	s.openMu.Lock()
	defer s.openMu.Unlock()
	now := s.Now()
	for k, at := range s.opened {
		if now.Sub(at) >= openRepeat {
			delete(s.opened, k)
		}
	}
	if _, recent := s.opened[id]; recent {
		return false
	}
	s.opened[id] = now
	return true
}

// publish pushes every surface, skipping what did not change.
func (s *Service) publish(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	items := s.Store.Items()
	by := s.Store.BySession()

	actions := s.Store.Actions()
	s.publishCounts(ctx, len(items), len(actions), s.everConnected && !s.connected)
	for sess, its := range by {
		s.set(ctx, SlotBadge, BadgeID, sess, SessionBadge(its), "")
		s.set(ctx, SlotPane, PaneID, sess, SessionPane(its, now), "")
	}
	for sess := range s.sessions {
		if _, still := by[sess]; !still {
			s.remove(ctx, SlotBadge, BadgeID, sess)
			s.remove(ctx, SlotPane, PaneID, sess)
		}
	}
	s.sessions = map[string]bool{}
	for sess := range by {
		s.sessions[sess] = true
	}

	page := PageState(items, s.Store.History(), actions, s.Store.Origin(), s.connected, now)
	same := page
	same.Now = "" // the clock alone is no reason to push again
	s.set(ctx, SlotPage, PageID, "", page, mustJSON(same))
}

// publishCounts pushes the global count chips. Caller holds mu.
func (s *Service) publishCounts(ctx context.Context, pending, actions int, offline bool) {
	for _, c := range []struct {
		slot, id string
		badge    func(int, bool) (map[string]any, bool)
		n        int
	}{
		{SlotHeader, HeaderID, HeaderBadge, pending},
		{SlotHeader, ActionsID, ActionsBadge, actions},
		{SlotStatusBar, HeaderID, StatusPendingBadge, pending},
		{SlotStatusBar, ActionsID, StatusActionsBadge, actions},
	} {
		if p, ok := c.badge(c.n, offline); ok {
			s.set(ctx, c.slot, c.id, "", p, "")
		} else {
			s.remove(ctx, c.slot, c.id, "")
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func key(slot, id, session string) string { return slot + "/" + id + "/" + session }

// set pushes a payload unless it equals the last one pushed. cmp, when set,
// replaces the payload's own JSON for that comparison. Caller holds mu.
func (s *Service) set(ctx context.Context, slot, id, session string, payload any, cmp string) {
	if cmp == "" {
		cmp = mustJSON(payload)
	}
	k := key(slot, id, session)
	if s.pushed[k] == cmp {
		return
	}
	params := map[string]any{"slot": slot, "id": id, "payload": payload}
	if session != "" {
		params["session_id"] = session
	}
	if _, err := s.Host.Call(ctx, "ui.state.set", params); err != nil {
		s.Log.Warn("pushing UI state failed", "slot", slot, "error", err)
		return // not recorded, so the next publish tries again
	}
	s.pushed[k] = cmp
}

// remove clears a slot that was pushed. Caller holds mu.
func (s *Service) remove(ctx context.Context, slot, id, session string) {
	k := key(slot, id, session)
	if _, ok := s.pushed[k]; !ok {
		return
	}
	params := map[string]any{"slot": slot, "id": id}
	if session != "" {
		params["session_id"] = session
	}
	if _, err := s.Host.Call(ctx, "ui.state.remove", params); err != nil {
		s.Log.Warn("clearing UI state failed", "slot", slot, "error", err)
		return
	}
	delete(s.pushed, k)
}
