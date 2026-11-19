package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
)

// uiChannel is what gatekeeper's audit log shows for a decision made here.
const uiChannel = "ext:aoe-ui"

const maxReasonRunes = 200

// EventSource is a gatekeeper event stream.
type EventSource interface {
	Next() (gkclient.Event, error)
	Close() error
}

// Gatekeeper is the part of gatekeeper's admin API the service uses.
type Gatekeeper interface {
	Events(ctx context.Context, lastEventID string) (EventSource, error)
	Decide(ctx context.Context, id string, approve bool, o gkclient.DecideOptions) error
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

func (a adminClient) Decide(ctx context.Context, id string, approve bool, o gkclient.DecideOptions) error {
	return a.c.Decide(ctx, id, approve, o)
}

// Service keeps AoE's approval surfaces in step with gatekeeper: it follows the
// event stream, mirrors it into a Store, pushes the header chip, session
// badges and panes and the page state, toasts new approvals, and carries out
// the Approve and Deny buttons.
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
	gk            Gatekeeper
	connected     bool
	everConnected bool
	actions       chan actionMsg
	pushed        map[string]string // "slot/id/session" -> last payload JSON
	sessions      map[string]bool   // AoE sessions with a pushed badge and pane
	whole         map[string]bool   // approvals the page showed in full at the last publish
	notified      map[string]bool
}

func NewService(host Host, dial func(ctx context.Context) (Gatekeeper, error), log *slog.Logger) *Service {
	return &Service{
		Host: host, Dial: dial, Log: log, Store: NewStore(), Now: time.Now,
		After: time.After, Refresh: time.Minute,
		actions: make(chan actionMsg, actionQueue),
		pushed:  map[string]string{}, sessions: map[string]bool{}, notified: map[string]bool{},
	}
}

// actionQueue is how many button presses may wait for the one that is running.
const actionQueue = 64

type actionMsg struct {
	method string
	params json.RawMessage
	done   chan struct{} // tests only: closed once everything before it has run
}

// Submit queues a button press. AoE delivers presses as notifications; they
// are carried out one at a time in the order they arrived, so an Approve cannot
// overtake the Arm before it. A full queue drops the press and says so.
func (s *Service) Submit(method string, params json.RawMessage) {
	select {
	case s.actions <- actionMsg{method: method, params: params}:
	default:
		s.Log.Warn("dropped an approval action: too many are waiting", "method", method)
	}
}

func (s *Service) actionLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-s.actions:
			if m.done != nil {
				close(m.done)
				continue
			}
			s.HandleAction(ctx, m.method, m.params)
		}
	}
}

func backoff(attempt int) time.Duration {
	return min(30*time.Second, time.Second<<min(attempt-1, 5))
}

// Run follows gatekeeper until ctx ends, reconnecting with a growing pause and
// resuming from the last event it applied.
func (s *Service) Run(ctx context.Context) {
	go s.actionLoop(ctx)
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

	s.mu.Lock()
	s.gk = gk
	s.mu.Unlock()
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

// publish pushes every surface, skipping what did not change.
func (s *Service) publish(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	items := s.Store.Items()
	by := s.Store.BySession()

	if p, ok := HeaderBadge(len(items), s.everConnected && !s.connected); ok {
		s.set(ctx, SlotHeader, HeaderID, "", p, "")
	} else {
		s.remove(ctx, SlotHeader, HeaderID, "")
	}
	for sess, its := range by {
		s.set(ctx, SlotBadge, BadgeID, sess, SessionBadge(its), "")
		s.set(ctx, SlotPane, PaneID, sess, SessionPane(its, s.Store.Armed, now), "")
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

	page := PageState(items, s.Store.History(), s.connected, now)
	// Remember which approvals the page showed in full: only those may be armed
	// or approved, so a crafted request cannot approve what the user could not
	// read.
	s.whole = make(map[string]bool, len(page.Pending))
	for _, p := range page.Pending {
		s.whole[p.ID] = !p.Truncated
	}
	same := page
	same.Now = "" // the clock alone is no reason to push again
	s.set(ctx, SlotPage, PageID, "", page, mustJSON(same))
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

// cleanReason makes a denial reason fit gatekeeper's rules: printable, trimmed,
// at most 200 runes.
func cleanReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxReasonRunes {
		s = strings.TrimSpace(string(r[:maxReasonRunes]))
	}
	return s
}

// HandleAction carries out a button the user pressed. The params come from
// the page or pane and are untrusted: only an approval id the store lists is
// acted on, and the text of every decision comes from here, not from the UI.
func (s *Service) HandleAction(ctx context.Context, method string, params json.RawMessage) {
	var p struct {
		ID        string `json:"id"`
		Confirmed bool   `json:"confirmed"`
		Reason    string `json:"reason"`
	}
	if err := json.Unmarshal(params, &p); err != nil || !approvalIDPattern.MatchString(p.ID) {
		s.Log.Warn("ignored an approval action without a usable id", "method", method)
		return
	}
	switch method {
	case MethodArm:
		if !s.shownInFull(p.ID) {
			s.refuseUnseen(ctx)
			return
		}
		if s.Store.Arm(p.ID) {
			s.publish(ctx)
		}
	case MethodDisarm:
		s.Store.Disarm(p.ID)
		s.publish(ctx)
	case MethodApprove:
		if !s.shownInFull(p.ID) {
			s.refuseUnseen(ctx)
			return
		}
		if !p.Confirmed && !s.Store.Armed(p.ID) {
			s.Log.Warn("ignored an approve that was not confirmed")
			s.publish(ctx)
			return
		}
		s.decide(ctx, p.ID, true, "")
	case MethodDeny:
		s.decide(ctx, p.ID, false, cleanReason(p.Reason))
	case MethodRefresh:
		s.publish(ctx)
	default:
		s.Log.Warn("ignored an unknown approval action", "method", method)
	}
}

// shownInFull reports whether the page showed the whole of approval id at the
// last publish. An approval it cut or left out can be denied here, never
// approved.
func (s *Service) shownInFull(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.whole[id]
}

func (s *Service) refuseUnseen(ctx context.Context) {
	s.Log.Warn("refused to approve a call that was not shown in full")
	if _, err := s.Host.Call(ctx, "ui.notify", map[string]any{
		"title": "Not approved", "tone": "warn",
		"body": "This call is too long to show in full here. Deny it, or decide on gatekeeper's own page or CLI.",
	}); err != nil {
		s.Log.Warn("toast failed", "error", err)
	}
}

func (s *Service) decide(ctx context.Context, id string, approve bool, reason string) {
	if !s.Store.Has(id) {
		s.Log.Warn("ignored a decision for an approval that is not pending")
		return
	}
	s.mu.Lock()
	gk := s.gk
	s.mu.Unlock()
	s.Store.Disarm(id)
	if gk == nil {
		s.toastError(ctx, "Gatekeeper is not connected.")
		return
	}
	err := gk.Decide(ctx, id, approve, gkclient.DecideOptions{Channel: uiChannel, Reason: reason})
	switch {
	case errors.Is(err, gkclient.ErrNotPending):
		// Decided elsewhere or expired; the stream says which.
		s.publish(ctx)
	case err != nil:
		s.Log.Warn("recording a decision failed", "error", err)
		s.toastError(ctx, "Gatekeeper did not accept the decision. It may be unreachable.")
	}
}

func (s *Service) toastError(ctx context.Context, body string) {
	if _, err := s.Host.Call(ctx, "ui.notify", map[string]any{"title": "Approval not recorded", "body": body, "tone": "danger"}); err != nil {
		s.Log.Warn("toast failed", "error", fmt.Sprint(err))
	}
}
