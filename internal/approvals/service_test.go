package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
)

type call struct {
	Method string
	Params map[string]any
}

// fakeHost records every host request. Each request is also sent on ch, so a
// test can wait for the one it cares about without polling.
type fakeHost struct {
	mu       sync.Mutex
	calls    []call
	ch       chan call
	sessions string // sessions.list reply
	fail     map[string]error
}

func newHost() *fakeHost {
	return &fakeHost{ch: make(chan call, 1000), sessions: `{"sessions":[{"id":"sess-a","title":"Refactor billing"}]}`, fail: map[string]error{}}
}

func (h *fakeHost) Call(_ context.Context, method string, params any) (json.RawMessage, error) {
	raw, _ := json.Marshal(params)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	c := call{Method: method, Params: m}
	h.mu.Lock()
	h.calls = append(h.calls, c)
	err := h.fail[method]
	h.mu.Unlock()
	h.ch <- c
	if err != nil {
		return nil, err
	}
	if method == "sessions.list" {
		return json.RawMessage(h.sessions), nil
	}
	return json.RawMessage(`{"ok":true}`), nil
}

func (h *fakeHost) snapshot() []call {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]call(nil), h.calls...)
}

// find returns the pushes to one slot, oldest first.
func (h *fakeHost) find(method, slot, session string) []call {
	var out []call
	for _, c := range h.snapshot() {
		if c.Method != method {
			continue
		}
		if slot != "" && c.Params["slot"] != slot {
			continue
		}
		if session != "" && c.Params["session_id"] != session {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (h *fakeHost) count(method string) int { return len(h.find(method, "", "")) }

type fakeStream struct {
	ch     chan fed
	closed chan struct{}
	once   sync.Once
}

type fed struct {
	ev  gkclient.Event
	err error
}

func (s *fakeStream) Next() (gkclient.Event, error) {
	select {
	case f := <-s.ch:
		return f.ev, f.err
	case <-s.closed:
		return gkclient.Event{}, io.EOF
	}
}

func (s *fakeStream) Close() error { s.once.Do(func() { close(s.closed) }); return nil }

type decideCall struct {
	ID      string
	Approve bool
	Opts    gkclient.DecideOptions
}

type fakeGK struct {
	mu        sync.Mutex
	streams   chan *fakeStream
	lastIDs   []string
	decisions []decideCall
	decideErr error
}

func newGK() *fakeGK { return &fakeGK{streams: make(chan *fakeStream, 8)} }

func (g *fakeGK) Events(_ context.Context, last string) (EventSource, error) {
	g.mu.Lock()
	g.lastIDs = append(g.lastIDs, last)
	g.mu.Unlock()
	s := &fakeStream{ch: make(chan fed, 16), closed: make(chan struct{})}
	g.streams <- s
	return s, nil
}

func (g *fakeGK) Decide(_ context.Context, id string, approve bool, o gkclient.DecideOptions) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.decisions = append(g.decisions, decideCall{id, approve, o})
	return g.decideErr
}

func (g *fakeGK) decided() []decideCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]decideCall(nil), g.decisions...)
}

func (s *fakeStream) feed(kind, id, data string) {
	s.ch <- fed{ev: gkclient.Event{ID: id, Kind: kind, Data: []byte(data)}}
}

func (s *fakeStream) fail(err error) { s.ch <- fed{err: err} }

func newService(h *fakeHost, g *fakeGK) *Service {
	svc := NewService(h, func(context.Context) (Gatekeeper, error) { return g, nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.Now = func() time.Time { return t0 }
	svc.After = func(time.Duration) <-chan time.Time {
		c := make(chan time.Time, 1)
		c <- t0
		return c
	}
	svc.Refresh = time.Hour
	return svc
}

const oneAoE = `{"reset":false,"pending":[{"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"mcp:ha/ha_restart","facts":{"server":"ha","tool":"ha_restart","arguments":"{\n  \"force\": true\n}"},"tier":2,"rule":"mcp_default","requested_at":"2026-10-28T11:59:00Z","expires_at":"2026-10-28T12:09:00Z"}]}`

func entry(id, label string) string {
	return `{"id":"` + id + `","session_id":"gk1","session_label":"` + label + `","tool":"git_push","facts":{"repo":"example-org/repo"},"tier":2,"rule":"r","requested_at":"2026-10-28T11:59:00Z","expires_at":"2026-10-28T12:09:00Z"}`
}

// start runs the service against a fresh stream and returns it once the
// service has attached.
func start(t *testing.T, svc *Service, g *fakeGK) (*fakeStream, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Run did not stop after the context was canceled")
		}
	})
	return nextStream(t, g), cancel
}

func nextStream(t *testing.T, g *fakeGK) *fakeStream {
	t.Helper()
	select {
	case s := <-g.streams:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("the service never opened a stream")
		return nil
	}
}

// waitPage waits until the service pushed a page state satisfying ok; the page
// state is always the last push of a publish, so it marks a finished publish.
func waitPage(t *testing.T, h *fakeHost, ok func(map[string]any) bool) map[string]any {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		for _, c := range h.find("ui.state.set", SlotPage, "") {
			if p, _ := c.Params["payload"].(map[string]any); p != nil && ok(p) {
				return p
			}
		}
		select {
		case <-h.ch:
		case <-timeout:
			t.Fatal("timed out waiting for the page state")
			return nil
		}
	}
}

func pendingCount(p map[string]any) int {
	l, _ := p["pending"].([]any)
	return len(l)
}

func TestSnapshotPushesEverySurface(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "500", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })

	hdr := h.find("ui.state.set", SlotHeader, "")
	if len(hdr) != 1 || hdr[0].Params["id"] != HeaderID || hdr[0].Params["payload"].(map[string]any)["text"] != "1 pending" {
		t.Fatalf("header: %+v", hdr)
	}
	if _, has := hdr[0].Params["session_id"]; has {
		t.Fatal("the header chip is global")
	}
	badge := h.find("ui.state.set", SlotBadge, "sess-a")
	if len(badge) != 1 || badge[0].Params["id"] != BadgeID || badge[0].Params["payload"].(map[string]any)["text"] != "approval" {
		t.Fatalf("session badge: %+v", badge)
	}
	pane := h.find("ui.state.set", SlotPane, "sess-a")
	if len(pane) != 1 || pane[0].Params["id"] != PaneID || pane[0].Params["payload"].(map[string]any)["title"] != "Approvals" {
		t.Fatalf("session pane: %+v", pane)
	}
	toast := h.find("ui.notify", "", "")
	if len(toast) != 1 || toast[0].Params["body"] != "Refactor billing: ha · ha_restart" || toast[0].Params["session_id"] != "sess-a" {
		t.Fatalf("toast: %+v", toast)
	}
}

func TestPendingEventForAForeignSessionHasNoSessionSlots(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "1", `{"reset":false,"pending":[]}`)
	s.feed("pending", "2", entry("b2", "some-other-client"))
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	if n := len(h.find("ui.state.set", SlotBadge, "")) + len(h.find("ui.state.set", SlotPane, "")); n != 0 {
		t.Fatalf("%d session pushes for a session AoE does not own", n)
	}
	if len(h.find("ui.state.set", SlotHeader, "")) != 1 {
		t.Fatal("the header chip must count every approval")
	}
	toast := h.find("ui.notify", "", "")
	if len(toast) != 1 {
		t.Fatalf("%+v", toast)
	}
	if _, has := toast[0].Params["session_id"]; has {
		t.Fatalf("toast of a foreign approval carries a session: %+v", toast[0])
	}
}

func TestDecidedClearsEverySurfaceAndFillsHistory(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	s.feed("decided", "2", `{"id":"a1","session_id":"gk1","outcome":"denied","channel":"ext:aoe-ui","reason":"no","at":"2026-10-28T12:00:05Z"}`)
	p := waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 0 && len(p["history"].([]any)) == 1 })
	if p["history"].([]any)[0].(map[string]any)["outcome"] != "denied" {
		t.Fatalf("%v", p["history"])
	}
	if len(h.find("ui.state.remove", SlotHeader, "")) != 1 {
		t.Fatalf("header chip not removed: %+v", h.snapshot())
	}
	if len(h.find("ui.state.remove", SlotBadge, "sess-a")) != 1 || len(h.find("ui.state.remove", SlotPane, "sess-a")) != 1 {
		t.Fatalf("session slots not removed: %+v", h.snapshot())
	}
}

func TestNothingIsPushedTwice(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	before := len(h.snapshot())
	s.feed("future-kind", "2", `{}`)
	s.feed("snapshot", "3", oneAoE)
	s.feed("snapshot", "4", oneAoE)
	// The events are handled in order by one reader, so once this last one has
	// shown up in the page state, the repeats before it have been handled too.
	s.feed("decided", "5", `{"id":"zz","session_id":"gk1","outcome":"approved","channel":"","at":"2026-10-28T12:00:05Z"}`)
	waitPage(t, h, func(p map[string]any) bool { return len(p["history"].([]any)) == 1 })
	if got := len(h.snapshot()) - before; got != 1 {
		t.Fatalf("%d pushes after repeating an identical state, want only the page state that gained a history line", got)
	}
}

func TestSameApprovalOnlyToastsOnce(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	s.feed("pending", "2", strings.Replace(entry("a1", "aoe:sess-a"), "git_push", "mcp:ha/ha_restart", 1))
	s.feed("decided", "3", `{"id":"zz","session_id":"gk1","outcome":"approved","channel":"","at":"2026-10-28T12:00:05Z"}`)
	waitPage(t, h, func(p map[string]any) bool { return len(p["history"].([]any)) == 1 })
	if n := h.count("ui.notify"); n != 1 {
		t.Fatalf("%d toasts for one approval", n)
	}
}

func TestStreamLossShowsOfflineOnlyAfterHavingConnectedAndResumes(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "700", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	s.fail(errors.New("boom"))
	waitPage(t, h, func(p map[string]any) bool { return p["connected"] == false })
	var offline bool
	for _, c := range h.find("ui.state.set", SlotHeader, "") {
		if c.Params["payload"].(map[string]any)["text"] == "approvals offline" {
			offline = true
		}
	}
	if !offline {
		t.Fatalf("no offline chip after the stream broke: %+v", h.find("ui.state.set", SlotHeader, ""))
	}
	s2 := nextStream(t, g)
	g.mu.Lock()
	last := append([]string(nil), g.lastIDs...)
	g.mu.Unlock()
	if len(last) != 2 || last[0] != "" || last[1] != "700" {
		t.Fatalf("resume ids %q, want the first connect empty and the reconnect on 700", last)
	}
	s2.feed("snapshot", "701", `{"reset":true,"pending":[]}`)
	p := waitPage(t, h, func(p map[string]any) bool {
		return p["connected"] == true && pendingCount(p) == 0 && len(p["history"].([]any)) == 1
	})
	if p["history"].([]any)[0].(map[string]any)["outcome"] != "gone" {
		t.Fatalf("an approval that vanished while offline must show as gone: %v", p["history"])
	}
}

// A reconnected stream is connected whether or not an event follows: a quiet
// stream, or a first event the store rejects, must not leave the offline chip up.
func TestReconnectClearsTheOfflineChipBeforeAnyEventArrives(t *testing.T) {
	for name, firstEvent := range map[string]func(*fakeStream){
		"quiet stream":          func(*fakeStream) {},
		"event the store drops": func(s *fakeStream) { s.feed("snapshot", "701", `{not json`) },
	} {
		t.Run(name, func(t *testing.T) {
			h, g := newHost(), newGK()
			s, _ := start(t, newService(h, g), g)
			s.feed("snapshot", "700", oneAoE)
			waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
			s.fail(errors.New("unexpected EOF"))
			waitPage(t, h, func(p map[string]any) bool { return p["connected"] == false })
			s2 := nextStream(t, g)
			firstEvent(s2)
			waitHeaderText(t, h, "1 pending")
		})
	}
}

// waitHeaderText waits until the header chip's latest push says text.
func waitHeaderText(t *testing.T, h *fakeHost, text string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		if hdr := h.find("ui.state.set", SlotHeader, ""); len(hdr) > 0 {
			if hdr[len(hdr)-1].Params["payload"].(map[string]any)["text"] == text {
				return
			}
		}
		select {
		case <-h.ch:
		case <-timeout:
			t.Fatalf("the header chip never showed %q; pushes: %+v", text, h.find("ui.state.set", SlotHeader, ""))
		}
	}
}

func TestUnreachableGatekeeperBeforeAnyConnectionIsNotAnAlarm(t *testing.T) {
	h := newHost()
	calls := 0
	svc := NewService(h, func(context.Context) (Gatekeeper, error) { calls++; return nil, errors.New("no socket") }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.Now = func() time.Time { return t0 }
	gate := make(chan struct{})
	svc.After = func(time.Duration) <-chan time.Time {
		c := make(chan time.Time, 1)
		if calls < 3 {
			c <- t0
		} else {
			close(gate) // stop reconnecting after a few attempts
		}
		return c
	}
	svc.Refresh = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	waitPage(t, h, func(p map[string]any) bool { return p["connected"] == false })
	<-gate
	cancel()
	<-done
	for _, c := range h.find("ui.state.set", SlotHeader, "") {
		t.Fatalf("a gatekeeper that was never reachable must not raise a header chip: %+v", c)
	}
}

func armed(t *testing.T, h *fakeHost) bool {
	t.Helper()
	panes := h.find("ui.state.set", SlotPane, "sess-a")
	if len(panes) == 0 {
		return false
	}
	return strings.Contains(asJSON(t, panes[len(panes)-1].Params["payload"]), MethodApprove)
}

func TestApproveNeedsTheConfirmation(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	ctx := context.Background()

	svc.HandleAction(ctx, MethodApprove, []byte(`{"id":"a1"}`))
	if len(g.decided()) != 0 {
		t.Fatalf("an approve without confirmation reached gatekeeper: %+v", g.decided())
	}

	svc.HandleAction(ctx, MethodArm, []byte(`{"id":"a1","session_id":"sess-a"}`))
	if !armed(t, h) {
		t.Fatal("arming did not re-push the pane with the confirmation buttons")
	}
	svc.HandleAction(ctx, MethodApprove, []byte(`{"id":"a1","session_id":"sess-a"}`))
	d := g.decided()
	if len(d) != 1 || d[0].ID != "a1" || !d[0].Approve || d[0].Opts.Channel != "ext:aoe-ui" {
		t.Fatalf("%+v", d)
	}
}

func TestApproveWithAnExplicitConfirmationFromThePage(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	svc.HandleAction(context.Background(), MethodApprove, []byte(`{"id":"a1","confirmed":true}`))
	if d := g.decided(); len(d) != 1 || !d[0].Approve {
		t.Fatalf("%+v", d)
	}
}

func TestDenyIsOneClickAndCarriesTheReason(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	svc.HandleAction(context.Background(), MethodDeny, []byte(`{"id":"a1","reason":"  not now  "}`))
	d := g.decided()
	if len(d) != 1 || d[0].Approve || d[0].Opts.Reason != "not now" || d[0].Opts.Channel != "ext:aoe-ui" {
		t.Fatalf("%+v", d)
	}
}

func TestOverlongReasonIsCutBeforeItGoesToGatekeeper(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	svc.HandleAction(context.Background(), MethodDeny, []byte(`{"id":"a1","reason":"`+strings.Repeat("é", 500)+`"}`))
	d := g.decided()
	if len(d) != 1 || len([]rune(d[0].Opts.Reason)) > 200 {
		t.Fatalf("%d runes", len([]rune(d[0].Opts.Reason)))
	}
}

func TestActionsOnUnknownOrMalformedTargetsAreIgnored(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	ctx := context.Background()
	for _, params := range []string{`{"id":"ffff"}`, `{"id":"../x"}`, `{}`, `not json`, `{"id":5}`} {
		svc.HandleAction(ctx, MethodDeny, []byte(params))
		svc.HandleAction(ctx, MethodApprove, []byte(params))
	}
	if d := g.decided(); len(d) != 0 {
		t.Fatalf("%+v", d)
	}
	svc.HandleAction(ctx, "approval.something-else", []byte(`{"id":"a1"}`))
	if d := g.decided(); len(d) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestAnAlreadyDecidedApprovalIsNotAnError(t *testing.T) {
	h, g := newHost(), newGK()
	g.decideErr = gkclient.ErrNotPending
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	svc.HandleAction(context.Background(), MethodDeny, []byte(`{"id":"a1"}`))
	if n := h.count("ui.notify"); n != 1 {
		t.Fatalf("only the new-approval toast expected, got %d notifications", n)
	}
}

func TestAFailedDecisionTellsTheUserWithoutDetails(t *testing.T) {
	h, g := newHost(), newGK()
	g.decideErr = errors.New("gatekeeper admin socket: connection refused /run/user/1000/gatekeeper/admin.sock")
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	svc.HandleAction(context.Background(), MethodDeny, []byte(`{"id":"a1"}`))
	toasts := h.find("ui.notify", "", "")
	if len(toasts) != 2 {
		t.Fatalf("want the approval toast plus an error toast, got %+v", toasts)
	}
	last := toasts[1].Params
	if last["tone"] != "danger" || strings.Contains(asJSON(t, last), "/run/user") {
		t.Fatalf("error toast %+v", last)
	}
}

func TestBadEventsAreSkippedAndTheStreamKeepsWorking(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "1", `not json`)
	s.feed("snapshot", "2", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
}

func TestHostPushFailuresDoNotStopTheService(t *testing.T) {
	h, g := newHost(), newGK()
	h.fail["ui.state.set"] = errors.New("host busy")
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
	// Every push failed; the service must still handle the next event.
	s.feed("snapshot", "2", `{"reset":false,"pending":[]}`)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 0 && len(p["history"].([]any)) == 1 })
}

func TestRunStopsWhenTheContextEnds(t *testing.T) {
	h, g := newHost(), newGK()
	_, cancel := start(t, newService(h, g), g)
	cancel() // the cleanup then checks Run returned
}

func TestSubmittedActionsRunOneAtATimeInArrivalOrder(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", oneAoE)
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })

	// An approve that comes before its arm is unconfirmed and must stay so, and
	// the approve after the arm must go through, however fast they arrive.
	for range 25 {
		svc.Store.Disarm("a1")
		g.mu.Lock()
		g.decisions = nil
		g.mu.Unlock()
		svc.Submit(MethodApprove, []byte(`{"id":"a1"}`))
		svc.Submit(MethodArm, []byte(`{"id":"a1"}`))
		svc.Submit(MethodApprove, []byte(`{"id":"a1"}`))
		svc.Submit(MethodRefresh, []byte(`{"id":"a1"}`))
		drain(svc)
		if d := g.decided(); len(d) != 1 || !d[0].Approve {
			t.Fatalf("want exactly the approve after the arm, got %+v", d)
		}
	}
}

func TestSubmitDropsActionsWhenTheQueueIsFull(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	for range actionQueue + 10 {
		svc.Submit(MethodRefresh, []byte(`{"id":"a1"}`)) // must not block with no consumer running
	}
}

// drain waits until everything submitted so far has been carried out.
func drain(s *Service) {
	done := make(chan struct{})
	s.actions <- actionMsg{done: done}
	<-done
}

func incompleteSnapshot() string {
	return `{"reset":false,"pending":[` +
		`{"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_commit","facts":{"message":"` + strings.Repeat("m", maxFactBytes+100) + `"},"tier":2,"rule":"r","requested_at":"2026-10-28T11:59:00Z","expires_at":"2026-10-28T12:09:00Z"},` +
		`{"id":"b2","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_commit","facts":{"message":"short"},"tier":2,"rule":"r","requested_at":"2026-10-28T11:59:30Z","expires_at":"2026-10-28T12:09:00Z"}]}`
}

func TestApproveRefusesWhatWasNotShownInFull(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", incompleteSnapshot())
	waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 2 })
	ctx := context.Background()

	// A crafted request cannot get around the page hiding the button.
	svc.HandleAction(ctx, MethodApprove, []byte(`{"id":"a1","confirmed":true}`))
	svc.HandleAction(ctx, MethodArm, []byte(`{"id":"a1"}`))
	svc.HandleAction(ctx, MethodApprove, []byte(`{"id":"a1"}`))
	if d := g.decided(); len(d) != 0 {
		t.Fatalf("an approval cut for display was approved: %+v", d)
	}
	// Denying is always allowed, and a whole approval still goes through.
	svc.HandleAction(ctx, MethodDeny, []byte(`{"id":"a1"}`))
	svc.HandleAction(ctx, MethodApprove, []byte(`{"id":"b2","confirmed":true}`))
	d := g.decided()
	if len(d) != 2 || d[0].ID != "a1" || d[0].Approve || d[1].ID != "b2" || !d[1].Approve {
		t.Fatalf("%+v", d)
	}
}

func TestApproveRefusesAnApprovalThePageSqueezedOut(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	var entries []string
	for i := range 30 {
		entries = append(entries, fmt.Sprintf(`{"id":"%02x","session_id":"gk1","session_label":"aoe:sess-a","tool":"mcp:ha/x","facts":{"server":"ha","tool":"x","arguments":"%s"},"tier":2,"rule":"r","requested_at":"2026-10-28T11:%02d:00Z","expires_at":"2026-10-28T12:09:00Z"}`, i, strings.Repeat("z", 15000), i))
	}
	s.feed("snapshot", "1", `{"reset":false,"pending":[`+strings.Join(entries, ",")+`]}`)
	p := waitPage(t, h, func(p map[string]any) bool { return pendingCount(p)+int(p["more"].(float64)) == 30 })
	if p["more"].(float64) == 0 {
		t.Fatal("the scenario must overflow the page budget")
	}
	// The last one did not fit the page at all, so it was never shown.
	svc.HandleAction(context.Background(), MethodApprove, []byte(`{"id":"1d","confirmed":true}`))
	if d := g.decided(); len(d) != 0 {
		t.Fatalf("an approval that did not fit on the page was approved: %+v", d)
	}
}

// Session rows carry whatever an agent adds (tool, agent, model, ...). The toast
// only needs the id and the title, for every agent alike.
func TestToastTitleComesFromAnyAgentsSessionRow(t *testing.T) {
	for _, agent := range []string{"claude", "pi", "codex", "omp"} {
		h, g := newHost(), newGK()
		h.sessions = `{"sessions":[{"id":"sess-a","title":"Refactor billing","tool":"` + agent + `","agent":{"id":"` + agent + `","model":null},"status":"Idle"}]}`
		s, _ := start(t, newService(h, g), g)
		s.feed("snapshot", "1", oneAoE)
		waitPage(t, h, func(p map[string]any) bool { return pendingCount(p) == 1 })
		toasts := h.find("ui.notify", "", "")
		if len(toasts) != 1 || toasts[0].Params["body"] != "Refactor billing: ha · ha_restart" {
			t.Fatalf("agent %s: %+v", agent, toasts)
		}
	}
}
