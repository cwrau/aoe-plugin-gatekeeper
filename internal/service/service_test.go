package service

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
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

type fakeGK struct {
	mu          sync.Mutex
	calls       []string
	sessions    []gkclient.Session
	nextID      int
	failSet     error
	failRevoke  error
	failList    error
	lastPaths   []pathmap.Pair
	lastDefs    map[string]rewrite.Server
	lastProfile string
	lastExpiry  time.Duration
	active      map[string]bool

	lastSandboxed bool
	registerErrs  []error
	allPaths      [][]pathmap.Pair
}

func newFake() *fakeGK { return &fakeGK{active: map[string]bool{}} }

func (f *fakeGK) rec(s string) { f.calls = append(f.calls, s) }

func (f *fakeGK) Register(_ context.Context, label, profile string, paths []pathmap.Pair, exp time.Duration, sandboxed bool) (string, string, error) {
	// Sleep after the fake's own lock is released so unserialized callers overlap.
	defer time.Sleep(10 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allPaths = append(f.allPaths, paths)
	f.lastSandboxed = sandboxed
	if len(f.registerErrs) > 0 {
		err := f.registerErrs[0]
		f.registerErrs = f.registerErrs[1:]
		if err != nil {
			f.rec("register-failed:" + label)
			return "", "", err
		}
	}
	f.nextID++
	id := fmt.Sprintf("new%d", f.nextID)
	f.rec("register:" + label)
	f.sessions = append(f.sessions, gkclient.Session{ID: id, Label: label})
	f.active[id] = true
	f.lastPaths, f.lastProfile, f.lastExpiry = paths, profile, exp
	return id, "tok-" + id, nil
}
func (f *fakeGK) SetUpstreams(_ context.Context, id string, defs map[string]rewrite.Server) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("set:" + id)
	f.lastDefs = defs
	return f.failSet
}
func (f *fakeGK) List(context.Context) ([]gkclient.Session, error) {
	defer time.Sleep(10 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("list")
	return append([]gkclient.Session(nil), f.sessions...), f.failList
}
func (f *fakeGK) Revoke(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("revoke:" + id)
	delete(f.active, id)
	var keep []gkclient.Session
	for _, s := range f.sessions {
		if s.ID != id {
			keep = append(keep, s)
		}
	}
	f.sessions = keep
	return f.failRevoke
}

// fakeTokens records the token store calls in the same order as the gatekeeper
// fake's, via a shared log when one is set.
type fakeTokens struct {
	mu      sync.Mutex
	tokens  map[string]string
	expires map[string]time.Time
	failPut error
	log     func(string)
}

func newTokens() *fakeTokens {
	return &fakeTokens{tokens: map[string]string{}, expires: map[string]time.Time{}}
}

func (f *fakeTokens) Put(_ context.Context, sessionID, token string, expires time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.log != nil {
		f.log("put:" + sessionID)
	}
	if f.failPut != nil {
		return f.failPut
	}
	f.tokens[sessionID], f.expires[sessionID] = token, expires
	return nil
}

func (f *fakeTokens) Delete(_ context.Context, sessionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.log != nil {
		f.log("forget:" + sessionID)
	}
	delete(f.tokens, sessionID)
	delete(f.expires, sessionID)
	return nil
}

func tokensOf(s *Service) *fakeTokens { return s.tokens.(*fakeTokens) }

func svc(gk Gatekeeper) *Service {
	return New(gk, newTokens(), func(context.Context) (Settings, error) {
		return Settings{Profile: "dev", Expiry: 720 * time.Hour}, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func req(sessionID string) json.RawMessage {
	b, err := json.Marshal(rewrite.Request{
		SessionID: sessionID, Agent: "claude", Sandboxed: true, Cwd: "/h/wt",
		Sandbox: &rewrite.Sandbox{Mounts: []pathmap.Mount{
			{Host: "/h/repo", Container: "/workspace/repo"},
			{Host: "/h/wt", Container: "/workspace/wt"},
		}},
		Servers: []rewrite.Server{{Name: "ha", Type: "stdio", Command: "uvx", Env: map[string]string{"T": "SECRET"}}},
	})
	if err != nil {
		panic(err)
	}
	return b
}

func decodeReq(t *testing.T) rewrite.Request {
	t.Helper()
	var r rewrite.Request
	if err := json.Unmarshal(req("s1"), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRewriteRegistersSetsThenRevokesOld(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}, {ID: "other", Label: "aoe:s2"}}
	s := svc(gk)
	tokensOf(s).log = func(c string) { gk.rec(c) }
	res, err := s.Rewrite(context.Background(), req("s1"))
	if err != nil {
		t.Fatal(err)
	}
	// The token is stored before the old session is revoked, so a crash in
	// between never leaves a live session whose token nobody can find.
	want := []string{"list", "register:aoe:s1", "set:new1", "put:s1", "revoke:old1"}
	if strings.Join(gk.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v", gk.calls)
	}
	if gk.lastProfile != "dev" || gk.lastExpiry != 720*time.Hour || len(gk.lastPaths) != 2 {
		t.Fatalf("%v %v %v", gk.lastProfile, gk.lastExpiry, gk.lastPaths)
	}
	if gk.lastDefs["ha"].Env["T"] != "SECRET" {
		t.Fatal("definition must reach gatekeeper intact")
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	// The reply names what AoE should serve through this plugin and carries
	// neither a secret nor the gatekeeper token.
	want2 := `{"drop":["ha"],"add":[{"name":"ha","serve":{"prefix":false}},{"name":"gatekeeper","serve":{"prefix":false}}]}`
	if string(b) != want2 {
		t.Fatalf("response %s", b)
	}
	ts := tokensOf(s)
	if ts.tokens["s1"] != "tok-new1" {
		t.Fatalf("stored tokens: %v", ts.tokens)
	}
	if d := time.Until(ts.expires["s1"]); d < 719*time.Hour || d > 720*time.Hour {
		t.Fatalf("stored expiry in %v, want the 720h session expiry", d)
	}
}

func TestTokenStoreFailureRevokesNewAndKeepsOld(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}}
	s := svc(gk)
	tokensOf(s).failPut = errors.New("store down")
	if _, err := s.Rewrite(context.Background(), req("s1")); err == nil {
		t.Fatal("a session nobody can proxy for must fail the hook")
	}
	calls := strings.Join(gk.calls, ",")
	if strings.Contains(calls, "revoke:old1") || !strings.Contains(calls, "revoke:new1") {
		t.Fatalf("calls %v", gk.calls)
	}
}

func TestSetUpstreamsFailureRevokesNewAndKeepsOld(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}}
	gk.failSet = errors.New("rejected")
	if _, err := svc(gk).Rewrite(context.Background(), req("s1")); err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(strings.Join(gk.calls, ","), "revoke:old1") {
		t.Fatalf("old session must survive: %v", gk.calls)
	}
	if !strings.Contains(strings.Join(gk.calls, ","), "revoke:new1") {
		t.Fatalf("new session must be cleaned up: %v", gk.calls)
	}
}

func TestRevokeFailureOfOldDoesNotFailTheHook(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}}
	gk.failRevoke = errors.New("boom")
	if _, err := svc(gk).Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatalf("hook must succeed: %v", err)
	}
}

func TestListFailureFailsBeforeRegistering(t *testing.T) {
	gk := newFake()
	gk.failList = errors.New("down")
	if _, err := svc(gk).Rewrite(context.Background(), req("s1")); err == nil {
		t.Fatal("want error")
	}
	for _, c := range gk.calls {
		if strings.HasPrefix(c, "register") {
			t.Fatalf("must not register: %v", gk.calls)
		}
	}
}

func TestNoMountsFailsClosedBeforeAnyGatekeeperCall(t *testing.T) {
	gk := newFake()
	r := decodeReq(t)
	r.Sandbox.Mounts = nil
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc(gk).Rewrite(context.Background(), b); err == nil {
		t.Fatal("want error")
	}
	if len(gk.calls) != 0 {
		t.Fatalf("no gatekeeper calls expected: %v", gk.calls)
	}
}

func TestNilSandboxFailsClosedBeforeAnyGatekeeperCall(t *testing.T) {
	gk := newFake()
	r := decodeReq(t)
	r.Sandbox = nil
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc(gk).Rewrite(context.Background(), b); err == nil {
		t.Fatal("want error")
	}
	if len(gk.calls) != 0 {
		t.Fatalf("no gatekeeper calls expected: %v", gk.calls)
	}
	raw := json.RawMessage(`{"session_id":"s1","sandboxed":true,"sandbox":null,"servers":[]}`)
	if _, err := svc(gk).Rewrite(context.Background(), raw); err == nil || len(gk.calls) != 0 {
		t.Fatalf("%v %v", err, gk.calls)
	}
}

func TestAServerGatekeeperCannotTakeIsRemovedAndShown(t *testing.T) {
	gk := newFake()
	r := decodeReq(t)
	r.Servers = append(r.Servers, rewrite.Server{Name: "Bad.Name", Command: "c", Env: map[string]string{"K": "SECRET"}})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := svc(gk)
	st := newStatus()
	s.Status = st
	var logs strings.Builder
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	res, err := s.Rewrite(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, res); got != `{"drop":["Bad.Name","ha"],"add":[{"name":"ha","serve":{"prefix":false}},{"name":"gatekeeper","serve":{"prefix":false}}]}` {
		t.Fatalf("%s", got)
	}
	if _, ok := gk.lastDefs["Bad.Name"]; ok || len(st.removed["s1"]) != 1 || st.removed["s1"][0].Name != "Bad.Name" {
		t.Fatalf("%v %v", gk.lastDefs, st.removed)
	}
	if !strings.Contains(logs.String(), "Bad.Name") || strings.Contains(logs.String(), "SECRET") {
		t.Fatal(logs.String())
	}
}

type fakeProber struct {
	got   []string
	oauth map[string]bool
}

func (f *fakeProber) Probe(_ context.Context, cs []rewrite.Server) map[string]bool {
	for _, c := range cs {
		f.got = append(f.got, c.Name)
	}
	return f.oauth
}

func TestServersNeedingAnOAuthLoginAreRemoved(t *testing.T) {
	gk := newFake()
	r := decodeReq(t)
	r.Servers = append(r.Servers,
		rewrite.Server{Name: "linear", Type: "http", URL: "https://mcp.linear.example/mcp"},
		rewrite.Server{Name: "keyed", Type: "http", URL: "https://k.example/mcp", Headers: map[string]string{"Authorization": "Bearer k"}})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := svc(gk)
	p := &fakeProber{oauth: map[string]bool{"linear": true}}
	s.OAuth = p
	res, err := s.Rewrite(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.got, ",") != "linear" {
		t.Fatalf("probed %v", p.got)
	}
	if got := asJSON(t, res); got != `{"drop":["ha","keyed","linear"],"add":[{"name":"ha","serve":{"prefix":false}},{"name":"keyed","serve":{"prefix":false}},{"name":"gatekeeper","serve":{"prefix":false}}]}` {
		t.Fatalf("%s", got)
	}
}

func TestRemoteModeProbesNothing(t *testing.T) {
	gk := newFake()
	r := decodeReq(t)
	r.Servers = append(r.Servers, rewrite.Server{Name: "linear", Type: "http", URL: "https://mcp.linear.example/mcp"})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := New(gk, newTokens(), func(context.Context) (Settings, error) {
		return Settings{Remote: true, Expiry: time.Hour}, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p := &fakeProber{}
	s.OAuth = p
	if _, err := s.Rewrite(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if len(p.got) != 0 {
		t.Fatalf("%v", p.got)
	}
}

func TestMissingIDAndGarbageAreRejected(t *testing.T) {
	gk := newFake()
	r := decodeReq(t)
	r.SessionID = ""
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc(gk).Rewrite(context.Background(), b); err == nil {
		t.Fatal("empty session id must be rejected")
	}
	if _, err := svc(gk).Rewrite(context.Background(), json.RawMessage(`not json`)); err == nil {
		t.Fatal("garbage must be rejected")
	}
	if len(gk.calls) != 0 {
		t.Fatalf("calls %v", gk.calls)
	}
}

func TestASessionWithoutUsableServersStillRegistersForTheCoreEntry(t *testing.T) {
	gk := newFake()
	r := decodeReq(t)
	r.Servers = []rewrite.Server{{Name: "jobs", Serve: &rewrite.Serve{}, Plugin: "io.example.jobs"}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc(gk).Rewrite(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(gk.calls, ","), "register:aoe:s1") || len(gk.lastDefs) != 0 {
		t.Fatalf("%v %v", gk.calls, gk.lastDefs)
	}
	b, err = json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"name":"gatekeeper"`) {
		t.Fatalf("%s", b)
	}
}

func TestConcurrentRewritesOfOneSessionAreSerialized(t *testing.T) {
	gk := newFake()
	s := svc(gk)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := s.Rewrite(context.Background(), req("s1")); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	gk.mu.Lock()
	defer gk.mu.Unlock()
	if len(gk.sessions) != 1 {
		t.Fatalf("want exactly one live session, got %v", gk.sessions)
	}
}

func TestSettingsErrorFailsTheHook(t *testing.T) {
	gk := newFake()
	s := New(gk, newTokens(), func(context.Context) (Settings, error) { return Settings{}, errors.New("no settings") },
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := s.Rewrite(context.Background(), req("s1")); err == nil || len(gk.calls) != 0 {
		t.Fatalf("%v %v", err, gk.calls)
	}
}

func TestCancelledContextStillCleansUp(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}}
	gk.active["old1"] = true
	ctx, cancel := context.WithCancel(context.Background())
	s := New(&cancelOnSet{fakeGK: gk, cancel: cancel}, newTokens(), func(context.Context) (Settings, error) {
		return Settings{Profile: "dev", Expiry: time.Hour}, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := s.Rewrite(ctx, req("s1")); err != nil {
		t.Fatal(err)
	}
	if gk.active["old1"] {
		t.Fatal("old session must be revoked despite cancelled ctx")
	}
}

// cancelOnSet cancels the caller context after SetUpstreams and fails Revoke
// when handed a cancelled context.
type cancelOnSet struct {
	*fakeGK
	cancel context.CancelFunc
}

func (c *cancelOnSet) SetUpstreams(ctx context.Context, id string, defs map[string]rewrite.Server) error {
	err := c.fakeGK.SetUpstreams(ctx, id, defs)
	c.cancel()
	return err
}

func (c *cancelOnSet) Revoke(ctx context.Context, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return c.fakeGK.Revoke(ctx, id)
}

func TestInvalidExpiryRejectedBeforeAnyGatekeeperCall(t *testing.T) {
	for _, exp := range []time.Duration{0, -time.Hour, 721 * time.Hour} {
		gk := newFake()
		s := New(gk, newTokens(), func(context.Context) (Settings, error) {
			return Settings{Profile: "dev", Expiry: exp}, nil
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		_, err := s.Rewrite(context.Background(), req("s1"))
		if err == nil || strings.Contains(err.Error(), exp.String()) {
			t.Fatalf("expiry %v: %v", exp, err)
		}
		if len(gk.calls) != 0 {
			t.Fatalf("expiry %v: calls %v", exp, gk.calls)
		}
	}
}

func TestInvalidSessionIDRejectedBeforeAnyGatekeeperCall(t *testing.T) {
	for _, id := range []string{strings.Repeat("a", 121), "a\nb", "a:b", "a b"} {
		gk := newFake()
		_, err := svc(gk).Rewrite(context.Background(), req(id))
		if err == nil || strings.Contains(err.Error(), id) {
			t.Fatalf("id %q: %v", id, err)
		}
		if len(gk.calls) != 0 {
			t.Fatalf("id %q: calls %v", id, gk.calls)
		}
	}
}

func TestSetUpstreamsFailureWithCancelledContextStillRevokesNew(t *testing.T) {
	gk := newFake()
	gk.failSet = errors.New("rejected")
	ctx, cancel := context.WithCancel(context.Background())
	s := New(&cancelOnSet{fakeGK: gk, cancel: cancel}, newTokens(), func(context.Context) (Settings, error) {
		return Settings{Profile: "dev", Expiry: time.Hour}, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := s.Rewrite(ctx, req("s1")); err == nil {
		t.Fatal("want error")
	}
	if gk.active["new1"] {
		t.Fatalf("new session must be revoked despite cancelled ctx: %v", gk.calls)
	}
}

func TestNewWithSetupRunsOncePerRewrite(t *testing.T) {
	gk := newFake()
	var calls int
	s := NewWithSetup(newTokens(), func(context.Context) (Settings, Gatekeeper, error) {
		calls++
		return Settings{Expiry: time.Hour}, gk, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("setup ran %d times", calls)
	}
}

// blockRegister blocks Register until its context is done.
type blockRegister struct{ *fakeGK }

func (b *blockRegister) Register(ctx context.Context, _, _ string, _ []pathmap.Pair, _ time.Duration, _ bool) (string, string, error) {
	<-ctx.Done()
	return "", "", ctx.Err()
}

func budgetSvc(gk Gatekeeper) *Service {
	s := New(gk, newTokens(), func(context.Context) (Settings, error) {
		return Settings{Expiry: time.Hour}, nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.budget = 50 * time.Millisecond
	return s
}

// rewriteWithin runs Rewrite in a goroutine so a regression that blocks forever
// fails fast with a clear message instead of hanging until the test timeout.
func rewriteWithin(t *testing.T, s *Service, within time.Duration, params json.RawMessage) (any, time.Duration, error) {
	t.Helper()
	type result struct {
		res any
		err error
	}
	ch := make(chan result, 1)
	start := time.Now()
	go func() {
		res, err := s.Rewrite(context.Background(), params)
		ch <- result{res, err}
	}()
	select {
	case r := <-ch:
		return r.res, time.Since(start), r.err
	case <-time.After(within):
		t.Fatalf("Rewrite still blocked after %s", within)
		return nil, 0, nil
	}
}

func TestRewriteBudgetStopsBlockedRegister(t *testing.T) {
	gk := newFake()
	_, _, err := rewriteWithin(t, budgetSvc(&blockRegister{gk}), 2*time.Second, req("s1"))
	if err == nil {
		t.Fatal("want error")
	}
	for _, c := range gk.calls {
		if strings.HasPrefix(c, "set:") {
			t.Fatalf("SetUpstreams must not run: %v", gk.calls)
		}
	}
}

// blockSet blocks SetUpstreams until its context is done.
type blockSet struct{ *fakeGK }

func (b *blockSet) SetUpstreams(ctx context.Context, _ string, _ map[string]rewrite.Server) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestRewriteBudgetExpiryDuringSetUpstreamsStillRevokes(t *testing.T) {
	gk := newFake()
	if _, _, err := rewriteWithin(t, budgetSvc(&blockSet{gk}), 2*time.Second, req("s1")); err == nil {
		t.Fatal("want error")
	}
	if gk.active["new1"] {
		t.Fatalf("new session must be revoked: %v", gk.calls)
	}
}

// Revoke fails when handed a done context, proving cleanup uses a live one.
func (b *blockSet) Revoke(ctx context.Context, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return b.fakeGK.Revoke(ctx, id)
}

// blockOldRevoke blocks Revoke of pre-existing sessions until its context ends.
type blockOldRevoke struct{ *fakeGK }

func (b *blockOldRevoke) Revoke(ctx context.Context, id string) error {
	if strings.HasPrefix(id, "old") {
		<-ctx.Done()
		return ctx.Err()
	}
	return b.fakeGK.Revoke(ctx, id)
}

func TestSuccessPathRevokeIsCappedByTotalBudget(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}}
	s := svc(&blockOldRevoke{gk})
	s.budget, s.total, s.minRevoke = 100*time.Millisecond, 300*time.Millisecond, 20*time.Millisecond
	res, took, err := rewriteWithin(t, s, 2*time.Second, req("s1"))
	if err != nil || res == nil {
		t.Fatalf("revoke trouble must not fail the hook: %v %v", res, err)
	}
	if took > 600*time.Millisecond {
		t.Fatalf("Rewrite took %s, want about the %s total budget", took, s.total)
	}
}

func TestSuccessPathSkipsRevokeWhenOutOfTime(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}}
	var logs strings.Builder
	s := svc(gk)
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	s.total = 0 // nothing left for revokes
	if _, _, err := rewriteWithin(t, s, 2*time.Second, req("s1")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(gk.calls, ","), "revoke") {
		t.Fatalf("revoke must be skipped: %v", gk.calls)
	}
	if !strings.Contains(logs.String(), "old1") {
		t.Fatalf("skip must be logged with ids: %s", logs.String())
	}
}

func TestFailuresAreLoggedWithReason(t *testing.T) {
	gk := newFake()
	gk.failList = errors.New("list boom")
	var logs strings.Builder
	s := svc(gk)
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := s.Rewrite(context.Background(), req("sess-9")); err == nil {
		t.Fatal("want error")
	}
	out := logs.String()
	if !strings.Contains(out, "mcp.rewrite failed") || !strings.Contains(out, "list boom") || !strings.Contains(out, "aoe_session=sess-9") {
		t.Fatalf("log: %s", out)
	}
	if strings.Contains(out, "SECRET") {
		t.Fatalf("log leaks params: %s", out)
	}

	// An invalid session id is not echoed; the failure is still logged.
	logs.Reset()
	if _, err := s.Rewrite(context.Background(), req("a b")); err == nil {
		t.Fatal("want error")
	}
	if out := logs.String(); !strings.Contains(out, "invalid session_id") || strings.Contains(out, "aoe_session") {
		t.Fatalf("log: %s", out)
	}
}

func TestRevokeFailuresAreLoggedWithCause(t *testing.T) {
	gk := newFake()
	gk.sessions = []gkclient.Session{{ID: "old1", Label: "aoe:s1"}}
	gk.failRevoke = errors.New("revoke boom")
	var logs strings.Builder
	s := svc(gk)
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "revoke boom") {
		t.Fatalf("log: %s", logs.String())
	}
	logs.Reset()
	gk2 := newFake()
	gk2.failSet, gk2.failRevoke = errors.New("set boom"), errors.New("revoke2 boom")
	s.setup = New(gk2, newTokens(), func(context.Context) (Settings, error) {
		return Settings{Expiry: time.Hour}, nil
	}, s.logger).setup
	_, _ = s.Rewrite(context.Background(), req("s1"))
	if !strings.Contains(logs.String(), "revoke2 boom") {
		t.Fatalf("log: %s", logs.String())
	}
}

// The plugin must not assume Claude: aoe sends the agent's name, and every agent
// (claude-code, pi through pi-acp, codex, omp, an empty one) gets the same
// registration and the same reply.
func TestRewriteDoesNotDependOnTheAgent(t *testing.T) {
	var replies []string
	for _, agent := range []string{"claude-code", "pi", "codex", "omp", "some-new-agent", ""} {
		var r rewrite.Request
		if err := json.Unmarshal(req("s1"), &r); err != nil {
			t.Fatal(err)
		}
		r.Agent = agent
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		gk := newFake()
		res, err := svc(gk).Rewrite(context.Background(), b)
		if err != nil {
			t.Fatalf("agent %q: %v", agent, err)
		}
		out, _ := json.Marshal(res)
		replies = append(replies, string(out)+"|"+strings.Join(gk.calls, ","))
	}
	for i, got := range replies[1:] {
		if got != replies[0] {
			t.Errorf("agent #%d answered differently from the first:\n got  %s\n want %s", i+1, got, replies[0])
		}
	}
}
