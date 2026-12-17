package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

type fakeStatus struct {
	mu     sync.Mutex
	failed map[string]string
	ok     []string
}

func newStatus() *fakeStatus { return &fakeStatus{failed: map[string]string{}} }

func (f *fakeStatus) Failed(_ context.Context, sessionID, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed[sessionID] = reason
}

func (f *fakeStatus) Registered(_ context.Context, sessionID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.failed, sessionID)
	f.ok = append(f.ok, sessionID)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type hostEnv struct {
	gk       *fakeGK
	s        *Service
	status   *fakeStatus
	clock    *clock
	stateDir string
	settings *Settings
}

func newHostEnv(t *testing.T, gk Gatekeeper) *hostEnv {
	t.Helper()
	e := &hostEnv{status: newStatus(), clock: &clock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}, stateDir: t.TempDir()}
	ts := newTokens()
	if f, ok := gk.(*fakeGK); ok {
		e.gk = f
		ts.log = f.rec
	}
	e.settings = &Settings{Profile: "dev", Expiry: 100 * time.Hour, HostPassthrough: true, StateDir: e.stateDir}
	e.s = New(gk, ts, func(context.Context) (Settings, error) { return *e.settings, nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.s.Status = e.status
	e.s.now = e.clock.now
	return e
}

func hostReq(t *testing.T, sessionID, cwd string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(rewrite.Request{
		SessionID: sessionID, Agent: "claude", Sandboxed: false, Cwd: cwd,
		Servers: []rewrite.Server{{Name: "docs", Type: "http", URL: "https://docs.example/mcp", Headers: map[string]string{"Authorization": "Bearer SECRET"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAHostSessionRegistersUnsandboxedWithAnIdentityMapAndKeepsItsServers(t *testing.T) {
	e := newHostEnv(t, newFake())
	cwd := t.TempDir()
	res, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", cwd))
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, res); got != `{"drop":[],"add":[]}` {
		t.Fatalf("a host session's servers must pass through unchanged in this step: %s", got)
	}
	if got := strings.Join(e.gk.calls, " "); got != "list register:aoe:h1" {
		t.Fatalf("%s", got)
	}
	if e.gk.lastSandboxed {
		t.Fatal("a host session must be registered with sandboxed false")
	}
	if want := []pathmap.Pair{{Container: cwd, Host: cwd}}; !slices.Equal(e.gk.lastPaths, want) {
		t.Fatalf("paths %v, want the identity map of the working directory", e.gk.lastPaths)
	}
	if e.gk.lastDefs != nil {
		t.Fatal("no upstreams are registered while host servers pass through")
	}
	if len(tokensOf(e.s).tokens) != 0 {
		t.Fatal("a token nothing proxies for must not take a slot in the token store")
	}
	if len(e.status.ok) != 1 || e.status.ok[0] != "h1" {
		t.Fatalf("status %v", e.status.ok)
	}
}

func TestASandboxIsRegisteredSandboxed(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	if !e.gk.lastSandboxed {
		t.Fatal("a sandbox must be registered with sandboxed true")
	}
}

func TestTheSandboxedFlagComesFromAoENotFromTheServers(t *testing.T) {
	e := newHostEnv(t, newFake())
	var r map[string]any
	if err := json.Unmarshal(req("s1"), &r); err != nil {
		t.Fatal(err)
	}
	r["sandboxed"] = true
	r["profile"] = "host"
	r["servers"] = []any{map[string]any{"name": "x", "type": "stdio", "command": "c", "env": map[string]any{"GATEKEEPER_SANDBOXED": "false"}}}
	b, _ := json.Marshal(r)
	if _, err := e.s.Rewrite(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if !e.gk.lastSandboxed {
		t.Fatal("only aoe's sandboxed flag may decide")
	}
}

func refusedHost() error {
	return &gkclient.StatusError{Code: 400, Msg: "path_map[0].host must not be the filesystem root or contain gatekeeper state"}
}

func TestARefusedHostDirectoryGetsAnEmptyPerSessionFolder(t *testing.T) {
	gk := newFake()
	gk.registerErrs = []error{refusedHost()}
	e := newHostEnv(t, gk)
	home := t.TempDir()
	res, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", home))
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, res); got != `{"drop":[],"add":[]}` {
		t.Fatalf("%s", got)
	}
	empty := filepath.Join(e.stateDir, "empty", "h1")
	if len(gk.allPaths) != 2 || gk.allPaths[0][0].Host != home || !slices.Equal(gk.allPaths[1], []pathmap.Pair{{Container: empty, Host: empty}}) {
		t.Fatalf("paths %v", gk.allPaths)
	}
	fi, err := os.Stat(empty)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("empty folder %v %v", fi, err)
	}
	if ents, _ := os.ReadDir(empty); len(ents) != 0 {
		t.Fatalf("not empty: %v", ents)
	}
}

func TestAHostSessionWithoutAUsableWorkingDirectoryGetsTheEmptyFolder(t *testing.T) {
	for _, cwd := range []string{"", "relative/dir", "/a/../b"} {
		e := newHostEnv(t, newFake())
		if _, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", cwd)); err != nil {
			t.Fatal(err)
		}
		empty := filepath.Join(e.stateDir, "empty", "h1")
		if !slices.Equal(e.gk.lastPaths, []pathmap.Pair{{Container: empty, Host: empty}}) {
			t.Fatalf("cwd %q: paths %v", cwd, e.gk.lastPaths)
		}
	}
}

func TestAFailedHostRegistrationStartsTheSessionWithNoServersAndSaysWhy(t *testing.T) {
	for name, setup := range map[string]func(*fakeGK){
		"list":       func(g *fakeGK) { g.failList = errors.New("connection refused") },
		"register":   func(g *fakeGK) { g.registerErrs = []error{errors.New("connection refused")} },
		"empty also": func(g *fakeGK) { g.registerErrs = []error{refusedHost(), refusedHost()} },
	} {
		t.Run(name, func(t *testing.T) {
			gk := newFake()
			setup(gk)
			e := newHostEnv(t, gk)
			res, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", t.TempDir()))
			if err != nil {
				t.Fatalf("a host session must get an empty server list, not an error aoe would answer by keeping its servers: %v", err)
			}
			if got := asJSON(t, res); got != `{"drop":"*","add":[]}` {
				t.Fatalf("%s", got)
			}
			if e.status.failed["h1"] == "" {
				t.Fatal("the row must say why")
			}
			if strings.Contains(e.status.failed["h1"], "SECRET") {
				t.Fatal("the reason must not carry a server value")
			}
		})
	}
}

func TestARecoveredHostRegistrationClearsTheReason(t *testing.T) {
	gk := newFake()
	gk.registerErrs = []error{errors.New("down")}
	e := newHostEnv(t, gk)
	cwd := t.TempDir()
	if _, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", cwd)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", cwd)); err != nil {
		t.Fatal(err)
	}
	if _, still := e.status.failed["h1"]; still {
		t.Fatal("the reason stayed after a good registration")
	}
}

func TestAFailedSandboxRegistrationStillFailsTheHook(t *testing.T) {
	gk := newFake()
	gk.registerErrs = []error{errors.New("down")}
	e := newHostEnv(t, gk)
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err == nil {
		t.Fatal("a sandbox keeps today's failure: aoe forwards no servers and notifies")
	}
}

func TestRemoteModeLeavesHostSessionsAlone(t *testing.T) {
	e := newHostEnv(t, newFake())
	e.settings.Remote, e.settings.Profile = true, ""
	res, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, res); got != `{"drop":[],"add":[]}` || len(e.gk.calls) != 0 {
		t.Fatalf("%s %v", got, e.gk.calls)
	}
}

func TestHostSessionsGoThroughGatekeeperWhenPassthroughIsOff(t *testing.T) {
	e := newHostEnv(t, newFake())
	e.settings.HostPassthrough = false
	res, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, res); got != `{"drop":["docs"],"add":[{"name":"docs","serve":{"prefix":false}},{"name":"gatekeeper","serve":{"prefix":false}}]}` {
		t.Fatalf("%s", got)
	}
	if tokensOf(e.s).tokens["h1"] == "" || e.gk.lastDefs["docs"].URL == "" {
		t.Fatal("a proxied host session needs its token and upstreams")
	}
}

func TestDotSessionIDsAreRejected(t *testing.T) {
	for _, id := range []string{".", ".."} {
		e := newHostEnv(t, newFake())
		if _, err := e.s.Rewrite(context.Background(), req(id)); err == nil {
			t.Fatalf("%q accepted", id)
		}
		res, err := e.s.Rewrite(context.Background(), hostReq(t, id, ""))
		if err != nil || asJSON(t, res) != `{"drop":"*","add":[]}` {
			t.Fatalf("%q: a host session with an unusable id must start with no servers: %v %v", id, res, err)
		}
		if len(e.gk.calls) != 0 {
			t.Fatalf("%q: %v", id, e.gk.calls)
		}
		if ents, _ := os.ReadDir(e.stateDir); len(ents) != 0 {
			t.Fatalf("%q: %v", id, ents)
		}
	}
}

func TestRenewalReRegistersAtEightyPercentSwapsTheTokenThenRevokesTheOld(t *testing.T) {
	e := newHostEnv(t, newFake())
	ts := tokensOf(e.s)
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	first := slices.Clone(e.gk.lastPaths)
	e.gk.calls = nil

	e.clock.add(79 * time.Hour)
	e.s.Renew(context.Background())
	if len(e.gk.calls) != 0 {
		t.Fatalf("renewed early: %v", e.gk.calls)
	}

	e.clock.add(time.Hour)
	e.s.Renew(context.Background())
	if got := strings.Join(e.gk.calls, " "); got != "register:aoe:s1 set:new2 put:s1 revoke:new1" {
		t.Fatalf("%s", got)
	}
	if !e.gk.lastSandboxed || e.gk.lastProfile != "dev" || e.gk.lastExpiry != 100*time.Hour || !slices.Equal(e.gk.lastPaths, first) || e.gk.lastDefs["ha"].Env["T"] != "SECRET" {
		t.Fatalf("renewal changed the registration: %v %v %v %v", e.gk.lastSandboxed, e.gk.lastProfile, e.gk.lastPaths, e.gk.lastDefs)
	}
	if ts.tokens["s1"] != "tok-new2" || !ts.expires["s1"].Equal(e.clock.now().Add(100*time.Hour)) {
		t.Fatalf("token %v %v", ts.tokens, ts.expires)
	}

	e.gk.calls = nil
	e.clock.add(79 * time.Hour)
	e.s.Renew(context.Background())
	if len(e.gk.calls) != 0 {
		t.Fatalf("the next renewal must count from the new registration: %v", e.gk.calls)
	}
	e.clock.add(time.Hour)
	e.s.Renew(context.Background())
	if got := strings.Join(e.gk.calls, " "); got != "register:aoe:s1 set:new3 put:s1 revoke:new2" {
		t.Fatalf("%s", got)
	}
}

func TestRenewalOfAHostSessionKeepsItUnsandboxedWithoutAToken(t *testing.T) {
	e := newHostEnv(t, newFake())
	cwd := t.TempDir()
	if _, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", cwd)); err != nil {
		t.Fatal(err)
	}
	e.gk.calls = nil
	e.clock.add(80 * time.Hour)
	e.s.Renew(context.Background())
	if got := strings.Join(e.gk.calls, " "); got != "register:aoe:h1 revoke:new1" {
		t.Fatalf("%s", got)
	}
	if e.gk.lastSandboxed || !slices.Equal(e.gk.lastPaths, []pathmap.Pair{{Container: cwd, Host: cwd}}) || len(tokensOf(e.s).tokens) != 0 {
		t.Fatal("renewal changed the host registration")
	}
}

func TestAFailedRenewalKeepsTheOldSessionAndRetriesWithBackoffUntilExpiry(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.gk.calls = nil
	e.gk.registerErrs = []error{errors.New("down"), errors.New("down")}
	e.clock.add(80 * time.Hour)
	e.s.Renew(context.Background())
	if got := strings.Join(e.gk.calls, " "); got != "register-failed:aoe:s1" {
		t.Fatalf("%s", got)
	}
	if tokensOf(e.s).tokens["s1"] != "tok-new1" {
		t.Fatal("a failed renewal must keep the working token")
	}
	e.gk.calls = nil
	e.s.Renew(context.Background())
	if len(e.gk.calls) != 0 {
		t.Fatalf("retried without backoff: %v", e.gk.calls)
	}
	e.clock.add(renewRetryMin)
	e.s.Renew(context.Background())
	if got := strings.Join(e.gk.calls, " "); got != "register-failed:aoe:s1" {
		t.Fatalf("%s", got)
	}
	e.gk.calls = nil
	e.clock.add(renewRetryMin)
	e.s.Renew(context.Background())
	if len(e.gk.calls) != 0 {
		t.Fatalf("the backoff must grow: %v", e.gk.calls)
	}
	e.clock.add(renewRetryMin)
	e.s.Renew(context.Background())
	if got := strings.Join(e.gk.calls, " "); got != "register:aoe:s1 set:new2 put:s1 revoke:new1" {
		t.Fatalf("%s", got)
	}
}

func TestAnExpiredRegistrationIsNoLongerRenewed(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.gk.calls = nil
	e.gk.registerErrs = []error{errors.New("down")}
	e.clock.add(100 * time.Hour)
	e.s.Renew(context.Background())
	e.clock.add(time.Hour)
	e.s.Renew(context.Background())
	if len(e.gk.calls) != 0 {
		t.Fatalf("%v", e.gk.calls)
	}
}

func TestARelaunchReplacesTheRegistrationTheRenewalUses(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.clock.add(50 * time.Hour)
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.gk.calls = nil
	e.clock.add(30 * time.Hour)
	e.s.Renew(context.Background())
	if len(e.gk.calls) != 0 {
		t.Fatalf("renewed the replaced registration: %v", e.gk.calls)
	}
	e.clock.add(50 * time.Hour)
	e.s.Renew(context.Background())
	if got := strings.Join(e.gk.calls, " "); got != "register:aoe:s1 set:new3 put:s1 revoke:new2" {
		t.Fatalf("%s", got)
	}
}

func TestAFailedRelaunchStopsRenewingTheRegistrationItReplaced(t *testing.T) {
	for name, r := range map[string]func(*testing.T) json.RawMessage{
		"sandbox": func(*testing.T) json.RawMessage { return req("s1") },
		"host":    func(t *testing.T) json.RawMessage { return hostReq(t, "s1", "/") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newHostEnv(t, newFake())
			if _, err := e.s.Rewrite(context.Background(), r(t)); err != nil {
				t.Fatal(err)
			}
			e.gk.registerErrs = []error{errors.New("down")}
			_, _ = e.s.Rewrite(context.Background(), r(t))
			e.gk.calls = nil
			e.clock.add(90 * time.Hour)
			e.s.Renew(context.Background())
			if len(e.gk.calls) != 0 {
				t.Fatalf("the relaunched session no longer uses the old registration: %v", e.gk.calls)
			}
		})
	}
}

func TestSweepRemovesEmptyFoldersAndRenewalsOfEndedSessionsOnly(t *testing.T) {
	gk := newFake()
	gk.registerErrs = []error{refusedHost(), nil, refusedHost(), nil}
	e := newHostEnv(t, gk)
	for _, id := range []string{"gone", "live"} {
		if _, err := e.s.Rewrite(context.Background(), hostReq(t, id, t.TempDir())); err != nil {
			t.Fatal(err)
		}
	}
	gone, live := filepath.Join(e.stateDir, "empty", "gone"), filepath.Join(e.stateDir, "empty", "live")
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"gone": {}, "live": {}}, nil })

	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return nil, errors.New("host down") })
	for _, d := range []string{gone, live} {
		if _, err := os.Stat(d); err != nil {
			t.Fatalf("a failed session list must remove nothing: %v", err)
		}
	}

	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"live": {}}, nil })
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatalf("the ended session's folder stayed: %v", err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatalf("the live session's folder went: %v", err)
	}
	gk.calls = nil
	e.clock.add(80 * time.Hour)
	e.s.Renew(context.Background())
	if got := strings.Join(gk.calls, " "); got != "register:aoe:live revoke:new2" {
		t.Fatalf("only the live session may renew: %s", got)
	}
}

func TestSweepLeavesFilesOutsideTheEmptyFoldersAlone(t *testing.T) {
	e := newHostEnv(t, newFake())
	other := filepath.Join(e.stateDir, "keep")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"other": {}}, nil })
	if _, err := os.Stat(other); err != nil {
		t.Fatal(err)
	}
}
