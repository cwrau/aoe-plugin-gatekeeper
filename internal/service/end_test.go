package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
)

func lifecycle(t *testing.T, sessionID, kind string, at time.Time) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]any{"session_id": sessionID, "kind": kind, "at": at.Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func labels(gk *fakeGK) string {
	gk.mu.Lock()
	defer gk.mu.Unlock()
	var out []string
	for _, s := range gk.sessions {
		out = append(out, s.ID+"="+s.Label)
	}
	return strings.Join(out, " ")
}

func TestADeletedOrTrashedSessionLosesItsRegistrations(t *testing.T) {
	for _, kind := range []string{"deleted", "trashed"} {
		t.Run(kind, func(t *testing.T) {
			e := newHostEnv(t, newFake())
			e.gk.sessions = []gkclient.Session{{ID: "other", Label: "aoe:s2"}, {ID: "stale", Label: "aoe:s1"}}
			if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
				t.Fatal(err)
			}
			e.gk.sessions = append(e.gk.sessions, gkclient.Session{ID: "leftover", Label: "aoe:s1"})
			e.gk.calls = nil
			e.clock.add(time.Minute)
			e.s.Lifecycle(context.Background(), lifecycle(t, "s1", kind, e.clock.now()))
			if got := strings.Join(e.gk.calls, " "); got != "list revoke:new1 revoke:leftover forget:s1" {
				t.Fatalf("%s", got)
			}
			if got := labels(e.gk); got != "other=aoe:s2" {
				t.Fatalf("another session's registration went: %s", got)
			}
			e.gk.calls = nil
			e.clock.add(100 * time.Hour)
			e.s.Renew(context.Background())
			if len(e.gk.calls) != 0 {
				t.Fatalf("an ended session must not renew: %v", e.gk.calls)
			}
		})
	}
}

func TestOtherLifecycleChangesKeepTheRegistration(t *testing.T) {
	for _, kind := range []string{"created", "archived", "unarchived", "restored", "renamed", "workspace_changed", "something_new"} {
		e := newHostEnv(t, newFake())
		if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
			t.Fatal(err)
		}
		e.gk.calls = nil
		e.s.Lifecycle(context.Background(), lifecycle(t, "s1", kind, e.clock.now()))
		if len(e.gk.calls) != 0 {
			t.Fatalf("%s: %v", kind, e.gk.calls)
		}
	}
}

func TestALifecycleEventOlderThanTheRegistrationLeavesItAlone(t *testing.T) {
	e := newHostEnv(t, newFake())
	at := e.clock.now()
	e.clock.add(time.Minute)
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.gk.calls = nil
	e.s.Lifecycle(context.Background(), lifecycle(t, "s1", "trashed", at))
	if len(e.gk.calls) != 0 {
		t.Fatalf("a relaunch after the trash (a restore) must keep its registration: %v", e.gk.calls)
	}
}

func TestAnEndedHostSessionLosesItsEmptyFolder(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), hostReq(t, "h1", "")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(e.stateDir, "empty", "h1")
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	e.clock.add(time.Minute)
	e.s.Lifecycle(context.Background(), lifecycle(t, "h1", "deleted", e.clock.now()))
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("%v", err)
	}
	if got := labels(e.gk); got != "" {
		t.Fatalf("%s", got)
	}
}

func TestBadLifecycleEventsAreIgnored(t *testing.T) {
	e := newHostEnv(t, newFake())
	e.gk.sessions = []gkclient.Session{{ID: "x", Label: "aoe:.."}}
	for _, raw := range []string{`not json`, `{"kind":"deleted"}`, `{"session_id":"..","kind":"deleted"}`, `{"session_id":"a/b","kind":"deleted"}`} {
		e.s.Lifecycle(context.Background(), json.RawMessage(raw))
	}
	if len(e.gk.calls) != 0 {
		t.Fatalf("%v", e.gk.calls)
	}
}

func TestAFailedRevokeIsRetriedByTheSweep(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.gk.failList = errors.New("gatekeeper down")
	e.clock.add(time.Minute)
	e.s.Lifecycle(context.Background(), lifecycle(t, "s1", "deleted", e.clock.now()))
	if got := labels(e.gk); got != "new1=aoe:s1" {
		t.Fatalf("%s", got)
	}
	e.gk.failList = nil
	e.gk.calls = nil
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"s2": {}}, nil })
	if got := labels(e.gk); got != "" {
		t.Fatalf("the sweep must finish the revoke: %s (%v)", got, e.gk.calls)
	}
}

func TestSweepRevokesTrashedAndVanishedSessionsItKnows(t *testing.T) {
	e := newHostEnv(t, newFake())
	for _, id := range []string{"trashed", "vanished", "live", "seen"} {
		if _, err := e.s.Rewrite(context.Background(), req(id)); err != nil {
			t.Fatal(err)
		}
	}
	e.gk.sessions = append(e.gk.sessions,
		gkclient.Session{ID: "old-trashed", Label: "aoe:trashed-before"},
		gkclient.Session{ID: "foreign", Label: "aoe:other-profile"},
		gkclient.Session{ID: "manual", Label: "someone-else"},
	)
	e.clock.add(time.Minute)
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) {
		return Listing{"trashed": {Trashed: true}, "live": {}, "seen": {}, "trashed-before": {Trashed: true}, "vanished": {}}, nil
	})
	if has(e.gk, "aoe:trashed") || has(e.gk, "aoe:trashed-before") || !has(e.gk, "aoe:vanished") || !has(e.gk, "aoe:seen") {
		t.Fatalf("trashed sessions must go, listed ones stay: %s", labels(e.gk))
	}
	e.clock.add(time.Minute)
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) {
		return Listing{"live": {}}, nil
	})
	for _, gone := range []string{"aoe:vanished", "aoe:seen"} {
		if has(e.gk, gone) {
			t.Fatalf("%s stayed: %s", gone, labels(e.gk))
		}
	}
	for _, kept := range []string{"aoe:live", "aoe:other-profile", "someone-else"} {
		if !has(e.gk, kept) {
			t.Fatalf("%s went (a session this worker never saw may belong to another profile): %s", kept, labels(e.gk))
		}
	}
}

func has(gk *fakeGK, label string) bool {
	gk.mu.Lock()
	defer gk.mu.Unlock()
	for _, s := range gk.sessions {
		if s.Label == label {
			return true
		}
	}
	return false
}

func TestSweepSparesARegistrationItNeverSawListed(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), req("other-profile")); err != nil {
		t.Fatal(err)
	}
	e.clock.add(time.Minute)
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"mine": {}}, nil })
	if !has(e.gk, "aoe:other-profile") || tokensOf(e.s).tokens["other-profile"] == "" {
		t.Fatalf("a session launched here for another profile is never listed here and must keep its registration: %s", labels(e.gk))
	}
}

func TestSweepSparesTheEmptyFolderOfASessionItNeverSawListed(t *testing.T) {
	e := newHostEnv(t, newFake())
	dir := filepath.Join(e.stateDir, "empty", "other-profile")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"mine": {}}, nil })
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("a folder a restarted worker cannot attribute must stay: %v", err)
	}
}

func TestAFailedSweepRevokeIsRetried(t *testing.T) {
	gk := newFake()
	e := newHostEnv(t, &failRevokeOnce{fakeGK: gk})
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.clock.add(time.Minute)
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"s1": {}}, nil })
	e.clock.add(time.Minute)
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"s2": {}}, nil })
	if !has(gk, "aoe:s1") {
		t.Fatal("the first revoke was meant to fail")
	}
	e.clock.add(time.Minute)
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"s2": {}}, nil })
	if has(gk, "aoe:s1") {
		t.Fatalf("the next sweep must retry: %v", gk.calls)
	}
}

type failRevokeOnce struct {
	*fakeGK
	failed bool
}

func (f *failRevokeOnce) Revoke(ctx context.Context, id string) error {
	if !f.failed {
		f.failed = true
		return errors.New("gatekeeper down")
	}
	return f.fakeGK.Revoke(ctx, id)
}

func TestSweepSparesARegistrationNewerThanItsListing(t *testing.T) {
	e := newHostEnv(t, newFake())
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) {
		e.clock.add(time.Second)
		if _, err := e.s.Rewrite(context.Background(), req("fresh")); err != nil {
			t.Fatal(err)
		}
		return Listing{"other": {}}, nil
	})
	if got := labels(e.gk); got != "new1=aoe:fresh" {
		t.Fatalf("a session registered after the listing was taken must stay: %s", got)
	}
}

func TestSweepRevokesNothingWhenGatekeeperCannotList(t *testing.T) {
	e := newHostEnv(t, newFake())
	if _, err := e.s.Rewrite(context.Background(), req("s1")); err != nil {
		t.Fatal(err)
	}
	e.clock.add(time.Minute)
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"s1": {}}, nil })
	e.gk.failList = errors.New("down")
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"other": {}}, nil })
	e.gk.failList = nil
	if got := labels(e.gk); got != "new1=aoe:s1" {
		t.Fatalf("%s", got)
	}
	e.s.Sweep(context.Background(), func(context.Context) (Listing, error) { return Listing{"other": {}}, nil })
	if got := labels(e.gk); got != "" {
		t.Fatalf("the next sweep must retry: %s", got)
	}
}
