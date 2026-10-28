package approvals

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)

func newStore() *Store {
	s := NewStore()
	s.now = func() time.Time { return t0 }
	return s
}

const snapshotTwo = `{"reset":false,"pending":[
 {"id":"b2","session_id":"gk2","session_label":"aoe:sess-b","tool":"mcp:ha/ha_restart","facts":{"server":"ha","tool":"ha_restart","arguments":"{\n  \"force\": true\n}"},"tier":2,"rule":"mcp_default","requested_at":"2026-10-28T11:59:00Z","expires_at":"2026-10-28T12:09:00Z"},
 {"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_push","facts":{"repo":"example-org/repo","branch":"main"},"tier":2,"rule":"rule 3","requested_at":"2026-10-28T11:58:00Z","expires_at":"2026-10-28T12:08:00Z"}
]}`

func mustApply(t *testing.T, s *Store, kind, id, data string) {
	t.Helper()
	if err := s.Apply(kind, id, []byte(data)); err != nil {
		t.Fatalf("Apply %s: %v", kind, err)
	}
}

func ids(items []Item) string {
	var out []string
	for _, it := range items {
		out = append(out, it.ID)
	}
	return strings.Join(out, ",")
}

func TestSnapshotFillsTheStoreOldestRequestFirst(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "500", snapshotTwo)
	if got := ids(s.Items()); got != "a1,b2" {
		t.Fatalf("order %q, want oldest request first", got)
	}
	a := s.Items()[0]
	if a.Session != "sess-a" || a.Tool != "git_push" || a.Rule != "rule 3" || a.Tier != 2 || !a.RequestedAt.Equal(t0.Add(-2*time.Minute)) {
		t.Fatalf("%+v", a)
	}
	if len(a.Facts) != 2 || a.Facts[0].Key != "branch" || a.Facts[1].Key != "repo" {
		t.Fatalf("other facts must be kept sorted by key: %+v", a.Facts)
	}
	b := s.Items()[1]
	if b.Server != "ha" || b.Name != "ha_restart" || !strings.Contains(b.Arguments, `"force": true`) {
		t.Fatalf("mcp facts: %+v", b)
	}
	if len(b.Facts) != 0 {
		t.Fatalf("server, tool and arguments are fields, not generic facts: %+v", b.Facts)
	}
	if s.LastEventID() != "500" {
		t.Fatalf("last event id %q", s.LastEventID())
	}
}

func TestPendingEventAddsOnceAndTracksTheEventID(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "10", `{"reset":false,"pending":[]}`)
	ev := `{"id":"c3","session_id":"gk1","session_label":"aoe:s","tool":"mcp:ha/x","facts":{"server":"ha","tool":"x","arguments":"{}"},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:00Z","expires_at":"2026-10-28T12:10:00Z","at":"2026-10-28T12:00:00Z"}`
	mustApply(t, s, "pending", "11", ev)
	mustApply(t, s, "pending", "12", ev)
	if len(s.Items()) != 1 || s.LastEventID() != "12" {
		t.Fatalf("%d items, last id %q", len(s.Items()), s.LastEventID())
	}
}

func TestDecidedRemovesTheItemAndRecordsHistory(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotTwo)
	mustApply(t, s, "decided", "2", `{"id":"a1","session_id":"gk1","outcome":"denied","channel":"ext:aoe-ui","reason":"not now","at":"2026-10-28T12:00:05Z"}`)
	if got := ids(s.Items()); got != "b2" {
		t.Fatalf("items %q", got)
	}
	h := s.History()
	if len(h) != 1 {
		t.Fatalf("history %+v", h)
	}
	d := h[0]
	if d.ID != "a1" || d.Outcome != "denied" || d.Channel != "ext:aoe-ui" || d.Reason != "not now" || d.Tool != "git_push" || d.Session != "sess-a" || !d.At.Equal(time.Date(2026, 10, 28, 12, 0, 5, 0, time.UTC)) {
		t.Fatalf("%+v", d)
	}
}

func TestDecidedForAnUnknownApprovalStillLandsInHistory(t *testing.T) {
	s := newStore()
	mustApply(t, s, "decided", "9", `{"id":"zz","session_id":"gk9","outcome":"timeout","channel":"","at":"2026-10-28T12:00:05Z"}`)
	h := s.History()
	if len(h) != 1 || h[0].ID != "zz" || h[0].Outcome != "timeout" || h[0].Tool != "" {
		t.Fatalf("%+v", h)
	}
}

func TestResetSnapshotReplacesEverythingAndNotesWhatVanished(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotTwo)
	mustApply(t, s, "snapshot", "2", `{"reset":true,"pending":[
	 {"id":"d4","session_id":"gk1","session_label":"aoe:s","tool":"mcp:ha/y","facts":{},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:00Z","expires_at":"2026-10-28T12:10:00Z"}]}`)
	if got := ids(s.Items()); got != "d4" {
		t.Fatalf("items %q", got)
	}
	var gone []string
	for _, d := range s.History() {
		if d.Outcome == "gone" {
			gone = append(gone, d.ID)
		}
	}
	if len(gone) != 2 {
		t.Fatalf("approvals decided while the stream was away must show as gone: %+v", s.History())
	}
}

func TestHistoryIsCappedNewestFirst(t *testing.T) {
	s := newStore()
	for i := range maxHistory + 5 {
		mustApply(t, s, "decided", fmt.Sprint(100+i), fmt.Sprintf(`{"id":"id%d","session_id":"g","outcome":"approved","channel":"","at":"2026-10-28T12:00:00Z"}`, i))
	}
	h := s.History()
	if len(h) != maxHistory || h[0].ID != fmt.Sprintf("id%d", maxHistory+4) {
		t.Fatalf("%d entries, newest %q", len(h), h[0].ID)
	}
}

func TestBadEventsFailWithoutChangingState(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotTwo)
	for _, ev := range []struct{ kind, data string }{
		{"snapshot", `not json`},
		{"pending", `{"id":"","tool":"x"}`},
		{"pending", `{"id":"ok1"`},
		{"decided", `[]`},
	} {
		if err := s.Apply(ev.kind, "99", []byte(ev.data)); err == nil {
			t.Errorf("%s %q: want error", ev.kind, ev.data)
		}
	}
	if got := ids(s.Items()); got != "a1,b2" || s.LastEventID() != "1" {
		t.Fatalf("state changed: %q last %q", got, s.LastEventID())
	}
}

func TestUnknownEventKindsAreIgnored(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotTwo)
	if err := s.Apply("future-kind", "2", []byte(`{}`)); err != nil {
		t.Fatalf("a kind this version does not know must be skipped, got %v", err)
	}
	if len(s.Items()) != 2 {
		t.Fatalf("items changed")
	}
}

func TestSessionComesOnlyFromAWellFormedAoELabel(t *testing.T) {
	for label, want := range map[string]string{
		"aoe:abc123":                      "abc123",
		"aoe:sess-1.x_y":                  "sess-1.x_y",
		"aoe:":                            "",
		"aoe:../x":                        "",
		"aoe:a b":                         "",
		"other:abc":                       "",
		"":                                "",
		"aoe:" + strings.Repeat("a", 121): "",
	} {
		if got := aoeSession(label); got != want {
			t.Errorf("label %q: got %q want %q", label, got, want)
		}
	}
}

func TestOversizedFactValuesAreTruncated(t *testing.T) {
	s := newStore()
	big := strings.Repeat("x", maxFactBytes+500)
	mustApply(t, s, "pending", "1", `{"id":"e5","session_id":"g","session_label":"aoe:s","tool":"git_commit","facts":{"message":"`+big+`"},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:00Z","expires_at":"2026-10-28T12:10:00Z"}`)
	v := s.Items()[0].Facts[0].Value
	if len(v) > maxFactBytes+len(truncationMarker) || !strings.HasSuffix(v, truncationMarker) {
		t.Fatalf("fact not truncated and marked: %d bytes", len(v))
	}
}

func TestBySessionGroupsPendingItems(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotTwo)
	g := s.BySession()
	if len(g) != 2 || len(g["sess-a"]) != 1 || len(g["sess-b"]) != 1 {
		t.Fatalf("%+v", g)
	}
}

func TestConfirmWindowForApprove(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotTwo)
	now := t0
	s.now = func() time.Time { return now }
	if s.Armed("a1") {
		t.Fatal("armed before anyone armed it")
	}
	if s.Arm("nope") {
		t.Fatal("armed an approval that is not pending")
	}
	if !s.Arm("a1") || !s.Armed("a1") {
		t.Fatal("arm failed")
	}
	now = t0.Add(armTTL - time.Second)
	if !s.Armed("a1") {
		t.Fatal("armed state expired too early")
	}
	now = t0.Add(armTTL + time.Second)
	if s.Armed("a1") {
		t.Fatal("armed state must lapse")
	}
	now = t0
	s.Arm("a1")
	s.Disarm("a1")
	if s.Armed("a1") {
		t.Fatal("disarm did not clear")
	}
}

func TestDecidingDropsTheArmedState(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotTwo)
	s.Arm("a1")
	mustApply(t, s, "decided", "2", `{"id":"a1","session_id":"gk1","outcome":"approved","channel":"ext:aoe-ui","at":"2026-10-28T12:00:05Z"}`)
	mustApply(t, s, "pending", "3", `{"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_push","facts":{},"tier":2,"rule":"r","requested_at":"2026-10-28T12:01:00Z","expires_at":"2026-10-28T12:11:00Z"}`)
	if s.Armed("a1") {
		t.Fatal("an armed state must not survive the decision it was for")
	}
}

func TestStoreTruncationMarksTheItemIncomplete(t *testing.T) {
	s := newStore()
	big := strings.Repeat("x", maxFactBytes+500)
	mustApply(t, s, "pending", "1", `{"id":"e5","session_id":"g","session_label":"aoe:s","tool":"git_commit","facts":{"message":"`+big+`"},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:00Z","expires_at":"2026-10-28T12:10:00Z"}`)
	mustApply(t, s, "pending", "2", `{"id":"e6","session_id":"g","session_label":"aoe:s","tool":"git_commit","facts":{"message":"short"},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:01Z","expires_at":"2026-10-28T12:10:00Z"}`)
	mustApply(t, s, "pending", "3", `{"id":"e7","session_id":"g","session_label":"aoe:s","tool":"mcp:ha/x","facts":{"server":"ha","tool":"x","arguments":"`+big+`"},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:02Z","expires_at":"2026-10-28T12:10:00Z"}`)
	got := map[string]bool{}
	for _, it := range s.Items() {
		got[it.ID] = it.Incomplete
	}
	if !got["e5"] || got["e6"] || !got["e7"] {
		t.Fatalf("incomplete flags %v: a cut fact or cut arguments must be flagged, a whole one must not", got)
	}
}
