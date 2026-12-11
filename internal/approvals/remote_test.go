package approvals

import "testing"

const snapshotRemote = `{"reset":false,"pending":[
 {"id":"c1","session_id":"gk9","session_label":"aoe:remote-sess","tool":"mcp:ha/ha_restart","facts":{"server":"ha","tool":"ha_restart","arguments":"{}","session_host":"example-host"},"tier":2,"rule":"mcp_default","url":"https://gate.example.com/p/c1","requested_at":"2026-10-28T11:59:00Z","expires_at":"2026-10-28T12:09:00Z"},
 {"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_push","facts":{"repo":"example-org/repo","branch":"main"},"tier":2,"rule":"rule 3","requested_at":"2026-10-28T11:58:00Z","expires_at":"2026-10-28T12:08:00Z"}
]}`

func TestApprovalsOfRemoteHostsAreNotShownHere(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotRemote)
	if got := ids(s.Items()); got != "a1" {
		t.Fatalf("items %q: only this machine's approvals are listed", got)
	}
	if by := s.BySession(); len(by) != 1 || len(by["sess-a"]) != 1 {
		t.Fatalf("%v", by)
	}
	mustApply(t, s, "pending", "2", `{"id":"c2","session_id":"gk9","session_label":"aoe:remote-sess","tool":"git_push","facts":{"session_host":"example-host"},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:00Z","expires_at":"2026-10-28T12:10:00Z"}`)
	if got := ids(s.Items()); got != "a1" {
		t.Fatalf("items %q after a remote pending event", got)
	}
	if s.LastEventID() != "2" {
		t.Fatalf("a skipped event still moves the resume point: %q", s.LastEventID())
	}
}

func TestDecisionsOfRemoteApprovalsStayOutOfTheHistory(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotRemote)
	mustApply(t, s, "decided", "2", `{"id":"c1","session_id":"gk9","outcome":"approved","channel":"web:phone","at":"2026-10-28T12:00:05Z"}`)
	if h := s.History(); len(h) != 0 {
		t.Fatalf("history %+v", h)
	}
	mustApply(t, s, "decided", "3", `{"id":"c1","session_id":"gk9","outcome":"approved","channel":"web:phone","at":"2026-10-28T12:00:05Z"}`)
	if h := s.History(); len(h) != 1 {
		t.Fatalf("an id is only remembered as remote until its decision: %+v", h)
	}
}

func TestAResetSnapshotForgetsRemoteApprovalsThatAreGone(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotRemote)
	mustApply(t, s, "snapshot", "2", `{"reset":true,"pending":[]}`)
	mustApply(t, s, "decided", "3", `{"id":"c1","session_id":"gk9","outcome":"timeout","channel":"","at":"2026-10-28T12:00:05Z"}`)
	var gotC1, gotA1 bool
	for _, d := range s.History() {
		gotC1 = gotC1 || d.ID == "c1"
		gotA1 = gotA1 || (d.ID == "a1" && d.Outcome == "gone")
	}
	if !gotA1 || !gotC1 {
		t.Fatalf("history %+v", s.History())
	}
}

func TestAnEmptyHostFactIsALocalSession(t *testing.T) {
	s := newStore()
	mustApply(t, s, "pending", "2", `{"id":"d1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_push","facts":{"session_host":""},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:00Z","expires_at":"2026-10-28T12:10:00Z","at":"2026-10-28T12:00:00Z"}`)
	it := s.Items()[0]
	if it.Session != "sess-a" {
		t.Fatalf("%+v", it)
	}
}
