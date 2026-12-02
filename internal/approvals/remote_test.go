package approvals

import "testing"

const snapshotRemote = `{"reset":false,"pending":[
 {"id":"c1","session_id":"gk9","session_label":"aoe:remote-sess","tool":"mcp:ha/ha_restart","facts":{"server":"ha","tool":"ha_restart","arguments":"{}","session_host":"example-host"},"tier":2,"rule":"mcp_default","requested_at":"2026-10-28T11:59:00Z","expires_at":"2026-10-28T12:09:00Z"},
 {"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_push","facts":{"repo":"example-org/repo","branch":"main"},"tier":2,"rule":"rule 3","requested_at":"2026-10-28T11:58:00Z","expires_at":"2026-10-28T12:08:00Z"}
]}`

func TestAnApprovalOfARemoteHostIsNotALocalSession(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotRemote)
	var remote, local Item
	for _, it := range s.Items() {
		if it.ID == "c1" {
			remote = it
		} else {
			local = it
		}
	}
	if remote.Host != "example-host" || remote.Session != "" {
		t.Fatalf("a remote approval must carry its host and no local session: %+v", remote)
	}
	if local.Host != "" || local.Session != "sess-a" {
		t.Fatalf("%+v", local)
	}
	by := s.BySession()
	if len(by) != 1 || len(by["sess-a"]) != 1 {
		t.Fatalf("row badge and pane are only for sessions of this daemon: %v", by)
	}
}

func TestARemoteApprovalKeepsItsHostFactForThePage(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotRemote)
	for _, it := range s.Items() {
		if it.ID != "c1" {
			continue
		}
		found := false
		for _, f := range it.Facts {
			found = found || (f.Key == "session_host" && f.Value == "example-host")
		}
		if !found {
			t.Fatalf("%+v", it.Facts)
		}
		p := pageItem(it, -1)
		if p.Session != "" || p.Label != "example-host · remote-sess" {
			t.Fatalf("the page names host and remote session: %+v", p)
		}
	}
}

func TestToastNamesTheHostAndNoLocalSession(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotRemote)
	for _, it := range s.Items() {
		if it.ID != "c1" {
			continue
		}
		got := Toast(it, "")
		if got["body"] != "example-host · remote-sess: ha · ha_restart" {
			t.Fatalf("%v", got)
		}
		if _, has := got["session_id"]; has {
			t.Fatalf("a remote approval must not point at a local session: %v", got)
		}
		if _, has := got["link"]; !has {
			t.Fatalf("the toast still opens the approval on the page: %v", got)
		}
	}
}

func TestAnEmptyHostFactIsALocalSession(t *testing.T) {
	s := newStore()
	mustApply(t, s, "pending", "2", `{"id":"d1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_push","facts":{"session_host":""},"tier":2,"rule":"r","requested_at":"2026-10-28T12:00:00Z","expires_at":"2026-10-28T12:10:00Z","at":"2026-10-28T12:00:00Z"}`)
	it := s.Items()[0]
	if it.Host != "" || it.Session != "sess-a" {
		t.Fatalf("%+v", it)
	}
}
