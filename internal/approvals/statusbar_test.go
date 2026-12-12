package approvals

import (
	"errors"
	"testing"
	"time"
)

func TestStatusBarPendingChipOnlyWhileSomethingWaits(t *testing.T) {
	if _, ok := StatusPendingBadge(0, false); ok {
		t.Fatal("chip with nothing waiting")
	}
	if _, ok := StatusPendingBadge(2, true); ok {
		t.Fatal("chip with a stale count while gatekeeper is offline")
	}
	got, ok := StatusPendingBadge(2, false)
	want := `{"href":"/plugins/io.cwrau.gatekeeper/approvals","icon":"shield-alert","text":"2 pending","tone":"warn","tooltip":"2 gatekeeper approvals are waiting"}`
	if !ok || asJSON(t, got) != want {
		t.Fatalf("got  %s\nwant %s", asJSON(t, got), want)
	}
}

func TestStatusBarActionsChipOnlyWhileSomethingIsNeeded(t *testing.T) {
	if _, ok := StatusActionsBadge(0, false); ok {
		t.Fatal("chip with nothing to do")
	}
	if _, ok := StatusActionsBadge(1, true); ok {
		t.Fatal("chip while gatekeeper is offline")
	}
	got, ok := StatusActionsBadge(1, false)
	if !ok || got["text"] != "1 action needed" || got["href"] != PagePath || got["tone"] != "warn" {
		t.Fatalf("%v", got)
	}
}

func slotPushes(h *fakeHost, method, slot, id string) []call {
	var out []call
	for _, c := range h.find(method, slot, "") {
		if c.Params["id"] == id {
			out = append(out, c)
		}
	}
	return out
}

func waitSlot(t *testing.T, h *fakeHost, what string, ok func() bool) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for !ok() {
		select {
		case <-h.ch:
		case <-timeout:
			t.Fatalf("timed out waiting for %s; status-bar calls: %+v %+v", what,
				h.find("ui.state.set", SlotStatusBar, ""), h.find("ui.state.remove", SlotStatusBar, ""))
		}
	}
}

func lastText(cs []call) string {
	if len(cs) == 0 {
		return ""
	}
	p, _ := cs[len(cs)-1].Params["payload"].(map[string]any)
	s, _ := p["text"].(string)
	return s
}

func TestStatusBarChipsFollowTheCountsAndLeaveAtZero(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	waitPage(t, h, func(p map[string]any) bool { return p["connected"] == true })
	if n := len(h.find("ui.state.set", SlotStatusBar, "")); n != 0 {
		t.Fatalf("status-bar chips with nothing waiting: %d", n)
	}

	s.feed("snapshot", "1", `{"reset":false,"pending":[`+entry("a1", "aoe:sess-a")+`],"actions":[`+actionJSON(actA, "card_missing", "Insert the card", "")+`]}`)
	waitSlot(t, h, "both chips", func() bool {
		return lastText(slotPushes(h, "ui.state.set", SlotStatusBar, HeaderID)) == "1 pending" &&
			lastText(slotPushes(h, "ui.state.set", SlotStatusBar, ActionsID)) == "1 action needed"
	})

	s.feed("pending", "2", entry("b2", "aoe:sess-a"))
	waitSlot(t, h, "2 pending", func() bool { return lastText(slotPushes(h, "ui.state.set", SlotStatusBar, HeaderID)) == "2 pending" })

	s.feed("action_done", "3", `{"id":"`+actA+`","kind":"card_missing","outcome":"done","at":"2026-10-28T12:00:00Z"}`)
	waitSlot(t, h, "the actions chip to go", func() bool { return len(slotPushes(h, "ui.state.remove", SlotStatusBar, ActionsID)) == 1 })
	if len(slotPushes(h, "ui.state.remove", SlotStatusBar, HeaderID)) != 0 {
		t.Fatal("the pending chip went with the actions")
	}

	s.feed("decided", "4", `{"id":"a1","session_id":"gk1","outcome":"approved","channel":"web:yubikey","at":"2026-10-28T12:00:05Z"}`)
	s.feed("decided", "5", `{"id":"b2","session_id":"gk1","outcome":"denied","channel":"web:yubikey","at":"2026-10-28T12:00:06Z"}`)
	waitSlot(t, h, "the pending chip to go", func() bool { return len(slotPushes(h, "ui.state.remove", SlotStatusBar, HeaderID)) == 1 })
}

func TestStatusBarChipsLeaveWhileGatekeeperIsOffline(t *testing.T) {
	h, g := newHost(), newGK()
	s, _ := start(t, newService(h, g), g)
	s.feed("snapshot", "1", `{"reset":false,"pending":[`+entry("a1", "aoe:sess-a")+`],"actions":[`+actionJSON(actA, "card_missing", "Insert the card", "")+`]}`)
	waitSlot(t, h, "both chips", func() bool {
		return len(slotPushes(h, "ui.state.set", SlotStatusBar, HeaderID)) > 0 && len(slotPushes(h, "ui.state.set", SlotStatusBar, ActionsID)) > 0
	})
	s.fail(errors.New("boom"))
	waitSlot(t, h, "both chips to go", func() bool {
		return len(slotPushes(h, "ui.state.remove", SlotStatusBar, HeaderID)) == 1 && len(slotPushes(h, "ui.state.remove", SlotStatusBar, ActionsID)) == 1
	})
}
