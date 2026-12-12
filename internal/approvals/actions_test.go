package approvals

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	actA = "0123456789ab"
	actB = "ba9876543210"
)

func actionJSON(id, kind, summary, url string) string {
	v := map[string]any{
		"id": id, "kind": kind, "summary": summary,
		"created_at": "2026-10-28T11:59:00Z", "expires_at": "2026-10-28T12:09:00Z",
	}
	if url != "" {
		v["url"] = url
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func actionEvent(id, kind, summary, url string) string {
	return strings.TrimSuffix(actionJSON(id, kind, summary, url), "}") + `,"at":"2026-10-28T11:59:00Z"}`
}

func snapshotWithActions(reset bool, actions ...string) string {
	r := "false"
	if reset {
		r = "true"
	}
	return `{"reset":` + r + `,"pending":[],"actions":[` + strings.Join(actions, ",") + `]}`
}

func actionIDs(as []Action) string {
	var out []string
	for _, a := range as {
		out = append(out, a.ID)
	}
	return strings.Join(out, ",")
}

func TestSnapshotFillsTheActionsOldestFirst(t *testing.T) {
	s := newStore()
	later := strings.Replace(actionJSON(actA, "card_missing", "Insert the OpenPGP card", ""), "11:59:00", "11:59:30", 1)
	mustApply(t, s, "snapshot", "1", snapshotWithActions(false,
		later,
		actionJSON(actB, "oauth_login", "kubectl-oidc_login needs a login", "https://gate.example.com/act/"+actB),
	))
	got := s.Actions()
	if actionIDs(got) != actB+","+actA {
		t.Fatalf("order %q", actionIDs(got))
	}
	b := got[0]
	if b.Kind != "oauth_login" || b.Summary != "kubectl-oidc_login needs a login" || b.URL != "https://gate.example.com/act/"+actB ||
		!b.CreatedAt.Equal(t0.Add(-time.Minute)) || !b.ExpiresAt.Equal(t0.Add(9*time.Minute)) {
		t.Fatalf("%+v", b)
	}
	if got[1].URL != "" {
		t.Fatalf("an action without a url got %q", got[1].URL)
	}
}

func TestActionEventsAddReplaceAndRemove(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", snapshotWithActions(false))
	mustApply(t, s, "action", "2", actionEvent(actA, "pin_needed", "Enter the card PIN", ""))
	if got := s.Actions(); len(got) != 1 || got[0].Summary != "Enter the card PIN" {
		t.Fatalf("%+v", got)
	}
	mustApply(t, s, "action", "3", actionEvent(actA, "pin_needed", "Enter the card PIN again", "https://gate.example.com/act/"+actA))
	if got := s.Actions(); len(got) != 1 || got[0].Summary != "Enter the card PIN again" || got[0].URL == "" {
		t.Fatalf("replace: %+v", got)
	}
	mustApply(t, s, "action", "4", actionEvent(actB, "phone_sign", "Sign on the phone", ""))
	mustApply(t, s, "action_done", "5", `{"id":"`+actA+`","kind":"pin_needed","outcome":"done","at":"2026-10-28T12:00:00Z"}`)
	if got := actionIDs(s.Actions()); got != actB {
		t.Fatalf("after done %q", got)
	}
	mustApply(t, s, "action_done", "6", `{"id":"`+actA+`","kind":"pin_needed","outcome":"expired","at":"2026-10-28T12:00:00Z"}`)
	if s.LastEventID() != "6" {
		t.Fatalf("last %q", s.LastEventID())
	}
	if len(s.History()) != 0 {
		t.Fatalf("actions leak into the approval history: %+v", s.History())
	}
}

func TestResetSnapshotReplacesActionsWithThePendingList(t *testing.T) {
	s := newStore()
	mustApply(t, s, "snapshot", "1", `{"reset":false,"pending":[`+entry("a1", "aoe:sess-a")+`],"actions":[`+actionJSON(actA, "card_missing", "Insert the card", "")+`]}`)
	mustApply(t, s, "snapshot", "2", `{"reset":true,"pending":[],"actions":[`+actionJSON(actB, "device_code", "Enter a device code", "")+`]}`)
	if got := actionIDs(s.Actions()); got != actB {
		t.Fatalf("actions %q", got)
	}
	if len(s.Items()) != 0 {
		t.Fatalf("pending %+v", s.Items())
	}
	mustApply(t, s, "snapshot", "3", `{"reset":true,"pending":[]}`)
	if got := s.Actions(); len(got) != 0 {
		t.Fatalf("a snapshot without actions keeps %+v", got)
	}
}

func TestBadActionEventsFailWithoutChangingState(t *testing.T) {
	s := newStore()
	mustApply(t, s, "action", "1", actionEvent(actA, "card_missing", "Insert the card", ""))
	for _, ev := range []struct{ kind, data string }{
		{"action", `not json`},
		{"action", actionEvent("ABCDEF012345", "card_missing", "x", "")},
		{"action", actionEvent("0123", "card_missing", "x", "")},
		{"action", actionEvent("0123456789abc", "card_missing", "x", "")},
		{"action", actionEvent("../../x/abcd", "card_missing", "x", "")},
		{"action", actionEvent(actB, "Card Missing", "x", "")},
		{"action", actionEvent(actB, "", "x", "")},
		{"action_done", `{"kind":"card_missing","outcome":"done"}`},
		{"action_done", `[]`},
		{"action_done", `{"id":"../x","kind":"card_missing","outcome":"done"}`},
		{"snapshot", `{"reset":true,"pending":[],"actions":[` + actionJSON("nothex000000", "card_missing", "x", "") + `]}`},
	} {
		if err := s.Apply(ev.kind, "9", []byte(ev.data)); err == nil {
			t.Errorf("%s %s: no error", ev.kind, ev.data)
		}
	}
	if got := actionIDs(s.Actions()); got != actA || s.LastEventID() != "1" {
		t.Fatalf("state changed: %q last %q", got, s.LastEventID())
	}
}

func TestAnActionOfAKindThisVersionDoesNotKnowIsStillShown(t *testing.T) {
	s := newStore()
	mustApply(t, s, "action", "1", actionEvent(actA, "hardware_token", "Touch the token", ""))
	if got := s.Actions(); len(got) != 1 || got[0].Kind != "hardware_token" {
		t.Fatalf("%+v", got)
	}
}

func TestOnlyAPlainLinkToTheActionsOwnPageIsKept(t *testing.T) {
	for _, tc := range []struct {
		url  string
		keep bool
	}{
		{"https://gate.example.com/act/" + actA, true},
		{"http://127.0.0.1:8788/act/" + actA, true},
		{"https://gate.example.com/gk/act/" + actA, true},
		{"https://gate.example.com/act/" + actB, false},
		{"https://gate.example.com/p/" + actA, false},
		{"javascript:alert(1)//act/" + actA, false},
		{"data:text/html,x/act/" + actA, false},
		{"https://user@gate.example.com/act/" + actA, false},
		{"https://gate.example.com/act/" + actA + "?x=1", false},
		{"https://gate.example.com/act/" + actA + "#f", false},
		{"https://gate.example.com/../act/" + actA, false},
		{" https://gate.example.com/act/" + actA, false},
		{"https:///act/" + actA, false},
		{"//gate.example.com/act/" + actA, false},
		{"https://gate.example.com/%2e%2e/act/" + actA, false},
		{"https://gate.example.com/" + strings.Repeat("a", 2100) + "/act/" + actA, false},
	} {
		s := newStore()
		mustApply(t, s, "action", "1", actionEvent(actA, "oauth_login", "Log in", tc.url))
		got := s.Actions()[0].URL
		if tc.keep && got != tc.url || !tc.keep && got != "" {
			t.Errorf("%q kept as %q", tc.url, got)
		}
	}
}

func TestActionSummaryIsOnePlainBoundedLine(t *testing.T) {
	s := newStore()
	rlo := string(rune(0x202e))
	mustApply(t, s, "action", "1", actionEvent(actA, "oauth_login", "Log in\nnow"+rlo+strings.Repeat("x", 500), ""))
	got := s.Actions()[0].Summary
	if strings.ContainsAny(got, "\n\r"+rlo) || !strings.Contains(got, "⟦U+202E⟧") {
		t.Fatalf("%q", got)
	}
	if n := len([]rune(got)); n > summaryRunes {
		t.Fatalf("%d runes", n)
	}
	mustApply(t, s, "action", "2", actionEvent(actB, "oauth_login", "", ""))
	if got := s.Actions()[1].Summary; got != "oauth_login" {
		t.Fatalf("empty summary shown as %q", got)
	}
}

func TestActionsChipCountsAndLinksToThePage(t *testing.T) {
	if _, ok := ActionsBadge(0, false); ok {
		t.Fatal("chip with nothing to do")
	}
	if _, ok := ActionsBadge(2, true); ok {
		t.Fatal("chip while gatekeeper is offline")
	}
	p, ok := ActionsBadge(1, false)
	if !ok || p["text"] != "1 action needed" || p["href"] != PagePath || p["tone"] != "warn" {
		t.Fatalf("%+v", p)
	}
	p, _ = ActionsBadge(3, false)
	if p["text"] != "3 actions needed" {
		t.Fatalf("%+v", p)
	}
}

func TestPageStateCarriesTheActions(t *testing.T) {
	acts := []Action{
		{ID: actA, Kind: "oauth_login", Summary: "Log in", URL: "https://gate.example.com/act/" + actA, CreatedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(9 * time.Minute)},
		{ID: actB, Kind: "card_missing", Summary: "Insert the card", CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)},
	}
	st := PageState(nil, nil, acts, "", true, t0)
	var got struct {
		Actions []map[string]any `json:"actions"`
	}
	if err := json.Unmarshal([]byte(asJSON(t, st)), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Actions) != 2 || got.Actions[0]["id"] != actA || got.Actions[0]["kind"] != "oauth_login" || got.Actions[0]["summary"] != "Log in" ||
		got.Actions[0]["url"] != "https://gate.example.com/act/"+actA || got.Actions[0]["createdAt"] != t0.Add(-time.Minute).Format(time.RFC3339) ||
		got.Actions[0]["expiresAt"] != t0.Add(9*time.Minute).Format(time.RFC3339) || got.Actions[1]["url"] != "" {
		t.Fatalf("%+v", got.Actions)
	}
	empty := PageState(nil, nil, nil, "", true, t0)
	if !strings.Contains(asJSON(t, empty), `"actions":[]`) {
		t.Fatalf("no actions must be an empty list: %s", asJSON(t, empty))
	}
}

func TestAPageFullOfActionsStillFitsTheHostCap(t *testing.T) {
	var acts []Action
	for i := range 64 {
		id := fmt.Sprintf("%012x", i)
		acts = append(acts, Action{ID: id, Kind: "oauth_login", Summary: strings.Repeat("y", summaryRunes), URL: "https://gate.example.com/act/" + id, CreatedAt: t0, ExpiresAt: t0})
	}
	items := make([]Item, 0, 40)
	for i := range 40 {
		it := item(strings.Repeat("a", i+1))
		it.Arguments = strings.Repeat("z", 16<<10)
		items = append(items, it)
	}
	st := PageState(items, nil, acts, "", true, t0)
	if n := len(asJSON(t, st)); n > payloadBudget {
		t.Fatalf("%d bytes", n)
	}
	if len(st.Actions) != 64 || len(st.Pending)+st.More != 40 {
		t.Fatalf("actions %d pending %d more %d", len(st.Actions), len(st.Pending), st.More)
	}
}

func headerPushes(h *fakeHost, id string) []call {
	var out []call
	for _, c := range h.find("ui.state.set", SlotHeader, "") {
		if c.Params["id"] == id {
			out = append(out, c)
		}
	}
	return out
}

func actionCount(p map[string]any) int {
	l, _ := p["actions"].([]any)
	return len(l)
}

func TestActionsReachTheChipAndThePageAndLeaveAgain(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", snapshotWithActions(false, actionJSON(actA, "card_missing", "Insert the card", "")))
	waitPage(t, h, func(p map[string]any) bool { return actionCount(p) == 1 })
	pushed := headerPushes(h, ActionsID)
	if len(pushed) == 0 || pushed[len(pushed)-1].Params["payload"].(map[string]any)["text"] != "1 action needed" {
		t.Fatalf("%+v", pushed)
	}

	s.feed("action", "2", actionEvent(actB, "oauth_login", "Log in", "https://gate.example.com/act/"+actB))
	waitPage(t, h, func(p map[string]any) bool { return actionCount(p) == 2 })
	pushed = headerPushes(h, ActionsID)
	if pushed[len(pushed)-1].Params["payload"].(map[string]any)["text"] != "2 actions needed" {
		t.Fatalf("%+v", pushed)
	}

	s.feed("action_done", "3", `{"id":"`+actA+`","kind":"card_missing","outcome":"done","at":"2026-10-28T12:00:00Z"}`)
	s.feed("action_done", "4", `{"id":"`+actB+`","kind":"oauth_login","outcome":"canceled","at":"2026-10-28T12:00:00Z"}`)
	timeout := time.After(5 * time.Second)
	for removed := false; !removed; {
		for _, c := range h.find("ui.state.remove", SlotHeader, "") {
			removed = removed || c.Params["id"] == ActionsID
		}
		if removed {
			break
		}
		select {
		case <-h.ch:
		case <-timeout:
			t.Fatal("the actions chip stayed")
		}
	}
	if n := h.count("ui.notify"); n != 0 {
		t.Fatalf("actions toasted %d times; gatekeeper notifies the user itself", n)
	}
}

func TestOpenActionAsksAoEToOpenTheURLGatekeeperSent(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	s.feed("snapshot", "1", snapshotWithActions(false,
		actionJSON(actA, "oauth_login", "Log in", "https://gate.example.com/act/"+actA),
		actionJSON(actB, "card_missing", "Insert the card", "")))
	waitPage(t, h, func(p map[string]any) bool { return actionCount(p) == 2 })

	ctx := context.Background()
	svc.OpenAction(ctx, []byte(`{"id":"`+actA+`","url":"https://evil.example/act/`+actA+`"}`))
	got := openCalls(h)
	if len(got) != 1 || got[0].Params["url"] != "https://gate.example.com/act/"+actA {
		t.Fatalf("%+v", got)
	}
	if title, _ := got[0].Params["title"].(string); !strings.Contains(title, "Log in") {
		t.Fatalf("title %q", title)
	}
	if _, has := got[0].Params["session_id"]; has {
		t.Fatalf("%+v", got[0].Params)
	}
	svc.OpenAction(ctx, []byte(`{"id":"`+actA+`"}`))
	for _, params := range []string{`{"id":"` + actB + `"}`, `{"id":"aaaaaaaaaaaa"}`, `{"id":"../x"}`, `{}`, `not json`} {
		svc.OpenAction(ctx, []byte(params))
	}
	if got := openCalls(h); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestOpenActionAndOpenApprovalDoNotShareTheRepeatGuard(t *testing.T) {
	h, g := newHost(), newGK()
	svc := newService(h, g)
	s, _ := start(t, svc, g)
	shared := "0123456789ab"
	s.feed("snapshot", "1", `{"reset":false,"pending":[`+strings.ReplaceAll(oneWithURLEntry, "a1", shared)+`],"actions":[`+
		actionJSON(shared, "oauth_login", "Log in", "https://gate.example.com/act/"+shared)+`]}`)
	waitPage(t, h, func(p map[string]any) bool { return actionCount(p) == 1 })
	svc.OpenAction(context.Background(), []byte(`{"id":"`+shared+`"}`))
	svc.Open(context.Background(), []byte(`{"id":"`+shared+`"}`))
	if got := openCalls(h); len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

const oneWithURLEntry = `{"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"git_push","facts":{"repo":"example-org/repo"},"tier":2,"rule":"r","url":"https://gate.example.com/p/a1","requested_at":"2026-10-28T11:59:00Z","expires_at":"2026-10-28T12:09:00Z"}`
