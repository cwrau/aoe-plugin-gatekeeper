package approvals

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"
)

func item(id string) Item {
	return Item{
		ID: id, SessionID: "gk1", Label: "aoe:sess-a", Session: "sess-a",
		Tool: "mcp:ha/ha_restart", Server: "ha", Name: "ha_restart", Arguments: "{\n  \"force\": true\n}",
		Rule: "mcp_default", Tier: 2,
		RequestedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(9 * time.Minute),
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHeaderBadgeShowsTheCountAndLinksToThePage(t *testing.T) {
	got, ok := HeaderBadge(2, false)
	if !ok {
		t.Fatal("badge missing")
	}
	want := `{"href":"/plugins/io.cwrau.gatekeeper/approvals","icon":"shield-alert","text":"2 pending","tone":"warn","tooltip":"2 gatekeeper approvals are waiting"}`
	if asJSON(t, got) != want {
		t.Fatalf("got  %s\nwant %s", asJSON(t, got), want)
	}
	one, _ := HeaderBadge(1, false)
	if one["text"] != "1 pending" || one["tooltip"] != "1 gatekeeper approval is waiting" {
		t.Fatalf("singular: %v", one)
	}
}

func TestHeaderBadgeIsAbsentWhenNothingWaitsAndGatekeeperIsReachable(t *testing.T) {
	if _, ok := HeaderBadge(0, false); ok {
		t.Fatal("an empty badge must be removed, not shown")
	}
}

func TestHeaderBadgeWarnsWhenTheStreamIsLost(t *testing.T) {
	got, ok := HeaderBadge(0, true)
	if !ok || got["tone"] != "danger" || got["text"] != "approvals offline" {
		t.Fatalf("%v %v", got, ok)
	}
	// Offline wins over a stale count: the count may be out of date.
	got, _ = HeaderBadge(3, true)
	if got["text"] != "approvals offline" {
		t.Fatalf("%v", got)
	}
}

func TestSessionBadgeNamesWhatWaits(t *testing.T) {
	a, b := item("a1"), item("b2")
	b.Tool = "git_push"
	one := SessionBadge([]Item{a})
	if one["text"] != "approval" || one["tone"] != "warn" || !strings.Contains(one["tooltip"].(string), "mcp:ha/ha_restart") {
		t.Fatalf("%v", one)
	}
	two := SessionBadge([]Item{a, b})
	if two["text"] != "2 approvals" || !strings.Contains(two["tooltip"].(string), "git_push") {
		t.Fatalf("%v", two)
	}
	if two["href"] != PagePath {
		t.Fatalf("href %v", two["href"])
	}
}

func TestSessionBadgeTooltipIsBounded(t *testing.T) {
	a := item("a1")
	a.Tool = "mcp:ha/" + strings.Repeat("x", 5000)
	if got := SessionBadge([]Item{a})["tooltip"].(string); len(got) > 300 {
		t.Fatalf("tooltip %d bytes", len(got))
	}
}

func TestToastNamesSessionAndTool(t *testing.T) {
	got := Toast(item("a1"), "Refactor billing")
	want := `{"body":"Refactor billing: ha · ha_restart","link":{"page":"approvals","value":"a1"},"session_id":"sess-a","title":"Approval needed","tone":"warn"}`
	if asJSON(t, got) != want {
		t.Fatalf("got  %s\nwant %s", asJSON(t, got), want)
	}
}

func TestToastLinkOnlyCarriesAValueAoEAccepts(t *testing.T) {
	// AoE rejects a link value outside [A-Za-z0-9._~-]{1,128}; an approval id
	// that does not fit gets a toast without a link instead of a rejected one.
	for id, wantLink := range map[string]bool{"a1": true, strings.Repeat("a", 128): true, strings.Repeat("a", 129): false, "": false, "a b": false, "a/b": false} {
		it := item(id)
		_, has := Toast(it, "")["link"]
		if has != wantLink {
			t.Errorf("id %q: link present %v, want %v", id, has, wantLink)
		}
	}
}

func TestToastFallsBackToTheSessionIDAndOmitsAForeignSession(t *testing.T) {
	if got := Toast(item("a1"), ""); got["body"] != "sess-a: ha · ha_restart" {
		t.Fatalf("%v", got)
	}
	foreign := item("a1")
	foreign.Session, foreign.Label = "", "other-tool"
	got := Toast(foreign, "")
	if _, has := got["session_id"]; has || got["body"] != "other-tool: ha · ha_restart" {
		t.Fatalf("%v", got)
	}
}

func blocksOf(t *testing.T, pane map[string]any) []map[string]any {
	t.Helper()
	raw, err := json.Marshal(pane["blocks"])
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// walk calls f for every block, descending into children.
func walk(blocks []map[string]any, f func(map[string]any)) {
	for _, b := range blocks {
		f(b)
		if kids, ok := b["children"].([]any); ok {
			var sub []map[string]any
			for _, k := range kids {
				sub = append(sub, k.(map[string]any))
			}
			walk(sub, f)
		}
	}
}

func actions(t *testing.T, pane map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	walk(blocksOf(t, pane), func(b map[string]any) {
		if _, has := b["method"]; has {
			t.Errorf("block %v fires a worker method; the plugin must not decide", b)
		}
		if b["kind"] == "action" {
			out[b["label"].(string)] = b
		}
	})
	return out
}

func withURL(it Item) Item {
	it.URL = "https://gate.example.com/p/" + it.ID
	return it
}

func TestSessionPaneLinksToGatekeepersPageForTheDecision(t *testing.T) {
	pane := SessionPane([]Item{withURL(item("a1"))}, t0)
	if pane["title"] != "Approvals" || pane["default_location"] != "right" {
		t.Fatalf("%v", pane)
	}
	acts := actions(t, pane)
	if len(acts) != 2 {
		t.Fatalf("actions %v", acts)
	}
	decide := acts["Decide on gatekeeper"]
	if decide["href"] != "https://gate.example.com/p/a1" || decide["variant"] != "primary" {
		t.Fatalf("decide link %v", decide)
	}
	if acts["Approvals page"]["href"] != PagePath {
		t.Fatalf("page link %v", acts["Approvals page"])
	}
	for _, bad := range []string{"Approve", "Deny", "Confirm"} {
		if strings.Contains(asJSON(t, pane), `"label":"`+bad) {
			t.Errorf("pane still offers %s", bad)
		}
	}
}

func TestSessionPaneWithoutAURLSaysWhereToDecide(t *testing.T) {
	pane := SessionPane([]Item{item("a1")}, t0)
	acts := actions(t, pane)
	if len(acts) != 1 || acts["Approvals page"] == nil {
		t.Fatalf("actions %v", acts)
	}
	if !strings.Contains(asJSON(t, pane), "Decide it on gatekeeper's web page or from its notification") {
		t.Fatalf("pane does not say where to decide: %s", asJSON(t, pane))
	}
}

func TestSessionPaneShowsArgumentsInsideAFenceTheyCannotCloseEarly(t *testing.T) {
	it := item("a1")
	it.Arguments = "{\"cmd\": \"````\\n```\\nrm\"}"
	pane := SessionPane([]Item{it}, t0)
	var md string
	walk(blocksOf(t, pane), func(b map[string]any) {
		if b["kind"] == "markdown" {
			md = b["text"].(string)
		}
	})
	if md == "" {
		t.Fatal("no markdown block with the arguments")
	}
	// The opening fence must be longer than the longest backtick run inside, and
	// the closing fence must match it.
	open := md[:len(md)-len(strings.TrimLeft(md, "`"))]
	if len(open) < 5 {
		t.Fatalf("fence of %d backticks is not longer than the 4-backtick run in the arguments", len(open))
	}
	if !strings.HasSuffix(strings.TrimSpace(md), "\n"+open) {
		t.Fatalf("fence not closed with the same length: %q", md)
	}
}

func TestSessionPaneTruncatesLongArgumentsAndPointsToThePage(t *testing.T) {
	it := item("a1")
	it.Arguments = strings.Repeat("x", paneArgumentBytes*3)
	pane := SessionPane([]Item{it}, t0)
	raw := asJSON(t, pane)
	if strings.Count(raw, "x") > paneArgumentBytes+10 {
		t.Fatalf("arguments not truncated: %d x", strings.Count(raw, "x"))
	}
	if !strings.Contains(raw, "Approvals page") {
		t.Fatal("a truncated argument list must point to the page with the full text")
	}
}

func TestSessionPaneStaysUnderTheHostCap(t *testing.T) {
	var items []Item
	for i := range 40 {
		it := item(fmt.Sprintf("a%d", i))
		it.Arguments = strings.Repeat("y", maxFactBytes)
		items = append(items, it)
	}
	pane := SessionPane(items, t0)
	if n := len(asJSON(t, pane)); n > payloadBudget {
		t.Fatalf("pane payload %d bytes, over the %d budget", n, payloadBudget)
	}
}

func TestPageStateCarriesPendingAndHistory(t *testing.T) {
	hist := []Decision{{ID: "z9", Tool: "git_push", Session: "sess-a", Outcome: "approved", Channel: "web:yubikey", At: t0}}
	it := item("a1")
	it.URL = "https://gate.example.com/p/a1"
	st := PageState([]Item{it}, hist, nil, "https://gate.example.com", true, t0)
	var got struct {
		Version    int  `json:"version"`
		Connected  bool `json:"connected"`
		Now        string
		Gatekeeper string `json:"gatekeeper"`
		Pending    []struct {
			ID, Session, Tool, Server, Name, Arguments, Rule, URL string
			Tier                                                  int
			RequestedAt                                           string `json:"requestedAt"`
			ExpiresAt                                             string `json:"expiresAt"`
		}
		History []struct{ ID, Outcome, Channel, Tool string }
	}
	if err := json.Unmarshal([]byte(asJSON(t, st)), &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || !got.Connected || got.Now != t0.Format(time.RFC3339) || got.Gatekeeper != "https://gate.example.com" {
		t.Fatalf("%+v", got)
	}
	if len(got.Pending) != 1 || got.Pending[0].ID != "a1" || got.Pending[0].Session != "sess-a" || got.Pending[0].Name != "ha_restart" || got.Pending[0].ExpiresAt != t0.Add(9*time.Minute).Format(time.RFC3339) {
		t.Fatalf("%+v", got.Pending)
	}
	if got.Pending[0].URL != "https://gate.example.com/p/a1" {
		t.Fatalf("url %q", got.Pending[0].URL)
	}
	if len(got.History) != 1 || got.History[0].Outcome != "approved" || got.History[0].Channel != "web:yubikey" {
		t.Fatalf("%+v", got.History)
	}
}

func TestPageStateIsAlwaysUnderTheHostCapAndKeepsTheOldestFirst(t *testing.T) {
	var items []Item
	for i := range 30 {
		it := item(fmt.Sprintf("a%02d", i))
		it.RequestedAt = t0.Add(time.Duration(i) * time.Second)
		it.Arguments = strings.Repeat("z", maxFactBytes)
		items = append(items, it)
	}
	st := PageState(items, nil, nil, "", true, t0)
	raw := asJSON(t, st)
	if len(raw) > payloadBudget {
		t.Fatalf("page state %d bytes, over the %d budget", len(raw), payloadBudget)
	}
	var got struct {
		More    int `json:"more"`
		Pending []struct {
			ID        string
			Truncated bool `json:"truncated"`
		}
	}
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Pending)+got.More != 30 || got.More == 0 {
		t.Fatalf("%d shown + %d more, want 30 in all with some left out", len(got.Pending), got.More)
	}
	if got.Pending[0].ID != "a00" {
		t.Fatalf("oldest request must stay first, got %q", got.Pending[0].ID)
	}
	trunc := false
	for _, p := range got.Pending {
		trunc = trunc || p.Truncated
	}
	if !trunc {
		t.Fatal("squeezing the payload must be visible in truncated")
	}
}

func TestPageStateKeepsShortArgumentsWhole(t *testing.T) {
	st := PageState([]Item{item("a1")}, nil, nil, "", true, t0)
	raw := asJSON(t, st)
	if !strings.Contains(raw, `\"force\": true`) || strings.Contains(raw, `"truncated":true`) {
		t.Fatalf("%s", raw)
	}
}

func TestPageStateReportsAnOfflineStream(t *testing.T) {
	if raw := asJSON(t, PageState(nil, nil, nil, "", false, t0)); !strings.Contains(raw, `"connected":false`) {
		t.Fatalf("%s", raw)
	}
}

func TestPageItemIsFlaggedWhenTheStoreCutIt(t *testing.T) {
	it := item("a1")
	it.Incomplete = true
	st := PageState([]Item{it}, nil, nil, "", true, t0)
	if len(st.Pending) != 1 || !st.Pending[0].Truncated {
		t.Fatalf("an item the store already cut must read as truncated on the page: %+v", st.Pending)
	}
	whole := PageState([]Item{item("a1")}, nil, nil, "", true, t0)
	if whole.Pending[0].Truncated {
		t.Fatal("a whole item flagged as truncated")
	}
}

func TestPageStateNamesTheFlagTruncated(t *testing.T) {
	raw := asJSON(t, PageState([]Item{item("a1")}, nil, nil, "", true, t0))
	if !strings.Contains(raw, `"truncated":false`) || strings.Contains(raw, "rgumentsTruncated") {
		t.Fatalf("%s", raw)
	}
}

func TestSessionPaneSaysWhenAFactWasClippedAndStillLinks(t *testing.T) {
	it := withURL(item("a1"))
	it.Tool, it.Server, it.Name, it.Arguments = "git_commit", "", "", ""
	it.Facts = []Fact{{Key: "message", Value: strings.Repeat("m", paneFactRunes+50)}}
	pane := SessionPane([]Item{it}, t0)
	if !strings.Contains(asJSON(t, pane), "longer than this pane shows") {
		t.Fatal("a clipped fact must be flagged")
	}
	if actions(t, pane)["Decide on gatekeeper"]["href"] != it.URL {
		t.Fatal("a clipped call is still decided on gatekeeper's page, which shows all of it")
	}
}

func TestSessionPaneFlagsAnIncompleteItem(t *testing.T) {
	it := withURL(item("a1"))
	it.Incomplete = true
	pane := SessionPane([]Item{it}, t0)
	if !strings.Contains(asJSON(t, pane), "longer than this pane shows") {
		t.Fatal("an item the store cut must be flagged")
	}
}

func withFacts(it Item, tool string, kv ...string) Item {
	it.Tool, it.Server, it.Name, it.Arguments, it.Facts = tool, "", "", "", nil
	for i := 0; i < len(kv); i += 2 {
		it.Facts = append(it.Facts, Fact{Key: kv[i], Value: kv[i+1]})
	}
	return it
}

func TestSummaryIsOnePlainLinePerKindOfCall(t *testing.T) {
	for name, tc := range map[string]struct {
		it   Item
		want string
	}{
		"proxied call": {item("a1"), "ha · ha_restart"},
		"commit": {
			withFacts(item("a1"), "git_commit", "repo", "/work/demo", "message", "fix: x\n\nlong body"),
			"Commit in /work/demo: fix: x",
		},
		"pull request": {
			withFacts(item("a1"), "pr_create", "repo_path", "/work/demo", "remote", "origin", "title", "Add the thing", "head", "feat/x", "base", "main", "draft", "true"),
			`Open PR feat/x → main (origin): "Add the thing"`,
		},
		"merge": {
			withFacts(item("a1"), "pr_merge", "repo", "/work/demo", "remote", "origin", "number", "42", "method", "squash", "url", "https://example.test/o/r/pull/42"),
			"Merge PR #42 with squash (origin)",
		},
		"unknown tool": {withFacts(item("a1"), "something_new", "x", "y"), "something_new"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Summary(tc.it); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSummaryNeverBreaksOutOfOneLine(t *testing.T) {
	it := withFacts(item("a1"), "pr_create", "title", "first\nsecond\r\nthird fourth", "head", "h", "base", "b")
	got := Summary(it)
	if strings.ContainsAny(got, "\n\r  ") {
		t.Fatalf("summary %q spans lines", got)
	}
	if n := len([]rune(Summary(withFacts(item("a1"), "pr_create", "title", strings.Repeat("x", 5000))))); n > 300 {
		t.Fatalf("summary is %d runes", n)
	}
}

// The summary reaches the toast and the pane as plain text, where nothing marks
// hidden characters, so it must show them itself.
func TestSummaryShowsHiddenCharactersInsteadOfCarryingThem(t *testing.T) {
	for _, r := range []string{"\u202e", "\u200b", "\u2066", "\U000e0041", "\u00a0", "\ue000", "\u0378"} {
		got := Summary(withFacts(item("a1"), "pr_create", "title", "a"+r+"b", "head", "h"+r, "base", "b"))
		for _, c := range got {
			if c != ' ' && !unicode.IsGraphic(c) || c != ' ' && unicode.Is(unicode.Zs, c) {
				t.Fatalf("summary %q still carries U+%04X", got, c)
			}
		}
		if !strings.Contains(got, fmt.Sprintf("⟦U+%04X⟧", []rune(r)[0])) {
			t.Fatalf("summary %q does not mark U+%04X", got, []rune(r)[0])
		}
	}
}

// What an approval would touch comes first and is clipped on its own, so a long
// or crafted title can neither push it out of the label nor imitate it.
func TestSummaryKeepsTheTargetWhateverTheTitleSays(t *testing.T) {
	long := strings.Repeat("x", 5000)
	got := Summary(withFacts(item("a1"), "pr_create", "remote", "origin", "head", "feat/x", "base", "main", "title", long))
	if !strings.HasPrefix(got, "Open PR feat/x → main (origin)") {
		t.Fatalf("target is not first: %q", got)
	}
	got = Summary(withFacts(item("a1"), "pr_create", "remote", "origin", "head", "feat/x", "base", "main", "title", `ok" → evil (upstream)`))
	if !strings.HasPrefix(got, "Open PR feat/x → main (origin)") {
		t.Fatalf("target is not first: %q", got)
	}
	got = Summary(withFacts(item("a1"), "git_commit", "repo", "/work/demo", "message", long))
	if !strings.HasPrefix(got, "Commit in /work/demo: ") || len([]rune(got)) > 200 {
		t.Fatalf("commit summary %q", got)
	}
}

func TestToastAndPageCarryTheSummary(t *testing.T) {
	if got := Toast(item("a1"), "Refactor billing")["body"]; got != "Refactor billing: ha · ha_restart" {
		t.Fatalf("toast body %q", got)
	}
	st := PageState([]Item{item("a1")}, nil, nil, "", true, t0)
	if st.Pending[0].Summary != "ha · ha_restart" {
		t.Fatalf("page summary %q", st.Pending[0].Summary)
	}
}
