//go:build realgk

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/testkv"
)

func pagePayload(c uiCall) map[string]any {
	if c.Method != "ui.state.set" || c.Params["slot"] != "page" {
		return nil
	}
	p, _ := c.Params["payload"].(map[string]any)
	return p
}

func pageWith(ok func(map[string]any) bool) func(uiCall) bool {
	return func(c uiCall) bool { p := pagePayload(c); return p != nil && ok(p) }
}

func pendingOf(p map[string]any) []map[string]any {
	var out []map[string]any
	list, _ := p["pending"].([]any)
	for _, x := range list {
		out = append(out, x.(map[string]any))
	}
	return out
}

func historyOf(p map[string]any) []map[string]any {
	var out []map[string]any
	list, _ := p["history"].([]any)
	for _, x := range list {
		out = append(out, x.(map[string]any))
	}
	return out
}

// headerText is the header chip's text of a ui.state.set to the header slot.
func headerIs(text string) func(uiCall) bool {
	return func(c uiCall) bool {
		if c.Method != "ui.state.set" || c.Params["slot"] != "header-start" {
			return false
		}
		p, _ := c.Params["payload"].(map[string]any)
		return p["text"] == text
	}
}

func headerGone(c uiCall) bool {
	return c.Method == "ui.state.remove" && c.Params["slot"] == "header-start"
}

// TestApprovalsThroughAoE follows a real gatekeeper's approvals in the
// dashboard: a tier 2 call waits and shows up in every surface, the worker
// ignores decisions sent its way, and approving, denying and canceling happen
// elsewhere and clear the surfaces.
func TestApprovalsThroughAoE(t *testing.T) {
	workerBin := absEnv(t, "GK_E2E_WORKER")
	gkBin := absEnv(t, "GK_E2E_GATEKEEPER")

	gk := startGatekeeper(t, gkBin, policy)
	fixture := buildFixture(t, gk.dir)
	secret := "fx-" + randHex(t, 24)
	secretSum := sha256.Sum256([]byte(secret))
	sessionID := randHex(t, 8)

	kv := testkv.New()
	w := startWorker(t, workerBin, map[string]any{
		"mcp_url":              gk.mcpURL,
		"admin_socket":         gk.socket,
		"profile":              "",
		"session_expiry_hours": 1,
		"rules":                []any{},
	}, kv)
	w.sessions = fmt.Sprintf(`{"sessions":[{"id":%q,"title":"Refactor billing"}]}`, sessionID)
	h := &host{w: w}

	checkRewrite(t, w.call(t, "h-rw", "mcp.rewrite", rewriteParams(sessionID, gk.work, fixture, secret)), "h-rw", secret)

	// The worker follows the stream from the start: the page reports gatekeeper
	// as connected with nothing waiting, and no header chip is raised.
	w.awaitUI(t, "a connected, empty page state", pageWith(func(p map[string]any) bool {
		return p["connected"] == true && len(pendingOf(p)) == 0
	}))

	waitFor := func(id string, args map[string]any, what string) (approvalID string, call chan string) {
		t.Helper()
		m := w.mark()
		call = h.startCall(t, id, "fixture", sessionID, "env_probe", args)
		c := w.awaitUIFrom(t, m, what, pageWith(func(p map[string]any) bool { return len(pendingOf(p)) == 1 }))
		return pendingOf(pagePayload(c))[0]["id"].(string), call
	}

	// 1. A waiting call shows up everywhere.
	m := w.mark()
	approvalID, call := waitFor("h-a", map[string]any{}, "the first waiting call in the page state")
	w.awaitUIFrom(t, m, "the header chip", headerIs("1 pending"))
	pane := w.awaitUIFrom(t, m, "the session pane", func(c uiCall) bool {
		return c.Method == "ui.state.set" && c.Params["slot"] == "pane" && c.Params["session_id"] == sessionID
	})
	if raw, _ := json.Marshal(pane.Params["payload"]); strings.Contains(string(raw), `"method"`) || strings.Contains(string(raw), "Approve") {
		t.Errorf("pane offers a decision: %s", raw)
	}
	w.awaitUIFrom(t, m, "the session badge", func(c uiCall) bool {
		return c.Method == "ui.state.set" && c.Params["slot"] == "row-badge" && c.Params["session_id"] == sessionID
	})
	toast := w.awaitUIFrom(t, m, "the toast", func(c uiCall) bool { return c.Method == "ui.notify" })
	if toast.Params["body"] != "Refactor billing: fixture · env_probe" || toast.Params["session_id"] != sessionID {
		t.Errorf("toast %v", toast.Params)
	}
	// Clicking the toast opens the Approvals page on this approval.
	if link, _ := toast.Params["link"].(map[string]any); link["page"] != "approvals" || link["value"] != approvalID {
		t.Errorf("toast link %v, want the approvals page on approval %s", toast.Params["link"], approvalID)
	}
	first := pendingOf(pagePayload(w.awaitUIFrom(t, m, "the pending entry", pageWith(func(p map[string]any) bool { return len(pendingOf(p)) == 1 }))))[0]
	if first["tool"] != "mcp:fixture/env_probe" || first["session"] != sessionID || first["rule"] == "" {
		t.Errorf("pending entry %v", first)
	}
	if code, body := gk.admin().do(t, "GET", "/pending"); code == 200 {
		var listed []struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		}
		_ = json.Unmarshal(body, &listed)
		for _, e := range listed {
			if e.ID == approvalID && first["url"] != e.URL {
				t.Errorf("page url %q, gatekeeper's entry %q", first["url"], e.URL)
			}
		}
	}

	// 2. The worker carries out no decision sent its way.
	for _, method := range []string{"approval.arm", "approval.approve", "approval.deny"} {
		w.notify(t, method, map[string]any{"id": approvalID, "session_id": sessionID, "confirmed": true})
	}
	if r := h.reply(t, w.call(t, "h-list", "mcp.servers.list", map[string]any{})); r.Error != nil {
		t.Fatalf("mcp.servers.list: %v", r.Error)
	}
	if code, body := gk.admin().do(t, "GET", "/pending"); code != 200 || !strings.Contains(string(body), approvalID) {
		t.Fatalf("a decision sent to the worker reached gatekeeper: status %d, pending list %d bytes", code, len(body))
	}

	// 3. Approved on gatekeeper's page, the call runs with the secret.
	m = w.mark()
	gk.decide(t, approvalID, true)
	res := h.finishCall(t, "h-a", call)
	if want := "FIXTURE_SECRET set=true sha256=" + hex.EncodeToString(secretSum[:]); res.IsError || res.text() != want {
		t.Errorf("approved call: isError %v", res.IsError)
	}
	done := w.awaitUIFrom(t, m, "the decision in the history", pageWith(func(p map[string]any) bool {
		return len(pendingOf(p)) == 0 && len(historyOf(p)) == 1
	}))
	if d := historyOf(pagePayload(done))[0]; d["outcome"] != "approved" || d["channel"] != "approval-page" {
		t.Errorf("history entry %v", d)
	}
	w.awaitUIFrom(t, m, "the header chip to go", headerGone)

	// 4. Denied on gatekeeper's page: the agent sees the denial.
	denyID, denyCall := waitFor("h-b", map[string]any{}, "the second waiting call")
	m = w.mark()
	gk.decide(t, denyID, false)
	if res := h.finishCall(t, "h-b", denyCall); !res.IsError || !strings.Contains(res.text(), "approval denied") {
		t.Errorf("denied call: isError %v text %q", res.IsError, res.text())
	}
	w.awaitUIFrom(t, m, "the denial in the history", pageWith(func(p map[string]any) bool {
		hist := historyOf(p)
		return len(pendingOf(p)) == 0 && len(hist) == 2 && hist[0]["outcome"] == "denied"
	}))

	// 5. A call the agent abandons clears itself.
	_, cancelCall := waitFor("h-c", map[string]any{}, "the third waiting call")
	m = w.mark()
	w.notify(t, "mcp.cancel", map[string]any{"server": "fixture", "session_id": sessionID, "request_id": "h-c"})
	_ = h.reply(t, w.await(t, 30e9, "h-c", cancelCall))
	w.awaitUIFrom(t, m, "the canceled call to leave the page", pageWith(func(p map[string]any) bool {
		hist := historyOf(p)
		return len(pendingOf(p)) == 0 && len(hist) == 3 && hist[0]["outcome"] == "canceled"
	}))

	// 6. gatekeeper's audit names who decided; nothing secret reached the UI.
	audit, err := os.ReadFile(gk.audit)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(audit), `"channel":"approval-page"`); n < 2 {
		t.Errorf("audit shows the approval-page channel %d times, want the approve and the deny", n)
	}
	if strings.Contains(string(audit), `"channel":"ext:`) {
		t.Error("audit shows a decision made through the admin socket")
	}
	var seen []string
	for _, c := range w.uiSeen {
		b, _ := json.Marshal(c)
		seen = append(seen, string(b))
	}
	secretFree(t, "everything pushed to the dashboard", strings.Join(seen, "\n"), map[string]string{"FIXTURE_SECRET": secret})
}

// TestRealGatekeeperHookIsAgentAgnostic runs the launch hook for a sandboxed
// session of several agents, pi (through pi-acp) among them, against a real
// gatekeeper: each gets its own registered session and the same kind of reply.
func TestRealGatekeeperHookIsAgentAgnostic(t *testing.T) {
	workerBin := absEnv(t, "GK_E2E_WORKER")
	gkBin := absEnv(t, "GK_E2E_GATEKEEPER")
	gk := startGatekeeper(t, gkBin, policy)
	fixture := buildFixture(t, gk.dir)
	secret := "fx-" + randHex(t, 24)
	w := startWorker(t, workerBin, map[string]any{
		"mcp_url": gk.mcpURL, "admin_socket": gk.socket, "profile": "", "session_expiry_hours": 1, "rules": []any{},
	}, testkv.New())

	wantLabels := map[string]bool{}
	for i, agent := range []string{"claude-code", "pi", "codex", "omp"} {
		id := randHex(t, 8)
		params := rewriteParams(id, gk.work, fixture, secret)
		params["agent"] = agent
		checkRewrite(t, w.call(t, fmt.Sprintf("h-%d", i), "mcp.rewrite", params), fmt.Sprintf("h-%d", i), secret)
		wantLabels["aoe:"+id] = true
	}
	got := map[string]bool{}
	for _, s := range listSessions(t, gk.admin()) {
		got[s.Label] = true
	}
	for label := range wantLabels {
		if !got[label] {
			t.Errorf("no gatekeeper session %q: the hook did not register a session for every agent", label)
		}
	}
}
