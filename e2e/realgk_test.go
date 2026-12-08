//go:build realgk

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/testkv"
)

// policy is the scratch gatekeeper's policy v2 section for the fixture upstream.
const policy = `version: 2
default: deny
mcp_default: 2
rules:
  - name: fixture echo
    tier: 0
    match:
      tools:
        'mcp:fixture/echo': {}
  - name: fixture env probe
    tier: 2
    match:
      tools:
        'mcp:fixture/env_probe': {}
  - name: fixture danger
    tier: deny
    match:
      tools:
        'mcp:fixture/danger': {}
`

type addEntry struct {
	Name  string `json:"name"`
	Serve *struct {
		Prefix *bool `json:"prefix"`
	} `json:"serve"`
	// Anything else an entry carries would be rejected by AoE next to serve.
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Command string            `json:"command"`
	Env     map[string]string `json:"env"`
	Headers map[string]string `json:"headers"`
}

type rpcReply struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type rewriteReply struct {
	ID     string `json:"id"`
	Result *struct {
		Drop []string   `json:"drop"`
		Add  []addEntry `json:"add"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func buildFixture(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(dir, "bin", "fixture-mcp")
	cmd := exec.Command("go", "build", "-o", out, "./fixture-mcp")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, b)
	}
	return out
}

func rewriteParams(sessionID, cwd, fixture, secret string) map[string]any {
	return map[string]any{
		"session_id": sessionID,
		"agent":      "claude",
		"sandboxed":  true,
		"profile":    nil,
		"cwd":        cwd,
		"sandbox": map[string]any{
			"container_workdir": "/workspace/x",
			"mounts":            []any{map[string]any{"host": cwd, "container": "/workspace/x", "read_only": false}},
		},
		"servers": []any{map[string]any{
			"name":    "fixture",
			"type":    "stdio",
			"command": fixture,
			"env":     map[string]string{"FIXTURE_SECRET": secret},
		}},
	}
}

// checkRewrite parses a successful mcp.rewrite reply and checks its shape: the
// proxied server is dropped and re-added, and the core entry added, as
// plugin-served entries without a prefix that carry nothing else, so the reply
// holds no URL, credential or upstream definition.
func checkRewrite(t *testing.T, line, id, secret string) {
	t.Helper()
	if strings.Contains(line, secret) {
		t.Fatalf("FIXTURE_SECRET leaked into the mcp.rewrite reply (%d bytes)", len(line))
	}
	var r rewriteReply
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("decode reply: %v (%d bytes)", err, len(line))
	}
	if r.ID != id || r.Error != nil || r.Result == nil {
		msg := ""
		if r.Error != nil {
			msg = r.Error.Message
		}
		t.Fatalf("mcp.rewrite %s: want a result, got error %q", id, msg)
	}
	// Only the server the request carried is dropped; the core entry replaces
	// nothing and an absent name is never listed.
	if !slices.Equal(r.Result.Drop, []string{"fixture"}) {
		t.Errorf("drop %v, want only fixture", r.Result.Drop)
	}
	got := map[string]bool{}
	for _, a := range r.Result.Add {
		got[a.Name] = true
		if a.Serve == nil || a.Serve.Prefix == nil || *a.Serve.Prefix {
			t.Errorf("add[%s]: not a bare-name serve entry", a.Name)
		}
		if a.Type != "" || a.URL != "" || a.Command != "" || len(a.Env) != 0 || len(a.Headers) != 0 {
			t.Errorf("add[%s]: carries more than name and serve", a.Name)
		}
	}
	if len(got) != 2 || !got["fixture"] || !got["gatekeeper"] {
		t.Fatalf("add has %v, want fixture and gatekeeper", got)
	}
}

// storedToken reads the gatekeeper token the worker persisted for a session.
func storedToken(t *testing.T, kv *testkv.KV, sessionID string) string {
	t.Helper()
	var m map[string]struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(kv.Get("tokens"), &m); err != nil || m[sessionID].Token == "" {
		t.Fatalf("no stored token for the session (%d bytes of storage): %v", len(kv.Dump()), err)
	}
	return m[sessionID].Token
}

// host plays AoE's forwarding: it sends the worker the mcp.tools.* requests an
// agent's calls turn into, with host-allocated ids.
type host struct {
	w *worker
	n int
}

func (h *host) id() string {
	h.n++
	return fmt.Sprintf("h-%d", h.n)
}

func (h *host) reply(t *testing.T, line string) rpcReply {
	t.Helper()
	var r rpcReply
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("decode reply: %v (%d bytes)", err, len(line))
	}
	return r
}

// toolsList returns the tool names and schemas of one served server.
func (h *host) toolsList(t *testing.T, server, sessionID string) []toolInfo {
	t.Helper()
	r := h.reply(t, h.w.call(t, h.id(), "mcp.tools.list", map[string]any{"server": server, "session_id": sessionID}))
	if r.Error != nil {
		t.Fatalf("mcp.tools.list %s: error %q", server, r.Error.Message)
	}
	var list struct {
		Tools []toolInfo `json:"tools"`
	}
	if err := json.Unmarshal(r.Result, &list); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	return list.Tools
}

type toolInfo struct {
	Name        string `json:"name"`
	InputSchema struct {
		Type       string                    `json:"type"`
		Properties map[string]map[string]any `json:"properties"`
		Required   []string                  `json:"required"`
	} `json:"inputSchema"`
}

func toolNames(tools []toolInfo) string {
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func (h *host) callTool(t *testing.T, server, sessionID, name string, args map[string]any) toolResult {
	t.Helper()
	return h.finishCall(t, h.id(), h.startCall(t, h.id(), server, sessionID, name, args))
}

func (h *host) startCall(t *testing.T, id, server, sessionID, name string, args map[string]any) chan string {
	t.Helper()
	return h.w.start(t, id, "mcp.tools.call", map[string]any{"server": server, "session_id": sessionID, "name": name, "arguments": args})
}

func (h *host) finishCall(t *testing.T, id string, ch chan string) toolResult {
	t.Helper()
	r := h.reply(t, h.w.await(t, 60*time.Second, id, ch))
	if r.Error != nil {
		t.Fatalf("mcp.tools.call %s: error %q", id, r.Error.Message)
	}
	var res toolResult
	if err := json.Unmarshal(r.Result, &res); err != nil {
		t.Fatalf("mcp.tools.call %s: decode result: %v", id, err)
	}
	return res
}

type pendingView struct {
	ID        string            `json:"id"`
	SessionID string            `json:"session_id"`
	Tool      string            `json:"tool"`
	Facts     map[string]string `json:"facts"`
}

func pendingList(t *testing.T, adm adminClient) ([]pendingView, string) {
	t.Helper()
	code, body := adm.do(t, "GET", "/pending")
	if code != http.StatusOK {
		return nil, ""
	}
	var list []pendingView
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode /pending: %v", err)
	}
	return list, string(body)
}

// awaitPending polls GET /pending until an approval for tool shows up that is
// not in seen, and returns it with the raw response body.
func awaitPending(t *testing.T, adm adminClient, tool string, seen map[string]bool) (pendingView, string) {
	t.Helper()
	var found pendingView
	var raw string
	poll(t, "pending approval for "+tool, 15*time.Second, func() bool {
		list, body := pendingList(t, adm)
		for _, p := range list {
			if p.Tool == tool && !seen[p.ID] {
				found, raw = p, body
				seen[p.ID] = true
				return true
			}
		}
		return false
	})
	return found, raw
}

type sessionView struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// fixtureCount counts processes running the fixture binary (Linux /proc).
func fixtureCount(bin string) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe")); err == nil && exe == bin {
			n++
		}
	}
	return n
}

func listSessions(t *testing.T, adm adminClient) []sessionView {
	t.Helper()
	code, body := adm.do(t, "GET", "/sessions")
	if code != http.StatusOK {
		t.Fatalf("GET /sessions: %d", code)
	}
	var out []sessionView
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode /sessions: %v", err)
	}
	return out
}

func TestRealGatekeeper(t *testing.T) {
	workerBin := absEnv(t, "GK_E2E_WORKER")
	gkBin := absEnv(t, "GK_E2E_GATEKEEPER")

	gk := startGatekeeper(t, gkBin, policy)
	fixture := buildFixture(t, gk.dir)
	adm := gk.admin()
	secret := "fx-" + randHex(t, 24)
	secretSum := sha256.Sum256([]byte(secret))
	sessionID := randHex(t, 8)
	label := "aoe:" + sessionID

	kv := testkv.New()
	settings := map[string]any{
		"mcp_url":              gk.mcpURL,
		"admin_socket":         gk.socket,
		"profile":              "",
		"session_expiry_hours": 1,
		"rules":                []any{},
	}
	w := startWorker(t, workerBin, settings, kv)
	h := &host{w: w}

	// 0. A mount whose host path contains gatekeeper's state is refused by
	// gatekeeper's registration (the plugin's own path filter passes it), so the
	// whole hook fails closed and nothing is registered.
	bad := rewriteParams(sessionID, gk.work, fixture, secret)
	bad["sandbox"].(map[string]any)["mounts"] = append(bad["sandbox"].(map[string]any)["mounts"].([]any),
		map[string]any{"host": gk.dir, "container": "/workspace/state", "read_only": true})
	line := w.call(t, "h-bad", "mcp.rewrite", bad)
	var r0 rewriteReply
	if err := json.Unmarshal([]byte(line), &r0); err != nil || r0.Result != nil || r0.Error == nil || !strings.Contains(r0.Error.Message, "path_map[1].host") {
		t.Fatalf("mount containing gatekeeper state: want a path_map error reply (%d bytes)", len(line))
	}
	secretFree(t, "path_map error reply", line, map[string]string{"FIXTURE_SECRET": secret})
	t.Logf("forbidden-mount error text: %q", r0.Error.Message)
	if n := len(listSessions(t, adm)); n != 0 {
		t.Fatalf("refused registration left %d sessions", n)
	}

	// 1. mcp.rewrite registers the session and upstream, remembers the token and
	// answers with plugin-served replacements.
	gets := w.configGets()
	checkRewrite(t, w.call(t, "h-rw1", "mcp.rewrite", rewriteParams(sessionID, gk.work, fixture, secret)), "h-rw1", secret)
	if n := w.configGets() - gets; n != 5 {
		t.Errorf("config.get calls for one mcp.rewrite: %d, want 5", n)
	}
	token1 := storedToken(t, kv, sessionID)

	sessions := listSessions(t, adm)
	if len(sessions) != 1 || sessions[0].Label != label {
		t.Fatalf("after first rewrite: %d sessions, want exactly one labelled with the AoE session id", len(sessions))
	}
	gkSession1 := sessions[0].ID
	if e := sessions[0].ExpiresAt; e == nil || time.Until(*e) < 59*time.Minute || time.Until(*e) > 61*time.Minute {
		t.Errorf("session expiry %v, want about 1h from now (session_expiry_hours=1)", e)
	}
	code, body := adm.do(t, "GET", "/sessions/"+gkSession1+"/upstreams")
	if code != http.StatusOK || !strings.Contains(string(body), `"fixture"`) || !strings.Contains(string(body), `"stdio"`) {
		t.Fatalf("upstreams of the new session: status %d, body %d bytes", code, len(body))
	}
	secretFree(t, "admin upstream list", string(body), map[string]string{"FIXTURE_SECRET": secret})

	c := newMCPClient()
	fx := gk.mcpURL + "/mcp/fixture"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// 2. gatekeeper itself still authenticates every request.
	if code, _, _ := c.post(ctx, fx, "", "tools/list", map[string]any{}); code != http.StatusUnauthorized {
		t.Errorf("no Authorization: status %d, want 401", code)
	}
	if code, _, _ := c.post(ctx, fx, "Bearer "+randHex(t, 32), "tools/list", map[string]any{}); code != http.StatusUnauthorized {
		t.Errorf("wrong token: status %d, want 401", code)
	}

	// 3. tools/list through the worker passes the upstream's tools and schemas
	// through, minus the tool an unconditional deny rule hides. The worker sends
	// no initialize first; gatekeeper's endpoint is stateless.
	tools := h.toolsList(t, "fixture", sessionID)
	if got := toolNames(tools); got != "echo,env_probe" {
		t.Errorf("tools/list names %q, want echo,env_probe (danger hidden by its deny rule)", got)
	}
	for _, tl := range tools {
		if tl.Name == "echo" {
			s := tl.InputSchema
			if s.Type != "object" || s.Properties["text"]["type"] != "string" || !slices.Equal(s.Required, []string{"text"}) {
				t.Errorf("echo input schema not passed through: %+v", s)
			}
		}
	}
	// The core gatekeeper server serves the git tools with the same session.
	if got := toolNames(h.toolsList(t, "gatekeeper", sessionID)); !strings.Contains(got, "git_commit") {
		t.Errorf("core tools/list names %q lack git_commit", got)
	}

	// 4. Tier 0 runs at once; a deny rule refuses the (hidden) tool.
	if r := h.callTool(t, "fixture", sessionID, "echo", map[string]any{"text": "hello-e2e"}); r.IsError || r.text() != "hello-e2e" {
		t.Errorf("echo: isError %v, text %q", r.IsError, r.text())
	}
	if r := h.callTool(t, "fixture", sessionID, "danger", map[string]any{}); !r.IsError || !strings.Contains(r.text(), "denied by policy") {
		t.Errorf("danger: isError %v, text %q, want a policy denial", r.IsError, r.text())
	} else {
		t.Logf("deny-rule error text: %q", r.text())
	}
	poll(t, "exactly one fixture process for the session", 15*time.Second, func() bool { return fixtureCount(fixture) == 1 })

	// A request for a session or server the worker cannot serve is an error
	// reply, never a call to gatekeeper under another session's token.
	for name, params := range map[string]map[string]any{
		"unknown session": {"server": "fixture", "session_id": randHex(t, 8)},
		"invalid server":  {"server": "../x", "session_id": sessionID},
		"unknown server":  {"server": "nope", "session_id": sessionID},
	} {
		r := h.reply(t, w.call(t, h.id(), "mcp.tools.list", params))
		if r.Error == nil {
			t.Errorf("%s: want an error reply, got a result", name)
		}
	}

	// 5. Tier 2 blocks until approved through the admin API.
	seen := map[string]bool{}
	probeArgs := map[string]any{}
	probeID := h.id()
	probe := h.startCall(t, probeID, "fixture", sessionID, "env_probe", probeArgs)
	p, raw := awaitPending(t, adm, "mcp:fixture/env_probe", seen)
	select {
	case line := <-probe:
		t.Fatalf("tier 2 call returned before approval (%d bytes)", len(line))
	default:
	}
	if p.SessionID != gkSession1 || p.Facts["server"] != "fixture" || p.Facts["tool"] != "env_probe" {
		t.Errorf("pending view: session match %v, facts server %q tool %q", p.SessionID == gkSession1, p.Facts["server"], p.Facts["tool"])
	}
	secretFree(t, "pending view", raw, map[string]string{"FIXTURE_SECRET": secret, "token": token1})
	if code, _ := adm.do(t, "POST", "/pending/"+p.ID+"/approve"); code != http.StatusOK {
		t.Fatalf("approve: status %d", code)
	}
	res := h.finishCall(t, probeID, probe)
	want := "FIXTURE_SECRET set=true sha256=" + hex.EncodeToString(secretSum[:])
	if res.IsError || res.text() != want {
		t.Errorf("approved env_probe: isError %v, wanted the secret to be set in the upstream's env with the right value", res.IsError)
	}

	// A second tier 2 call is denied and the agent sees the denial.
	probeID = h.id()
	probe = h.startCall(t, probeID, "fixture", sessionID, "env_probe", probeArgs)
	p, _ = awaitPending(t, adm, "mcp:fixture/env_probe", seen)
	if code, _ := adm.do(t, "POST", "/pending/"+p.ID+"/deny"); code != http.StatusOK {
		t.Fatalf("deny: status %d", code)
	}
	if res := h.finishCall(t, probeID, probe); !res.IsError || !strings.Contains(res.text(), "approval denied") {
		t.Errorf("denied env_probe: isError %v, text %q, want an 'approval denied' tool error", res.IsError, res.text())
	} else {
		t.Logf("approval-denied error text: %q", res.text())
	}

	// A call the agent abandons while it waits for approval is cancelled: the
	// worker answers the request with an error at once and the approval that
	// was waiting does not stay pending.
	cancelID := h.id()
	pending := h.startCall(t, cancelID, "fixture", sessionID, "env_probe", probeArgs)
	p, _ = awaitPending(t, adm, "mcp:fixture/env_probe", seen)
	w.notify(t, "mcp.cancel", map[string]any{"server": "fixture", "session_id": sessionID, "request_id": cancelID})
	if r := h.reply(t, w.await(t, 15*time.Second, cancelID, pending)); r.Error == nil {
		t.Errorf("cancelled call: want an error reply, got a result")
	}
	poll(t, "the approval of the cancelled call to be withdrawn", 15*time.Second, func() bool {
		list, _ := pendingList(t, adm)
		return !slices.ContainsFunc(list, func(v pendingView) bool { return v.ID == p.ID })
	})

	// 6. Rotation: a second launch of the same AoE session gets a new gatekeeper
	// token, stores it and revokes the old gatekeeper session.
	checkRewrite(t, w.call(t, "h-rw2", "mcp.rewrite", rewriteParams(sessionID, gk.work, fixture, secret)), "h-rw2", secret)
	token2 := storedToken(t, kv, sessionID)
	if token2 == token1 {
		t.Fatal("second mcp.rewrite kept the same token")
	}
	if code, _, _ := c.post(ctx, fx, "Bearer "+token1, "tools/list", map[string]any{}); code != http.StatusUnauthorized {
		t.Errorf("old token after rotation: status %d, want 401", code)
	}
	if r := h.callTool(t, "fixture", sessionID, "echo", map[string]any{"text": "after-rotation"}); r.IsError || r.text() != "after-rotation" {
		t.Errorf("echo with the rotated token: isError %v, text %q", r.IsError, r.text())
	}
	sessions = listSessions(t, adm)
	if len(sessions) != 1 || sessions[0].Label != label || sessions[0].ID == gkSession1 {
		t.Errorf("after rotation: %d sessions (want exactly one, labelled, new id)", len(sessions))
	}
	// The revoked session's fixture process is stopped; only the new one runs.
	poll(t, "old session's fixture process to be stopped after rotation", 15*time.Second, func() bool { return fixtureCount(fixture) == 1 })

	// A restarted worker, as after a daemon restart, still serves the running
	// session: the token comes back from the host storage.
	w2 := startWorker(t, workerBin, settings, kv)
	h2 := &host{w: w2}
	if got := toolNames(h2.toolsList(t, "fixture", sessionID)); got != "echo,env_probe" {
		t.Errorf("tools/list through a restarted worker: %q", got)
	}
	if r := h2.callTool(t, "fixture", sessionID, "echo", map[string]any{"text": "after-restart"}); r.IsError || r.text() != "after-restart" {
		t.Errorf("echo through a restarted worker: isError %v, text %q", r.IsError, r.text())
	}

	// 7. Fail closed: with gatekeeper stopped, mcp.rewrite is a JSON-RPC error,
	// and so is a proxied call.
	gk.stop(t)
	poll(t, "fixture process to be gone after gatekeeper stopped", 15*time.Second, func() bool { return fixtureCount(fixture) == 0 })
	line = w.call(t, "h-down", "mcp.rewrite", rewriteParams(sessionID, gk.work, fixture, secret))
	var r rewriteReply
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("decode failure reply: %v", err)
	}
	var probe2 map[string]json.RawMessage
	_ = json.Unmarshal([]byte(line), &probe2)
	if _, hasResult := probe2["result"]; hasResult || r.Error == nil || r.Error.Message == "" || r.ID != "h-down" {
		t.Fatalf("gatekeeper down: want an error reply without result (%d bytes)", len(line))
	}
	secretFree(t, "failure reply", line, map[string]string{"FIXTURE_SECRET": secret, "token1": token1, "token2": token2})
	t.Logf("fail-closed error text: %q", r.Error.Message)
	downCall := h.reply(t, w.call(t, h.id(), "mcp.tools.call", map[string]any{"server": "fixture", "session_id": sessionID, "name": "echo", "arguments": map[string]any{"text": "x"}}))
	if downCall.Error == nil {
		t.Errorf("tools/call with gatekeeper down: want an error reply")
	}

	// 8. Secrets hygiene across every output and the audit log.
	audit, err := os.ReadFile(gk.audit)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(audit), "mcp:fixture/echo") || !strings.Contains(string(audit), "mcp:fixture/env_probe") {
		t.Errorf("audit log (%d bytes) lacks the proxied calls", len(audit))
	}
	all := map[string]string{"FIXTURE_SECRET": secret, "token1": token1, "token2": token2}
	secretFree(t, "audit log", string(audit), all)
	secretFree(t, "gatekeeper output", gk.out.String(), all)
	secretFree(t, "worker stderr", w.stderr.String(), all)
	secretFree(t, "restarted worker stderr", w2.stderr.String(), all)
	// Worker stdout carries the storage writes whose job is to hand the tokens
	// to the host; it must never carry the upstream secret.
	secretFree(t, "worker stdout", w.stdout.String(), map[string]string{"FIXTURE_SECRET": secret})
	secretFree(t, "restarted worker stdout", w2.stdout.String(), map[string]string{"FIXTURE_SECRET": secret})
	t.Logf("MCP response content types seen: %v", c.contentTypes)
}
