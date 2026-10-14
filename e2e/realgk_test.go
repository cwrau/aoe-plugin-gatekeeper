//go:build realgk

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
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
	Name    string            `json:"name"`
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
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

// decodeRewrite parses a successful mcp.rewrite reply and checks its shape;
// it returns the bearer token.
func decodeRewrite(t *testing.T, line, id, gateway, secret string) string {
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
	if !slices.Contains(r.Result.Drop, "fixture") {
		t.Errorf("drop %v does not contain fixture", r.Result.Drop)
	}
	byName := map[string]addEntry{}
	for _, a := range r.Result.Add {
		byName[a.Name] = a
	}
	want := map[string]string{"fixture": gateway + "/mcp/fixture", "gatekeeper": gateway + "/mcp"}
	if len(byName) != len(want) {
		names := make([]string, 0, len(byName))
		for n := range byName {
			names = append(names, n)
		}
		t.Fatalf("add has %v, want fixture and gatekeeper", names)
	}
	var token string
	for name, url := range want {
		a, ok := byName[name]
		if !ok || a.URL != url || a.Type != "http" {
			t.Fatalf("add[%s]: url %q type %q, want %q http", name, a.URL, a.Type, url)
		}
		if len(a.Headers) != 1 {
			t.Errorf("add[%s]: %d headers, want only Authorization", name, len(a.Headers))
		}
		auth, ok := a.Headers["Authorization"]
		tok, isBearer := strings.CutPrefix(auth, "Bearer ")
		if !ok || !isBearer || tok == "" {
			t.Fatalf("add[%s]: Authorization header is not 'Bearer <token>'", name)
		}
		if token != "" && tok != token {
			t.Fatalf("add entries carry different tokens")
		}
		token = tok
	}
	return token
}

func callTool(t *testing.T, c *mcpClient, url, token, name string, args map[string]any) toolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	code, resp, err := c.post(ctx, url, "Bearer "+token, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil || code != http.StatusOK || resp == nil {
		t.Fatalf("tools/call %s: status %d, err %v", name, code, err)
	}
	if resp.Error != nil {
		t.Fatalf("tools/call %s: JSON-RPC error %d %q", name, resp.Error.Code, resp.Error.Message)
	}
	var r toolResult
	if err := json.Unmarshal(resp.Result, &r); err != nil {
		t.Fatalf("tools/call %s: decode result: %v", name, err)
	}
	return r
}

type pendingView struct {
	ID        string            `json:"id"`
	SessionID string            `json:"session_id"`
	Tool      string            `json:"tool"`
	Facts     map[string]string `json:"facts"`
}

// awaitPending polls GET /pending until an approval for tool shows up that is
// not in seen, and returns it with the raw response body.
func awaitPending(t *testing.T, adm adminClient, tool string, seen map[string]bool) (pendingView, string) {
	t.Helper()
	var found pendingView
	var raw string
	poll(t, "pending approval for "+tool, 15*time.Second, func() bool {
		code, body := adm.do(t, "GET", "/pending")
		if code != http.StatusOK {
			return false
		}
		var list []pendingView
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatalf("decode /pending: %v", err)
		}
		for _, p := range list {
			if p.Tool == tool && !seen[p.ID] {
				found, raw = p, string(body)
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

	w := startWorker(t, workerBin, map[string]any{
		"gateway_url":          gk.mcpURL,
		"admin_socket":         gk.socket,
		"profile":              "",
		"session_expiry_hours": 1,
		"rules":                []any{},
	})

	// 0. A mount whose host path contains gatekeeper's state is refused by
	// gatekeeper's registration (the plugin's own path filter passes it), so the
	// whole hook fails closed and nothing is registered.
	bad := rewriteParams(sessionID, gk.work, fixture, secret)
	bad["sandbox"].(map[string]any)["mounts"] = append(bad["sandbox"].(map[string]any)["mounts"].([]any),
		map[string]any{"host": gk.dir, "container": "/workspace/state", "read_only": true})
	line := w.call(t, "h-0", "mcp.rewrite", bad)
	var r0 rewriteReply
	if err := json.Unmarshal([]byte(line), &r0); err != nil || r0.Result != nil || r0.Error == nil || !strings.Contains(r0.Error.Message, "path_map[1].host") {
		t.Fatalf("mount containing gatekeeper state: want a path_map error reply (%d bytes)", len(line))
	}
	secretFree(t, "path_map error reply", line, map[string]string{"FIXTURE_SECRET": secret})
	t.Logf("forbidden-mount error text: %q", r0.Error.Message)
	if n := len(listSessions(t, adm)); n != 0 {
		t.Fatalf("refused registration left %d sessions", n)
	}

	// 1. mcp.rewrite registers the session and upstream and rewrites the servers.
	gets := w.configGets()
	token1 := decodeRewrite(t, w.call(t, "h-1", "mcp.rewrite", rewriteParams(sessionID, gk.work, fixture, secret)), "h-1", gk.mcpURL, secret)
	if n := w.configGets() - gets; n != 5 {
		t.Errorf("config.get calls for one mcp.rewrite: %d, want 5", n)
	}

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

	// 2. Authentication: no token and a wrong token are 401.
	if code, _, _ := c.post(ctx, fx, "", "tools/list", map[string]any{}); code != http.StatusUnauthorized {
		t.Errorf("no Authorization: status %d, want 401", code)
	}
	if code, _, _ := c.post(ctx, fx, "Bearer "+randHex(t, 32), "tools/list", map[string]any{}); code != http.StatusUnauthorized {
		t.Errorf("wrong token: status %d, want 401", code)
	}

	// 3. initialize and tools/list pass the upstream's tools and schemas through,
	// minus the tool an unconditional deny rule hides.
	code, resp, err := c.post(ctx, fx, "Bearer "+token1, "initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "e2e", "version": "0"},
	})
	if err != nil || code != http.StatusOK || resp == nil || resp.Error != nil {
		t.Fatalf("initialize: status %d, err %v", code, err)
	}
	var init struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
	}
	if err := json.Unmarshal(resp.Result, &init); err != nil || init.ProtocolVersion == "" || init.Capabilities["tools"] == nil {
		t.Fatalf("initialize result: version %q, tools capability %v, err %v", init.ProtocolVersion, init.Capabilities["tools"], err)
	}

	code, resp, err = c.post(ctx, fx, "Bearer "+token1, "tools/list", map[string]any{})
	if err != nil || code != http.StatusOK || resp == nil || resp.Error != nil {
		t.Fatalf("tools/list: status %d, err %v", code, err)
	}
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				Type       string                    `json:"type"`
				Properties map[string]map[string]any `json:"properties"`
				Required   []string                  `json:"required"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &list); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
		if tl.Name == "echo" {
			s := tl.InputSchema
			if s.Type != "object" || s.Properties["text"]["type"] != "string" || !slices.Equal(s.Required, []string{"text"}) {
				t.Errorf("echo input schema not passed through: %+v", s)
			}
		}
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "echo,env_probe" {
		t.Errorf("tools/list names %v, want echo,env_probe (danger hidden by its deny rule)", names)
	}

	// The core gatekeeper entry serves the git tools with the same token.
	code, resp, err = c.post(ctx, gk.mcpURL+"/mcp", "Bearer "+token1, "tools/list", map[string]any{})
	if err != nil || code != http.StatusOK || resp == nil || !strings.Contains(string(resp.Result), `"git_commit"`) {
		t.Errorf("core /mcp tools/list: status %d, err %v", code, err)
	}

	// 4. Tier 0 runs at once; a deny rule refuses the (hidden) tool.
	if r := callTool(t, c, fx, token1, "echo", map[string]any{"text": "hello-e2e"}); r.IsError || r.text() != "hello-e2e" {
		t.Errorf("echo: isError %v, text %q", r.IsError, r.text())
	}
	if r := callTool(t, c, fx, token1, "danger", map[string]any{}); !r.IsError || !strings.Contains(r.text(), "denied by policy") {
		t.Errorf("danger: isError %v, text %q, want a policy denial", r.IsError, r.text())
	} else {
		t.Logf("deny-rule error text: %q", r.text())
	}
	poll(t, "exactly one fixture process for the session", 15*time.Second, func() bool { return fixtureCount(fixture) == 1 })

	// Accept header handling of the stateless streamable HTTP endpoint.
	for _, accept := range []string{"application/json", ""} {
		req, _ := http.NewRequestWithContext(ctx, "POST", fx, strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token1)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("accept probe: %v", err)
		}
		_ = resp.Body.Close()
		t.Logf("POST with Accept %q: status %d, content type %q", accept, resp.StatusCode, resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("POST with Accept %q: status %d, want 400 (the SDK requires both application/json and text/event-stream)", accept, resp.StatusCode)
		}
	}

	// 5. Tier 2 blocks until approved through the admin API.
	seen := map[string]bool{}
	type outcome struct {
		r   toolResult
		err string
	}
	runProbe := func() chan outcome {
		ch := make(chan outcome, 1)
		go func() {
			cctx, ccancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer ccancel()
			code, resp, err := c.post(cctx, fx, "Bearer "+token1, "tools/call", map[string]any{"name": "env_probe", "arguments": map[string]any{}})
			switch {
			case err != nil || code != http.StatusOK || resp == nil:
				ch <- outcome{err: "transport failure"}
			case resp.Error != nil:
				ch <- outcome{err: "JSON-RPC error: " + resp.Error.Message}
			default:
				var r toolResult
				if json.Unmarshal(resp.Result, &r) != nil {
					ch <- outcome{err: "undecodable result"}
					return
				}
				ch <- outcome{r: r}
			}
		}()
		return ch
	}

	probe := runProbe()
	p, raw := awaitPending(t, adm, "mcp:fixture/env_probe", seen)
	select {
	case o := <-probe:
		t.Fatalf("tier 2 call returned before approval: %+v", o)
	default:
	}
	if p.SessionID != gkSession1 || p.Facts["server"] != "fixture" || p.Facts["tool"] != "env_probe" {
		t.Errorf("pending view: session match %v, facts server %q tool %q", p.SessionID == gkSession1, p.Facts["server"], p.Facts["tool"])
	}
	secretFree(t, "pending view", raw, map[string]string{"FIXTURE_SECRET": secret, "token": token1})
	if code, _ := adm.do(t, "POST", "/pending/"+p.ID+"/approve"); code != http.StatusOK {
		t.Fatalf("approve: status %d", code)
	}
	select {
	case o := <-probe:
		want := "FIXTURE_SECRET set=true sha256=" + hex.EncodeToString(secretSum[:])
		if o.err != "" || o.r.IsError || o.r.text() != want {
			t.Errorf("approved env_probe: err %q, isError %v, wanted the secret to be set in the upstream's env with the right value", o.err, o.r.IsError)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("approved env_probe did not return within 30s")
	}

	// A second tier 2 call is denied and the agent sees the denial.
	probe = runProbe()
	p, _ = awaitPending(t, adm, "mcp:fixture/env_probe", seen)
	if code, _ := adm.do(t, "POST", "/pending/"+p.ID+"/deny"); code != http.StatusOK {
		t.Fatalf("deny: status %d", code)
	}
	select {
	case o := <-probe:
		if o.err != "" || !o.r.IsError || !strings.Contains(o.r.text(), "approval denied") {
			t.Errorf("denied env_probe: err %q, isError %v, text %q, want an 'approval denied' tool error", o.err, o.r.IsError, o.r.text())
		} else {
			t.Logf("approval-denied error text: %q", o.r.text())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("denied env_probe did not return within 30s")
	}

	// 6. Rotation: a second launch of the same AoE session gets a new token and
	// revokes the old gatekeeper session.
	token2 := decodeRewrite(t, w.call(t, "h-2", "mcp.rewrite", rewriteParams(sessionID, gk.work, fixture, secret)), "h-2", gk.mcpURL, secret)
	if token2 == token1 {
		t.Fatal("second mcp.rewrite returned the same token")
	}
	if code, _, _ := c.post(ctx, fx, "Bearer "+token1, "tools/list", map[string]any{}); code != http.StatusUnauthorized {
		t.Errorf("old token after rotation: status %d, want 401", code)
	}
	if r := callTool(t, c, fx, token2, "echo", map[string]any{"text": "after-rotation"}); r.IsError || r.text() != "after-rotation" {
		t.Errorf("echo with the new token: isError %v, text %q", r.IsError, r.text())
	}
	sessions = listSessions(t, adm)
	if len(sessions) != 1 || sessions[0].Label != label || sessions[0].ID == gkSession1 {
		t.Errorf("after rotation: %d sessions (want exactly one, labelled, new id)", len(sessions))
	}
	// The revoked session's fixture process is stopped; only the new one runs.
	poll(t, "old session's fixture process to be stopped after rotation", 15*time.Second, func() bool { return fixtureCount(fixture) == 1 })

	// 7. Fail closed: with gatekeeper stopped, mcp.rewrite is a JSON-RPC error.
	gk.stop(t)
	poll(t, "fixture process to be gone after gatekeeper stopped", 15*time.Second, func() bool { return fixtureCount(fixture) == 0 })
	line = w.call(t, "h-3", "mcp.rewrite", rewriteParams(sessionID, gk.work, fixture, secret))
	var r rewriteReply
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("decode failure reply: %v", err)
	}
	var probe2 map[string]json.RawMessage
	_ = json.Unmarshal([]byte(line), &probe2)
	if _, hasResult := probe2["result"]; hasResult || r.Error == nil || r.Error.Message == "" || r.ID != "h-3" {
		t.Fatalf("gatekeeper down: want an error reply without result (%d bytes)", len(line))
	}
	secretFree(t, "failure reply", line, map[string]string{"FIXTURE_SECRET": secret, "token1": token1, "token2": token2})
	t.Logf("fail-closed error text: %q", r.Error.Message)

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
	// Worker stdout carries the mcp.rewrite replies, whose job is to hand the
	// tokens to the host; it must never carry the upstream secret.
	secretFree(t, "worker stdout", w.stdout.String(), map[string]string{"FIXTURE_SECRET": secret})
	t.Logf("MCP response content types seen: %v", c.contentTypes)
}
