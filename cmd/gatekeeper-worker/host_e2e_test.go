package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/testkv"
)

const e2eHostRequest = `{"jsonrpc":"2.0","id":"h-1","method":"mcp.rewrite","params":{` +
	`"session_id":"sess-1","agent":"claude","sandboxed":false,"profile":null,"cwd":"/h/proj",` +
	`"servers":[{"name":"ha","type":"stdio","command":"uvx","args":["ha-mcp"],"env":{"HA_TOKEN":"` + e2eSecret + `"}}]}}`

func TestEndToEndHostSessionIsRegisteredUnsandboxedAndGoesThroughGatekeeper(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	lines, _, logs, ui := runWorkerUI(t, testkv.New(), []map[string]string{{"admin_socket": string(sockJSON)}}, []string{e2eHostRequest})
	secretFree(t, "worker log", logs)
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &reply); err != nil || reply.Error != nil {
		t.Fatalf("%v (%d bytes)", err, len(lines[0]))
	}
	if string(reply.Result) != `{"drop":["ha"],"add":[{"name":"ha","serve":{"prefix":false}},{"name":"gatekeeper","serve":{"prefix":false}}]}` {
		t.Fatalf("result %s", reply.Result)
	}
	reqs := admin.snapshot()
	var got []string
	for _, r := range reqs {
		got = append(got, r.method+" "+r.path)
	}
	if strings.Join(got, "|") != "GET /sessions|POST /sessions|PUT /sessions/4e55e55/upstreams|DELETE /sessions/01d5e55" {
		t.Fatalf("admin requests %q", got)
	}
	var post map[string]any
	if err := json.Unmarshal([]byte(reqs[1].body), &post); err != nil {
		t.Fatal(err)
	}
	pm, _ := post["path_map"].([]any)
	if post["sandboxed"] != false || len(pm) != 1 || pm[0].(map[string]any)["host"] != "/h/proj" || pm[0].(map[string]any)["container"] != "/h/proj" {
		t.Fatalf("register body %v", post)
	}
	secretFree(t, "register body", reqs[1].body)
	if len(ui) != 0 {
		t.Fatalf("a good registration has nothing to show: %v", ui)
	}
}

func TestEndToEndHostSessionThatCannotRegisterStartsWithNoServers(t *testing.T) {
	missing, _ := json.Marshal(filepath.Join(t.TempDir(), "missing.sock"))
	lines, _, logs, ui := runWorkerUI(t, testkv.New(), []map[string]string{{"admin_socket": string(missing)}}, []string{e2eHostRequest})
	secretFree(t, "worker log", logs)
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &reply); err != nil || reply.Error != nil {
		t.Fatalf("an error would make AoE keep the host session's servers: %v (%d bytes)", err, len(lines[0]))
	}
	if string(reply.Result) != `{"drop":"*","add":[]}` {
		t.Fatalf("result %s", reply.Result)
	}
	if len(ui) != 1 || !strings.Contains(ui[0], `"method":"ui.state.set"`) || !strings.Contains(ui[0], `"id":"registration"`) || !strings.Contains(ui[0], `"session_id":"sess-1"`) {
		t.Fatalf("ui calls %v", ui)
	}
	secretFree(t, "row badge", ui[0])
}

func TestEndToEndADeletedSessionLosesItsRegistration(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	deletes := func() int {
		n := 0
		for _, r := range admin.snapshot() {
			if r.method == "DELETE" && r.path == "/sessions/01d5e55" {
				n++
			}
		}
		return n
	}
	ev := `{"jsonrpc":"2.0","method":"session.lifecycle.changed","params":{"session_id":"sess-1","kind":"deleted","at":"2999-01-01T00:00:00Z"}}`
	values := map[string]string{"admin_socket": string(sockJSON)}
	runWorkerUntil(t, testkv.New(), []map[string]string{values, values}, []string{e2eHostRequest, ev}, func() bool { return deletes() >= 2 })
	var got []string
	for _, r := range admin.snapshot() {
		got = append(got, r.method+" "+r.path)
	}
	if strings.Join(got, "|") != "GET /sessions|POST /sessions|PUT /sessions/4e55e55/upstreams|DELETE /sessions/01d5e55|GET /sessions|DELETE /sessions/01d5e55" {
		t.Fatalf("admin requests %q", got)
	}
}

func TestEndToEndRemoteModeLeavesHostSessionsAlone(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	lines, _, _, _ := runWorkerUI(t, testkv.New(), []map[string]string{{"admin_socket": string(sockJSON), "mode": `"remote"`}}, []string{e2eHostRequest})
	if !strings.Contains(lines[0], `"result":{"drop":[],"add":[]}`) || len(admin.snapshot()) != 0 {
		t.Fatalf("%d bytes, %d admin requests", len(lines[0]), len(admin.snapshot()))
	}
}
