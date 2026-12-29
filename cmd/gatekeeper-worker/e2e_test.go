package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/testkv"
)

const e2eSecret = "s3cr3t-value-xyz"

const e2eRequest = `{"jsonrpc":"2.0","id":"h-1","method":"mcp.rewrite","params":{` +
	`"session_id":"sess-1","agent":"claude","sandboxed":true,"profile":null,"cwd":"/h/proj",` +
	`"sandbox":{"container_workdir":"/workspace/proj","mounts":[` +
	`{"host":"/h/proj","container":"/workspace/proj","read_only":false},` +
	`{"host":"/h/other","container":"/workspace/other","read_only":true}]},` +
	`"servers":[` +
	`{"name":"ha","type":"stdio","command":"uvx","args":["ha-mcp"],"env":{"HA_TOKEN":"` + e2eSecret + `"}},` +
	`{"name":"fs","type":"stdio","command":"fs-mcp"}]}}`

type recorded struct{ method, path, body string }

type fakeAdmin struct {
	mu   sync.Mutex
	reqs []recorded
}

func (f *fakeAdmin) record(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, recorded{r.Method, r.URL.Path, string(b)})
	return string(b)
}

func (f *fakeAdmin) snapshot() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.reqs...)
}

func startFakeAdmin(t *testing.T) (*fakeAdmin, string) {
	t.Helper()
	f := &fakeAdmin{}
	dir, err := os.MkdirTemp("", "gk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "admin.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := f.record(r)
		switch {
		case r.Method == "POST" && r.URL.Path == "/aoe/tools" && strings.Contains(body, `"name":"docs"`):
			_, _ = w.Write([]byte(`{"tools":[{"name":"read_it","read_only":true},{"name":"write_it","read_only":false}]}`))
		case r.Method == "POST" && r.URL.Path == "/aoe/tools":
			w.WriteHeader(502)
			_, _ = w.Write([]byte(`{"error":"the server's tools could not be listed"}`))
		case r.Method == "GET" && r.URL.Path == "/sessions":
			_, _ = w.Write([]byte(`[{"id":"01d5e55","label":"aoe:sess-1"},{"id":"0f0f0f0f0f0f0f0f","label":"aoe:other"}]`))
		case r.Method == "POST" && r.URL.Path == "/sessions":
			_, _ = w.Write([]byte(`{"id":"4e55e55","token":"tok-new"}`))
		case r.Method == "PUT" && r.URL.Path == "/sessions/4e55e55/upstreams":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == "DELETE" && r.URL.Path == "/sessions/01d5e55":
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
		default:
			t.Errorf("unexpected admin request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f, sock
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// runWorkerSeq wires the real service over pipes, plays the AoE host and sends
// the requests one after another on a single connection. config.get is
// answered from valueSets[i] while request i is in flight. It returns the
// reply line per request, the total config.get count and everything the
// worker logged at Debug level.
func runWorkerSeq(t *testing.T, kv *testkv.KV, valueSets []map[string]string, requests []string) ([]string, int, string) {
	t.Helper()
	lines, gets, logs, _ := runWorkerUI(t, kv, valueSets, requests)
	return lines, gets, logs
}

// runWorkerUI is runWorkerSeq that also answers the worker's ui.* calls and
// returns them.
func runWorkerUI(t *testing.T, kv *testkv.KV, valueSets []map[string]string, requests []string) ([]string, int, string, []string) {
	t.Helper()
	return runWorkerUntil(t, kv, valueSets, requests, nil)
}

// runWorkerUntil is runWorkerUI that keeps the host connected until settled
// reports true, for work a notification starts.
func runWorkerUntil(t *testing.T, kv *testkv.KV, valueSets []map[string]string, requests []string, settled func() bool) ([]string, int, string, []string) {
	t.Helper()
	var uiMu sync.Mutex
	var uiCalls []string
	workerOutR, workerOutW := io.Pipe() // worker stdout -> host
	hostOutR, hostOutW := io.Pipe()     // host -> worker stdin

	var logs syncBuffer
	conn := jsonrpc.NewConn(workerOutW)
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	wire(conn, func(string) string { return "" }, logger)
	done := make(chan error, 1)
	go func() { done <- conn.Serve(context.Background(), hostOutR) }()

	var configGets atomic.Int32
	var current atomic.Int32
	replies := make(chan string, len(requests))
	var scanDone sync.WaitGroup
	scanDone.Go(func() {
		sc := bufio.NewScanner(workerOutR)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			var m struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Key      string          `json:"key"`
					Value    json.RawMessage `json:"value"`
					Expected json.RawMessage `json:"expected"`
				} `json:"params"`
			}
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Errorf("non-JSON line on worker stdout (%d bytes)", len(sc.Bytes()))
				continue
			}
			if res, ok := kv.Answer(m.Method, m.Params.Key, m.Params.Value, m.Params.Expected); ok {
				_, _ = io.WriteString(hostOutW, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+res+`}`+"\n")
				continue
			}
			if strings.HasPrefix(m.Method, "ui.") && len(m.ID) > 0 {
				uiMu.Lock()
				uiCalls = append(uiCalls, sc.Text())
				uiMu.Unlock()
				_, _ = io.WriteString(hostOutW, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{}}`+"\n")
				continue
			}
			if m.Method != "config.get" {
				replies <- sc.Text()
				continue
			}
			configGets.Add(1)
			v, ok := valueSets[current.Load()][m.Params.Key]
			if !ok {
				v = "null"
			}
			_, _ = io.WriteString(hostOutW, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"value":`+v+`,"revision":1}}`+"\n")
		}
		if err := sc.Err(); err != nil {
			t.Errorf("scan worker stdout: %v", err)
		}
	})

	var lines []string
	for i, request := range requests {
		current.Store(int32(i))
		if _, err := io.WriteString(hostOutW, request+"\n"); err != nil {
			t.Fatal(err)
		}
		var probe struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal([]byte(request), &probe) == nil && len(probe.ID) == 0 {
			lines = append(lines, "")
			continue
		}
		select {
		case line := <-replies:
			lines = append(lines, line)
		case <-time.After(10 * time.Second):
			t.Fatalf("no reply from worker to request %d", i)
		}
	}
	if settled != nil {
		deadline := time.Now().Add(10 * time.Second)
		for !settled() {
			if time.Now().After(deadline) {
				t.Error("the worker never settled")
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = hostOutW.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("serve did not return after stdin close")
	}
	_ = workerOutW.Close()
	scanDone.Wait()
	uiMu.Lock()
	defer uiMu.Unlock()
	return lines, int(configGets.Load()), logs.String(), uiCalls
}

// runWorker sends one request and returns its reply, the config.get count and
// the worker log.
func runWorker(t *testing.T, values map[string]string, request string) (string, int, string) {
	t.Helper()
	lines, gets, logs := runWorkerSeq(t, testkv.New(), []map[string]string{values}, []string{request})
	return lines[0], gets, logs
}

// secretFree fails if any secret-bearing value occurs in out, naming only the
// label and lengths so a failure never prints the secret itself.
func secretFree(t *testing.T, label, out string) {
	t.Helper()
	for _, bad := range []string{e2eSecret, "tok-new", "ha-mcp", "uvx", "fs-mcp"} {
		if strings.Contains(out, bad) {
			t.Errorf("%s (%d bytes) contains a %d-byte secret/definition value", label, len(out), len(bad))
		}
	}
}

const e2eCredential = "gw-cred-0123456789"

func e2eGatewayRequest(oauthURL string) string {
	return `{"jsonrpc":"2.0","id":"h-1","method":"mcp.rewrite","params":{` +
		`"session_id":"sess-1","agent":"claude","sandboxed":true,"profile":null,"cwd":"/h/proj",` +
		`"sandbox":{"container_workdir":"/workspace/proj","mounts":[{"host":"/h/proj","container":"/workspace/proj","read_only":false}]},` +
		`"servers":[` +
		`{"name":"jobs","type":"http","url":"http://127.0.0.1:8080/mcp/plugins/io.example.jobs/jobs","plugin":"io.example.jobs",` +
		`"headers":{"Authorization":"Bearer ${AOE_PLUGIN_MCP_CRED_abc}","X-AoE-Session":"sess-1"},` +
		`"upstream":{"url":"http://127.0.0.1:8080/mcp/plugins/io.example.jobs/jobs","headers":{"Authorization":"Bearer ` + e2eCredential + `","X-AoE-Session":"sess-1"}}},` +
		`{"name":"wakeup","serve":{"prefix":false},"plugin":"io.example.wakeup"},` +
		`{"name":"linear","type":"http","url":"` + oauthURL + `"},` +
		`{"name":"ha","type":"stdio","command":"uvx","args":["ha-mcp"],"env":{"HA_TOKEN":"` + e2eSecret + `"}}]}}`
}

func TestEndToEndEveryServerGoesThroughGatekeeper(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	var contacted atomic.Int32
	oauth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacted.Add(1)
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer oauth.Close()
	lines, _, logs, ui := runWorkerUI(t, testkv.New(), []map[string]string{{"admin_socket": string(sockJSON)}}, []string{e2eGatewayRequest(oauth.URL)})
	line := lines[0]
	secretFree(t, "worker log", logs)
	for label, out := range map[string]string{"reply": line, "worker log": logs, "ui": strings.Join(ui, "\n")} {
		if strings.Contains(out, e2eCredential) {
			t.Fatalf("the gateway credential leaked into the %s", label)
		}
	}
	var reply struct {
		Result *struct {
			Drop []string `json:"drop"`
			Add  []struct {
				Name string `json:"name"`
			} `json:"add"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(line), &reply); err != nil || reply.Result == nil {
		t.Fatalf("bad reply (%d bytes): %v", len(line), err)
	}
	var added []string
	for _, a := range reply.Result.Add {
		added = append(added, a.Name)
	}
	if strings.Join(reply.Result.Drop, ",") != "ha,jobs,linear,wakeup" || strings.Join(added, ",") != "ha,jobs,linear,gatekeeper" {
		t.Fatalf("drop %v add %v", reply.Result.Drop, added)
	}
	reqs := admin.snapshot()
	if len(reqs) < 3 || reqs[2].path != "/sessions/4e55e55/upstreams" {
		t.Fatalf("admin requests %v", reqs)
	}
	var upstreams map[string]struct {
		Type    string            `json:"type"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal([]byte(reqs[2].body), &upstreams); err != nil {
		t.Fatal(err)
	}
	jobs := upstreams["jobs"]
	if len(upstreams) != 3 || jobs.Type != "http" || jobs.URL != "http://127.0.0.1:8080/mcp/plugins/io.example.jobs/jobs" || jobs.Headers["Authorization"] != "Bearer "+e2eCredential {
		t.Fatalf("upstreams body mismatch (%d bytes)", len(reqs[2].body))
	}
	if linear := upstreams["linear"]; linear.Type != "http" || linear.URL != oauth.URL || len(linear.Headers) != 0 {
		t.Fatalf("an OAuth server goes to gatekeeper as a plain http upstream: %+v", linear)
	}
	if n := contacted.Load(); n != 0 {
		t.Fatalf("the worker contacted the OAuth server %d times; only gatekeeper talks to upstreams", n)
	}
	if strings.Contains(reqs[2].body, "AOE_PLUGIN_MCP_CRED_") || strings.Contains(reqs[2].body, `"plugin"`) || strings.Contains(reqs[2].body, `"upstream"`) {
		t.Fatal("the reference or the plugin field reached gatekeeper")
	}
	if len(ui) != 1 || !strings.Contains(ui[0], `"slot":"pane"`) || !strings.Contains(ui[0], `"id":"removed"`) ||
		!strings.Contains(ui[0], "wakeup") || strings.Contains(ui[0], "linear") {
		t.Fatalf("ui %v", ui)
	}
	if !strings.Contains(logs, "wakeup") {
		t.Fatalf("removals not logged (%d bytes)", len(logs))
	}
}

func TestEndToEndRewrite(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	line, gets, logs := runWorker(t, map[string]string{
		"admin_socket": string(sockJSON),
	}, e2eRequest)
	if !strings.Contains(logs, "mcp.rewrite") {
		t.Errorf("worker logged nothing about the call (%d bytes)", len(logs))
	}
	secretFree(t, "worker log", logs)
	if gets != 4 {
		t.Errorf("config.get calls: %d, want 4", gets)
	}

	var reply struct {
		ID     string `json:"id"`
		Result *struct {
			Drop []string `json:"drop"`
			Add  []struct {
				Name  string `json:"name"`
				Serve *struct {
					Prefix *bool `json:"prefix"`
				} `json:"serve"`
			} `json:"add"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal([]byte(line), &reply); err != nil {
		t.Fatalf("%v (%d bytes)", err, len(line))
	}
	if reply.ID != "h-1" || reply.Result == nil || reply.Error != nil {
		t.Fatalf("bad reply (%d bytes)", len(line))
	}
	served := map[string]bool{}
	for _, a := range reply.Result.Add {
		served[a.Name] = a.Serve != nil && a.Serve.Prefix != nil && !*a.Serve.Prefix
	}
	if len(served) != 3 || !served["ha"] || !served["fs"] || !served["gatekeeper"] {
		t.Fatalf("add: %v", served)
	}
	if strings.Join(reply.Result.Drop, ",") != "fs,ha" {
		t.Fatalf("drop: %v", reply.Result.Drop)
	}
	if strings.Contains(line, e2eSecret) {
		t.Fatalf("secret leaked into reply (%d bytes)", len(line))
	}

	reqs := admin.snapshot()
	want := []string{"GET /sessions", "POST /sessions", "PUT /sessions/4e55e55/upstreams", "DELETE /sessions/01d5e55"}
	var got []string
	for _, r := range reqs {
		got = append(got, r.method+" "+r.path)
	}
	// Exact list: in particular no DELETE for the foreign-labelled session.
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("admin requests: got %q want %q", got, want)
	}
	var post struct {
		Label   string `json:"label"`
		PathMap []struct {
			Container string `json:"container"`
			Host      string `json:"host"`
		} `json:"path_map"`
	}
	if err := json.Unmarshal([]byte(reqs[1].body), &post); err != nil {
		t.Fatal(err)
	}
	if post.Label != "aoe:sess-1" || len(post.PathMap) != 2 ||
		post.PathMap[0].Container != "/workspace/proj" || post.PathMap[0].Host != "/h/proj" ||
		post.PathMap[1].Container != "/workspace/other" || post.PathMap[1].Host != "/h/other" {
		t.Fatalf("register body does not match (%d bytes)", len(reqs[1].body))
	}
	var upstreams map[string]struct {
		Command string            `json:"command"`
		Env     map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(reqs[2].body), &upstreams); err != nil {
		t.Fatal(err)
	}
	if len(upstreams) != 2 || upstreams["fs"].Command != "fs-mcp" || upstreams["ha"].Command != "uvx" || upstreams["ha"].Env["HA_TOKEN"] != e2eSecret {
		names := make([]string, 0, len(upstreams))
		for n := range upstreams {
			names = append(names, n)
		}
		t.Fatalf("upstreams body mismatch: names %v, ha command %q, body %d bytes", names, upstreams["ha"].Command, len(reqs[2].body))
	}
}

func TestEndToEndGatekeeperDownFailsClosed(t *testing.T) {
	missing, _ := json.Marshal(filepath.Join(t.TempDir(), "missing.sock"))
	line, _, logs := runWorker(t, map[string]string{"admin_socket": string(missing)}, e2eRequest)
	secretFree(t, "worker log", logs)
	if !strings.Contains(logs, "mcp.rewrite failed") {
		t.Errorf("failure reason not logged (%d bytes)", len(logs))
	}

	var reply struct {
		ID     string          `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(line), &reply); err != nil {
		t.Fatalf("%v (%d bytes)", err, len(line))
	}
	if reply.ID != "h-1" || reply.Error == nil || reply.Error.Message == "" || reply.Result != nil {
		t.Fatalf("want error reply without result (%d bytes)", len(line))
	}
	if strings.Contains(line, e2eSecret) {
		t.Fatalf("secret leaked into error reply (%d bytes)", len(line))
	}
}

func TestEndToEndSettingsAreReReadPerCall(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	first := map[string]string{"admin_socket": string(sockJSON), "profile": `"first"`}
	second := map[string]string{"admin_socket": string(sockJSON), "profile": `"second"`}
	_, gets, logs := runWorkerSeq(t, testkv.New(), []map[string]string{first, second}, []string{e2eRequest, strings.Replace(e2eRequest, `"h-1"`, `"h-2"`, 1)})
	if gets != 8 {
		t.Errorf("config.get calls: %d, want 8 (4 per call, nothing cached)", gets)
	}
	secretFree(t, "worker log", logs)

	var profiles []string
	for _, r := range admin.snapshot() {
		if r.method != "POST" {
			continue
		}
		var post struct {
			Profile string `json:"profile"`
		}
		if err := json.Unmarshal([]byte(r.body), &post); err != nil {
			t.Fatal(err)
		}
		profiles = append(profiles, post.Profile)
	}
	if strings.Join(profiles, ",") != "first,second" {
		t.Errorf("profiles %v, want each call to follow its settings", profiles)
	}
}

// startFakeMCP stands in for gatekeeper's MCP listener and records the bearer
// token and path of each request.
func startFakeMCP(t *testing.T) (url string, seen func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		got = append(got, r.Header.Get("Authorization")+" "+r.URL.Path+" "+body.Method)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(body.ID)+",\"result\":{\"tools\":[{\"name\":\"ha_get_state\"}]}}\n\n")
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

const e2eToolsList = `{"jsonrpc":"2.0","id":"h-2","method":"mcp.tools.list","params":{"server":"ha","session_id":"sess-1"}}`

func TestEndToEndToolsListSurvivesWorkerRestart(t *testing.T) {
	_, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	mcpURL, seen := startFakeMCP(t)
	urlJSON, _ := json.Marshal(mcpURL)
	values := map[string]string{"admin_socket": string(sockJSON), "mcp_url": string(urlJSON)}
	kv := testkv.New()

	// First worker: the launch hook registers the session and stores its token.
	runWorkerSeq(t, kv, []map[string]string{values}, []string{e2eRequest})
	if !strings.Contains(kv.Dump(), "tok-new") {
		t.Fatalf("token not persisted: %d bytes of storage", len(kv.Dump()))
	}

	// A second worker over the same storage, as after a daemon restart, still
	// proxies for the running session.
	lines, _, logs := runWorkerSeq(t, kv, []map[string]string{values}, []string{e2eToolsList})
	secretFree(t, "worker log", logs)
	if !strings.Contains(lines[0], `"result":{"tools":[{"name":"ha_get_state"}]}`) {
		t.Fatalf("reply (%d bytes): %s", len(lines[0]), lines[0])
	}
	got := seen()
	if len(got) != 1 || got[0] != "Bearer tok-new /mcp/ha tools/list" {
		t.Fatalf("gatekeeper saw %q", got)
	}
}

func TestEndToEndServersListIsStatelessAndNeedsNoSession(t *testing.T) {
	kv := testkv.New()
	const want = `"result":[{"name":"gatekeeper","prefix":false}]`
	lines, gets, logs := runWorkerSeq(t, kv, []map[string]string{{}, {}}, []string{
		`{"jsonrpc":"2.0","id":"l1","method":"mcp.servers.list","params":{"agent":"claude","sandboxed":true,"profile":"default","cwd":"/work"}}`,
		`{"jsonrpc":"2.0","id":"l2","method":"mcp.servers.list","params":{"agent":"claude","sandboxed":true,"profile":"default","cwd":"/work","session_id":"sess-1"}}`,
	})
	for i, line := range lines {
		if !strings.Contains(line, want) || strings.Contains(line, `"error"`) {
			t.Errorf("reply %d: %s", i, line)
		}
	}
	if gets != 0 {
		t.Errorf("mcp.servers.list read %d settings", gets)
	}
	if got := kv.Dump(); got != "{}" {
		t.Errorf("mcp.servers.list wrote state: %s", got)
	}
	if logs != "" {
		t.Errorf("mcp.servers.list logged: %s", logs)
	}
}
