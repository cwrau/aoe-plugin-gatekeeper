//go:build realgk

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/testkv"
)

// syncBuffer is a goroutine-safe output sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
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

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// absEnv returns an absolute, existing file path from an environment variable.
func absEnv(t *testing.T, key string) string {
	t.Helper()
	p := os.Getenv(key)
	if p == "" || !filepath.IsAbs(p) {
		t.Fatalf("%s must be an absolute path (run via the e2eReal mage target)", key)
	}
	if fi, err := os.Stat(p); err != nil || fi.IsDir() {
		t.Fatalf("%s: not a file: %v", key, err)
	}
	return p
}

// freePort returns a currently unused loopback TCP port. gatekeeper's config
// refuses port 0, so the port is picked here; the bind race is accepted.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// poll calls f until it returns true or the deadline passes.
func poll(t *testing.T, what string, timeout time.Duration, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		<-tick.C
	}
}

// secretFree fails if any of the secrets occurs in out. It names only labels
// and lengths, never the secret.
func secretFree(t *testing.T, label, out string, secrets map[string]string) {
	t.Helper()
	for name, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			t.Errorf("%s (%d bytes) contains %s", label, len(out), name)
		}
	}
}

// ---- scratch gatekeeper ----

type gatekeeper struct {
	dir, socket, audit, mcpURL string
	notifyLog                  string
	work                       string // a real directory used as the sandbox mount host path
	out                        syncBuffer
	cmd                        *exec.Cmd
	exited                     chan struct{}
	exitErr                    error
}

// startGatekeeper writes a config from scratch into a fresh mktemp dir and
// starts bin on it. Nothing in it points at the user's live gatekeeper, and the
// only notification channel is a file in that dir. Everything is torn down by
// t.Cleanup.
func startGatekeeper(t *testing.T, bin, policy string) *gatekeeper {
	t.Helper()
	dir, err := os.MkdirTemp("", "gke2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	g := &gatekeeper{
		dir:       dir,
		socket:    filepath.Join(dir, "run", "admin.sock"),
		audit:     filepath.Join(dir, "state", "audit.jsonl"),
		work:      filepath.Join(dir, "work"),
		notifyLog: filepath.Join(dir, "notify.log"),
		exited:    make(chan struct{}),
	}
	if len(g.socket) >= 100 {
		t.Fatalf("scratch socket path is %d bytes, want < 100", len(g.socket))
	}
	for _, d := range []string{g.work, filepath.Join(dir, "etc"), filepath.Join(dir, "home")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mcpPort, apprPort := freePort(t), freePort(t)
	for apprPort == mcpPort {
		apprPort = freePort(t)
	}
	g.mcpURL = "http://127.0.0.1:" + strconv.Itoa(mcpPort)
	cfg := fmt.Sprintf(`listen:
  mcp: 127.0.0.1:%d
  approval: 127.0.0.1:%d
  admin_socket: %s
approval:
  timeout: 2m
  base_url: http://127.0.0.1:%d
audit_path: %s
sessions_path: %s
state_db: %s
notify_command:
  - /bin/sh
  - -c
  - printf '%%s %%s\n' "$GATEKEEPER_APPROVAL_ID" "$GATEKEEPER_URL" >> %s
upstreams:
  path: /usr/bin:/bin
%s`, mcpPort, apprPort, g.socket, apprPort, g.audit,
		filepath.Join(dir, "state", "sessions.json"), filepath.Join(dir, "state", "gatekeeper.db"), g.notifyLog, policy)
	cfgPath := filepath.Join(dir, "etc", "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	g.cmd = exec.Command(bin, "serve", "-config", cfgPath)
	// A minimal environment: no XDG_RUNTIME_DIR or GATEKEEPER_SOCKET, and a
	// scratch HOME, so nothing can fall back to the live instance's paths.
	g.cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Join(dir, "home"), "LANG=C.UTF-8"}
	g.cmd.Stdout = &g.out
	g.cmd.Stderr = &g.out
	if err := g.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { g.exitErr = g.cmd.Wait(); close(g.exited) }()
	t.Cleanup(func() { g.stop(t) })

	adm := g.admin()
	poll(t, "gatekeeper admin socket", 30*time.Second, func() bool {
		select {
		case <-g.exited:
			t.Fatalf("gatekeeper exited during startup: %v (output %d bytes)", g.exitErr, len(g.out.String()))
		default:
		}
		code, _ := adm.do(t, "GET", "/sessions")
		return code == http.StatusOK
	})
	return g
}

// stop sends SIGTERM and waits for a clean exit; it kills after a deadline.
func (g *gatekeeper) stop(t *testing.T) {
	t.Helper()
	select {
	case <-g.exited:
		return
	default:
	}
	_ = g.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-g.exited:
		if g.exitErr != nil {
			t.Errorf("gatekeeper exited with %v", g.exitErr)
		}
	case <-time.After(30 * time.Second):
		_ = g.cmd.Process.Kill()
		<-g.exited
		t.Error("gatekeeper did not stop within 30s of SIGTERM, killed")
	}
}

type adminClient struct{ http *http.Client }

func (g *gatekeeper) admin() adminClient {
	sock := g.socket
	return adminClient{http: &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
			DisableKeepAlives: true,
		},
	}}
}

// do returns the status (0 on a transport error) and the body.
func (a adminClient) do(t *testing.T, method, path string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, "http://gatekeeper"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, nil
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (g *gatekeeper) decide(t *testing.T, approvalID string, approve bool) {
	t.Helper()
	var link string
	poll(t, "the notification of approval "+approvalID, 15*time.Second, func() bool {
		b, _ := os.ReadFile(g.notifyLog)
		for line := range strings.Lines(string(b)) {
			if id, u, ok := strings.Cut(strings.TrimSpace(line), " "); ok && id == approvalID {
				link = u
				return true
			}
		}
		return false
	})
	decision := "deny"
	if approve {
		decision = "approve"
	}
	req, err := http.NewRequest(http.MethodPost, link, strings.NewReader("decision="+decision))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://"+req.URL.Host)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("approval page: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approval page answered %d to %s", resp.StatusCode, decision)
	}
}

// ---- AoE host playing the plugin worker ----

type worker struct {
	stdin  io.WriteCloser
	stdout syncBuffer // every line the worker wrote, config.get calls included
	stderr syncBuffer
	cmd    *exec.Cmd
	exited chan struct{}

	mu       sync.Mutex
	settings map[string]any
	kv       *testkv.KV
	replies  map[string]chan string
	gets     int
	sessions string // the sessions.list reply body

	ui     chan uiCall // every ui.* and sessions.list request the worker made
	uiSeen []uiCall    // what awaitUI has read so far, oldest first
}

// uiCall is a request the worker made to the host for the dashboard.
type uiCall struct {
	Method string
	Params map[string]any
}

func (w *worker) sessionList() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sessions == "" {
		return `{"sessions":[]}`
	}
	return w.sessions
}

// mark returns how many ui requests the worker has sent so far, so a later
// awaitUIFrom can insist on something newer.
func (w *worker) mark() int {
	for {
		select {
		case c := <-w.ui:
			w.uiSeen = append(w.uiSeen, c)
		default:
			return len(w.uiSeen)
		}
	}
}

// awaitUI returns the first ui.* request, past or future, that satisfies ok.
func (w *worker) awaitUI(t *testing.T, what string, ok func(uiCall) bool) uiCall {
	t.Helper()
	return w.awaitUIFrom(t, 0, what, ok)
}

// awaitUIFrom is awaitUI limited to requests from index from on (see mark).
func (w *worker) awaitUIFrom(t *testing.T, from int, what string, ok func(uiCall) bool) uiCall {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for i := from; ; {
		for ; i < len(w.uiSeen); i++ {
			if ok(w.uiSeen[i]) {
				return w.uiSeen[i]
			}
		}
		select {
		case c := <-w.ui:
			w.uiSeen = append(w.uiSeen, c)
		case <-timeout:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func startWorker(t *testing.T, bin string, settings map[string]any, kv *testkv.KV) *worker {
	t.Helper()
	w := &worker{settings: settings, kv: kv, replies: map[string]chan string{}, exited: make(chan struct{}), ui: make(chan uiCall, 1000)}
	w.cmd = exec.Command(bin)
	// No XDG_RUNTIME_DIR: an empty admin_socket setting must not be able to
	// fall back to the live gatekeeper's socket.
	w.cmd.Env = []string{"PATH=/usr/bin:/bin"}
	w.cmd.Stderr = &w.stderr
	stdin, err := w.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := w.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	w.stdin = stdin
	if err := w.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go w.read(t, stdout)
	t.Cleanup(func() {
		_ = w.stdin.Close()
		select {
		case <-w.exited:
		case <-time.After(10 * time.Second):
			_ = w.cmd.Process.Kill()
			<-w.exited
			t.Error("worker did not exit within 10s of stdin close, killed")
		}
	})
	return w
}

// configGets is the number of config.get calls the worker made so far.
func (w *worker) configGets() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.gets
}

// read answers config.get from the settings and routes replies by id. Reply
// shape mirrors AoE: {"value": ..., "revision": 1}.
func (w *worker) read(t *testing.T, r io.Reader) {
	defer func() { _ = w.cmd.Wait(); close(w.exited) }()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		line := sc.Text()
		_, _ = w.stdout.Write([]byte(line + "\n"))
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Key      string          `json:"key"`
				Value    json.RawMessage `json:"value"`
				Expected json.RawMessage `json:"expected"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Errorf("non-JSON line on worker stdout (%d bytes)", len(line))
			continue
		}
		if strings.HasPrefix(m.Method, "ui.") || m.Method == "sessions.list" {
			var u struct {
				Params map[string]any `json:"params"`
			}
			_ = json.Unmarshal([]byte(line), &u)
			select {
			case w.ui <- uiCall{m.Method, u.Params}:
			default: // nobody is waiting for these; never stall the reader
			}
			result := `{"ok":true}`
			if m.Method == "sessions.list" {
				result = w.sessionList()
			}
			_, _ = io.WriteString(w.stdin, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+result+"}\n")
			continue
		}
		if res, ok := w.kv.Answer(m.Method, m.Params.Key, m.Params.Value, m.Params.Expected); ok {
			_, _ = io.WriteString(w.stdin, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+res+"}\n")
			continue
		}
		if m.Method == "config.get" {
			w.mu.Lock()
			w.gets++
			v, ok := w.settings[m.Params.Key]
			w.mu.Unlock()
			if !ok {
				v = nil
			}
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"value": v, "revision": 1}})
			_, _ = w.stdin.Write(append(b, '\n'))
			continue
		}
		var id string
		_ = json.Unmarshal(m.ID, &id)
		w.mu.Lock()
		ch := w.replies[id]
		w.mu.Unlock()
		if ch == nil {
			t.Errorf("unexpected worker line with id %s (%d bytes)", m.ID, len(line))
			continue
		}
		ch <- line
	}
}

// call sends one host request and returns the worker's reply line.
func (w *worker) call(t *testing.T, id, method string, params any) string {
	t.Helper()
	return w.callWithin(t, 15*time.Second, id, method, params)
}

// notify sends a host notification, which has no id and gets no reply.
func (w *worker) notify(t *testing.T, method string, params any) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.stdin.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}

// start sends one host request without waiting; the returned channel yields the
// reply line.
func (w *worker) start(t *testing.T, id, method string, params any) chan string {
	t.Helper()
	ch := make(chan string, 1)
	w.mu.Lock()
	w.replies[id] = ch
	w.mu.Unlock()
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.stdin.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	return ch
}

// callWithin is call with its own deadline, for requests that wait on a human
// approval.
func (w *worker) callWithin(t *testing.T, within time.Duration, id, method string, params any) string {
	t.Helper()
	return w.await(t, within, id, w.start(t, id, method, params))
}

// await waits for the reply line of a request started with start.
func (w *worker) await(t *testing.T, within time.Duration, id string, ch chan string) string {
	t.Helper()
	select {
	case line := <-ch:
		return line
	case <-w.exited:
		t.Fatalf("worker exited before replying to %s", id)
	case <-time.After(within):
		t.Fatalf("no reply from worker to %s", id)
	}
	return ""
}

// ---- MCP over streamable HTTP ----

type rpcResp struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type mcpClient struct {
	http   *http.Client
	nextID int
	mu     sync.Mutex
	// contentTypes records every response content type seen, for the report.
	contentTypes map[string]bool
}

func newMCPClient() *mcpClient {
	return &mcpClient{http: &http.Client{}, contentTypes: map[string]bool{}}
}

// post sends one JSON-RPC request. It returns the HTTP status and, for 200,
// the matching JSON-RPC response from either a JSON or an SSE body.
func (c *mcpClient) post(ctx context.Context, url, auth, method string, params any) (int, *rpcResp, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, nil
	}
	ct := resp.Header.Get("Content-Type")
	c.mu.Lock()
	c.contentTypes[strings.TrimSpace(strings.SplitN(ct, ";", 2)[0])] = true
	c.mu.Unlock()
	var msgs [][]byte
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		msgs = sseData(data)
	case strings.HasPrefix(ct, "application/json"):
		msgs = [][]byte{data}
	default:
		return resp.StatusCode, nil, fmt.Errorf("unexpected content type %q", ct)
	}
	want := strconv.Itoa(id)
	for _, m := range msgs {
		var r rpcResp
		if json.Unmarshal(m, &r) == nil && string(r.ID) == want {
			return resp.StatusCode, &r, nil
		}
	}
	return resp.StatusCode, nil, errors.New("no JSON-RPC response with the request id in the body")
}

// sseData returns the data payload of every event in an SSE body.
func sseData(body []byte) [][]byte {
	var out [][]byte
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, []byte(strings.Join(cur, "\n")))
			cur = nil
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "data:"):
			cur = append(cur, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return out
}

type toolResult struct {
	IsError bool `json:"isError"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

func (r toolResult) text() string {
	var parts []string
	for _, c := range r.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, "\n")
}
