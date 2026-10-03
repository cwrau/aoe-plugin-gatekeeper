package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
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
		f.record(r)
		switch {
		case r.Method == "GET" && r.URL.Path == "/sessions":
			_, _ = w.Write([]byte(`[{"id":"01d5e55","label":"aoe:sess-1"},{"id":"foreign","label":"aoe:other"}]`))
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

// runWorker wires the real service over pipes, plays the AoE host (answering
// config.get from values) and returns the single reply line to the request.
func runWorker(t *testing.T, values map[string]string, request string) (string, int) {
	t.Helper()
	workerOutR, workerOutW := io.Pipe() // worker stdout -> host
	hostOutR, hostOutW := io.Pipe()     // host -> worker stdin

	conn := jsonrpc.NewConn(workerOutW)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn.Handle("mcp.rewrite", newService(conn, func(string) string { return "" }, logger).Rewrite)
	done := make(chan error, 1)
	go func() { done <- conn.Serve(context.Background(), hostOutR) }()

	var configGets atomic.Int32
	replies := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(workerOutR)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			var m struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params struct {
					Key string `json:"key"`
				} `json:"params"`
			}
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Errorf("non-JSON line on worker stdout: %q", sc.Text())
				continue
			}
			if m.Method != "config.get" {
				replies <- sc.Text()
				continue
			}
			configGets.Add(1)
			v, ok := values[m.Params.Key]
			if !ok {
				v = "null"
			}
			_, _ = io.WriteString(hostOutW, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"value":`+v+`,"revision":1}}`+"\n")
		}
	}()

	if _, err := io.WriteString(hostOutW, request+"\n"); err != nil {
		t.Fatal(err)
	}
	var line string
	select {
	case line = <-replies:
	case <-time.After(10 * time.Second):
		t.Fatal("no reply from worker")
	}
	_ = hostOutW.Close()
	defer func() { _ = workerOutW.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("serve did not return after stdin close")
	}
	return line, int(configGets.Load())
}

func TestEndToEndRewrite(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	line, gets := runWorker(t, map[string]string{
		"admin_socket": string(sockJSON),
		"rules":        `[{"match":"fs","mode":"passthrough"}]`,
	}, e2eRequest)
	if gets != 5 {
		t.Errorf("config.get calls: %d, want 5", gets)
	}

	var reply struct {
		ID     string `json:"id"`
		Result *struct {
			Drop []string `json:"drop"`
			Add  []struct {
				Name    string            `json:"name"`
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
			} `json:"add"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal([]byte(line), &reply); err != nil {
		t.Fatalf("%v: %s", err, line)
	}
	if reply.ID != "h-1" || reply.Result == nil || reply.Error != nil {
		t.Fatalf("bad reply: %s", line)
	}
	urls := map[string]string{}
	for _, a := range reply.Result.Add {
		urls[a.Name] = a.URL
		if a.Headers["Authorization"] != "Bearer tok-new" {
			t.Errorf("%s: headers %v", a.Name, a.Headers)
		}
	}
	if len(urls) != 2 || urls["ha"] != "http://host.containers.internal:8787/mcp/ha" || urls["gatekeeper"] != "http://host.containers.internal:8787/mcp" {
		t.Fatalf("add: %v", urls)
	}
	if len(reply.Result.Drop) != 1 || reply.Result.Drop[0] != "ha" {
		t.Fatalf("drop: %v", reply.Result.Drop)
	}
	if strings.Contains(line, e2eSecret) {
		t.Fatalf("secret leaked into reply: %s", line)
	}

	reqs := admin.snapshot()
	want := []string{"GET /sessions", "POST /sessions", "PUT /sessions/4e55e55/upstreams", "DELETE /sessions/01d5e55"}
	if len(reqs) != len(want) {
		t.Fatalf("admin requests: %+v", reqs)
	}
	for i, w := range want {
		if got := reqs[i].method + " " + reqs[i].path; got != w {
			t.Fatalf("request %d: got %q want %q (all: %+v)", i, got, w, reqs)
		}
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
		t.Fatalf("register body: %s", reqs[1].body)
	}
	var upstreams map[string]struct {
		Command string            `json:"command"`
		Env     map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(reqs[2].body), &upstreams); err != nil {
		t.Fatal(err)
	}
	if len(upstreams) != 1 || upstreams["ha"].Command != "uvx" || upstreams["ha"].Env["HA_TOKEN"] != e2eSecret {
		t.Fatalf("upstreams body: %s", reqs[2].body)
	}
}

func TestEndToEndGatekeeperDownFailsClosed(t *testing.T) {
	missing, _ := json.Marshal(filepath.Join(t.TempDir(), "missing.sock"))
	line, _ := runWorker(t, map[string]string{"admin_socket": string(missing)}, e2eRequest)

	var reply struct {
		ID     string          `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(line), &reply); err != nil {
		t.Fatalf("%v: %s", err, line)
	}
	if reply.ID != "h-1" || reply.Error == nil || reply.Error.Message == "" || reply.Result != nil {
		t.Fatalf("want error reply without result: %s", line)
	}
	if strings.Contains(line, e2eSecret) {
		t.Fatalf("secret leaked into error reply: %s", line)
	}
}
