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
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/testkv"
)

// fakeApprovals is gatekeeper's approval side on a unix socket: an event stream
// the test feeds, and any POST under /pending reported on posted.
type fakeApprovals struct {
	events chan string // raw SSE blocks
	opened chan string // Last-Event-ID of each stream connect
	drop   chan struct{}
	posted chan post
}

type post struct{ Path, Body string }

func startFakeApprovals(t *testing.T) (*fakeApprovals, string) {
	t.Helper()
	f := &fakeApprovals{events: make(chan string, 16), opened: make(chan string, 8), drop: make(chan struct{}, 1), posted: make(chan post, 8)}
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
	mux := http.NewServeMux()
	mux.HandleFunc("GET /pending/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f.opened <- r.Header.Get("Last-Event-ID")
		w.(http.Flusher).Flush()
		for {
			select {
			case block := <-f.events:
				_, _ = io.WriteString(w, block)
				w.(http.Flusher).Flush()
			case <-f.drop:
				return
			case <-r.Context().Done():
				return
			}
		}
	})
	mux.HandleFunc("POST /pending/{id}/{verb}", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.posted <- post{r.URL.Path, string(b)}
		_, _ = io.WriteString(w, `{"status":"recorded"}`)
	})
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f, sock
}

func (f *fakeApprovals) feed(kind, id, data string) {
	f.events <- "id: " + id + "\nevent: " + kind + "\ndata: " + data + "\n\n"
}

type hostCall struct {
	Method string
	Params map[string]any
}

// hostSim plays the AoE host for a worker running in this process: it answers
// the worker's requests, records them, and can send the worker notifications.
type hostSim struct {
	calls   chan hostCall
	to      io.Writer
	history []hostCall // everything await has seen, oldest first
}

func startHostSim(t *testing.T, values map[string]string) *hostSim {
	t.Helper()
	workerOutR, workerOutW := io.Pipe()
	hostOutR, hostOutW := io.Pipe()
	conn := jsonrpc.NewConn(workerOutW)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	svc, _, _ := wire(conn, func(string) string { return "" }, logger)
	svc.After = func(time.Duration) <-chan time.Time { // reconnect at once
		c := make(chan time.Time, 1)
		c <- time.Now()
		return c
	}
	go svc.Run(ctx)
	go func() { _ = conn.Serve(ctx, hostOutR) }()
	h := &hostSim{calls: make(chan hostCall, 1000), to: hostOutW}
	kv := testkv.New()
	scanErr := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(workerOutR)
		defer func() { scanErr <- sc.Err() }()
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			var m struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params map[string]any  `json:"params"`
			}
			if json.Unmarshal(sc.Bytes(), &m) != nil || m.Method == "" {
				continue
			}
			h.calls <- hostCall{m.Method, m.Params}
			result := `{"ok":true}`
			switch m.Method {
			case "config.get":
				v, ok := values[m.Params["key"].(string)]
				if !ok {
					v = "null"
				}
				result = `{"value":` + v + `,"revision":1}`
			case "sessions.list":
				result = `{"sessions":[{"id":"sess-a","title":"Refactor billing"}]}`
			default:
				raw, _ := json.Marshal(m.Params)
				var p struct {
					Key      string          `json:"key"`
					Value    json.RawMessage `json:"value"`
					Expected json.RawMessage `json:"expected"`
				}
				_ = json.Unmarshal(raw, &p)
				if res, ok := kv.Answer(m.Method, p.Key, p.Value, p.Expected); ok {
					result = res
				}
			}
			_, _ = io.WriteString(hostOutW, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+result+"}\n")
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = hostOutW.Close()
		_ = workerOutW.Close()
		select {
		case err := <-scanErr:
			if err != nil {
				t.Errorf("scan worker stdout: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the host simulator did not stop")
		}
	})
	return h
}

// await returns the first call matching ok, looking at what the worker already
// sent before waiting for more.
func (h *hostSim) await(t *testing.T, what string, ok func(hostCall) bool) hostCall {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for i := 0; ; {
		for ; i < len(h.history); i++ {
			if ok(h.history[i]) {
				return h.history[i]
			}
		}
		select {
		case c := <-h.calls:
			h.history = append(h.history, c)
		case <-timeout:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func slotPush(slot string) func(hostCall) bool {
	return func(c hostCall) bool { return c.Method == "ui.state.set" && c.Params["slot"] == slot }
}

// pageWithApprovals matches a page push that already lists a waiting approval;
// the page is also pushed empty when the stream connects, before any snapshot.
func pageWithApprovals(c hostCall) bool {
	if !slotPush("page")(c) {
		return false
	}
	p, _ := c.Params["payload"].(map[string]any)
	l, _ := p["pending"].([]any)
	return len(l) > 0
}

func (h *hostSim) notify(t *testing.T, method, params string) {
	t.Helper()
	if _, err := io.WriteString(h.to, `{"jsonrpc":"2.0","method":"`+method+`","params":`+params+"}\n"); err != nil {
		t.Fatal(err)
	}
}

const e2eSnapshot = `{"reset":false,"pending":[{"id":"a1","session_id":"gk1","session_label":"aoe:sess-a","tool":"mcp:ha/ha_restart","facts":{"server":"ha","tool":"ha_restart","arguments":"{}"},"tier":2,"rule":"mcp_default","url":"https://gate.example.com/p/a1","requested_at":"2026-10-28T11:59:00Z","expires_at":"2099-10-28T12:09:00Z"}]}`

func TestWorkerFollowsGatekeeperAndPushesTheApprovalSurfaces(t *testing.T) {
	gk, sock := startFakeApprovals(t)
	sockJSON, _ := json.Marshal(sock)
	h := startHostSim(t, map[string]string{"admin_socket": string(sockJSON)})
	gk.feed("snapshot", "500", e2eSnapshot)

	hdr := h.await(t, "the header chip", slotPush("header-start"))
	if hdr.Params["payload"].(map[string]any)["text"] != "1 pending" {
		t.Fatalf("%+v", hdr)
	}
	pane := h.await(t, "the session pane", slotPush("pane"))
	if pane.Params["session_id"] != "sess-a" {
		t.Fatalf("%+v", pane)
	}
	h.await(t, "the page state", slotPush("page"))
	toast := h.await(t, "the toast", func(c hostCall) bool { return c.Method == "ui.notify" })
	if toast.Params["body"] != "Refactor billing: ha · ha_restart" {
		t.Fatalf("%+v", toast)
	}
}

func TestWorkerNeverDecides(t *testing.T) {
	gk, sock := startFakeApprovals(t)
	sockJSON, _ := json.Marshal(sock)
	h := startHostSim(t, map[string]string{"admin_socket": string(sockJSON)})
	gk.feed("snapshot", "500", e2eSnapshot)
	page := h.await(t, "the page state with the approval", pageWithApprovals)
	item := page.Params["payload"].(map[string]any)["pending"].([]any)[0].(map[string]any)
	if item["url"] != "https://gate.example.com/p/a1" {
		t.Fatalf("page item url %v", item["url"])
	}

	for _, method := range []string{"approval.arm", "approval.approve", "approval.deny"} {
		h.notify(t, method, `{"id":"a1","session_id":"sess-a","confirmed":true,"reason":"not now"}`)
	}
	gk.feed("decided", "501", `{"id":"a1","session_id":"gk1","outcome":"approved","channel":"web:yubikey","at":"2026-10-28T12:00:05Z"}`)
	h.await(t, "the header chip to go", func(c hostCall) bool { return c.Method == "ui.state.remove" && c.Params["slot"] == "header-start" })
	select {
	case p := <-gk.posted:
		t.Fatalf("the worker sent a decision to gatekeeper: %+v", p)
	default:
	}
}

func TestWorkerResumesTheStreamAfterItDrops(t *testing.T) {
	gk, sock := startFakeApprovals(t)
	sockJSON, _ := json.Marshal(sock)
	h := startHostSim(t, map[string]string{"admin_socket": string(sockJSON)})
	if got := <-gk.opened; got != "" {
		t.Fatalf("first connect sent Last-Event-ID %q", got)
	}
	gk.feed("snapshot", "700", e2eSnapshot)
	h.await(t, "the page state with the approval", pageWithApprovals)

	gk.drop <- struct{}{} // the server ends the stream
	h.await(t, "the offline chip", func(c hostCall) bool {
		return c.Method == "ui.state.set" && c.Params["slot"] == "header-start" &&
			c.Params["payload"].(map[string]any)["text"] == "approvals offline"
	})
	select {
	case got := <-gk.opened:
		if got != "700" {
			t.Fatalf("reconnect sent Last-Event-ID %q, want 700", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the worker never reconnected")
	}
}

func TestWorkerOpensGatekeepersPageOnRequest(t *testing.T) {
	gk, sock := startFakeApprovals(t)
	sockJSON, _ := json.Marshal(sock)
	h := startHostSim(t, map[string]string{"admin_socket": string(sockJSON)})
	gk.feed("snapshot", "500", e2eSnapshot)
	h.await(t, "the page state with the approval", pageWithApprovals)

	h.notify(t, "approval.open", `{"id":"a1","url":"https://evil.example/p/a1"}`)
	open := h.await(t, "the click-to-open request", func(c hostCall) bool { return c.Method == "ui.open_url" })
	if open.Params["url"] != "https://gate.example.com/p/a1" {
		t.Fatalf("%+v", open.Params)
	}
}

func TestWorkerShowsHumanActionsAndOpensTheirPage(t *testing.T) {
	gk, sock := startFakeApprovals(t)
	sockJSON, _ := json.Marshal(sock)
	h := startHostSim(t, map[string]string{"admin_socket": string(sockJSON)})
	gk.feed("snapshot", "500", `{"reset":false,"pending":[],"actions":[{"id":"0123456789ab","kind":"oauth_login","summary":"kubectl-oidc_login needs a browser login","created_at":"2026-10-28T11:59:00Z","expires_at":"2099-10-28T12:09:00Z","url":"https://gate.example.com/act/0123456789ab"}]}`)

	chip := h.await(t, "the actions chip", func(c hostCall) bool {
		return slotPush("header-start")(c) && c.Params["id"] == "actions"
	})
	if chip.Params["payload"].(map[string]any)["text"] != "1 action needed" {
		t.Fatalf("%+v", chip)
	}
	h.await(t, "the page state with the action", func(c hostCall) bool {
		if !slotPush("page")(c) {
			return false
		}
		l, _ := c.Params["payload"].(map[string]any)["actions"].([]any)
		return len(l) == 1
	})

	h.notify(t, "action.open", `{"id":"0123456789ab","url":"https://evil.example/act/0123456789ab"}`)
	open := h.await(t, "the click-to-open request", func(c hostCall) bool { return c.Method == "ui.open_url" })
	if open.Params["url"] != "https://gate.example.com/act/0123456789ab" {
		t.Fatalf("%+v", open.Params)
	}

	gk.feed("action_done", "501", `{"id":"0123456789ab","kind":"oauth_login","outcome":"done","at":"2026-10-28T12:00:05Z"}`)
	h.await(t, "the actions chip to go", func(c hostCall) bool {
		return c.Method == "ui.state.remove" && c.Params["slot"] == "header-start" && c.Params["id"] == "actions"
	})
}

func TestWorkerPushesStatusBarChipsOnlyWhileSomethingWaits(t *testing.T) {
	gk, sock := startFakeApprovals(t)
	sockJSON, _ := json.Marshal(sock)
	h := startHostSim(t, map[string]string{"admin_socket": string(sockJSON)})
	gk.feed("snapshot", "500", e2eSnapshot)
	chip := h.await(t, "the status-bar pending chip", func(c hostCall) bool {
		return slotPush("status-bar")(c) && c.Params["id"] == "pending"
	})
	if chip.Params["payload"].(map[string]any)["text"] != "1 pending" {
		t.Fatalf("%+v", chip)
	}
	gk.feed("decided", "501", `{"id":"a1","session_id":"gk1","outcome":"approved","channel":"web:yubikey","at":"2026-10-28T12:00:05Z"}`)
	h.await(t, "the status-bar pending chip to go", func(c hostCall) bool {
		return c.Method == "ui.state.remove" && c.Params["slot"] == "status-bar" && c.Params["id"] == "pending"
	})
}
