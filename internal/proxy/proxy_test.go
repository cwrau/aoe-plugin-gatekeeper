package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
)

type fakeTokens map[string]string

func (f fakeTokens) Get(_ context.Context, id string) (string, bool, error) {
	t, ok := f[id]
	return t, ok, nil
}

type errTokens struct{}

func (errTokens) Get(context.Context, string) (string, bool, error) {
	return "", false, errors.New("store down")
}

type seen struct {
	Method string
	Path   string
	Auth   string
	Accept string
	Origin string
	Body   map[string]any
}

// gk is a stand-in for gatekeeper's MCP listener: it records requests and
// answers with the configured handler.
type gk struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []seen
	n    atomic.Int32
}

func newGK(t *testing.T, h func(w http.ResponseWriter, r *http.Request, body map[string]any)) *gk {
	t.Helper()
	g := &gk{}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.n.Add(1)
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		g.mu.Lock()
		g.reqs = append(g.reqs, seen{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Accept"), r.Header.Get("Origin"), body})
		g.mu.Unlock()
		h(w, r, body)
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gk) last() seen {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reqs[len(g.reqs)-1]
}

// sse answers like gatekeeper: a text/event-stream with one message event.
func sse(w http.ResponseWriter, id any, result any) {
	w.Header().Set("Content-Type", "text/event-stream")
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
}

func newProxy(g *gk, toks TokenSource) *Proxy {
	return New(toks, func(context.Context) (string, error) { return g.srv.URL, nil })
}

func params(t *testing.T, m map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestListForwardsToTheUpstreamEndpointWithTheSessionsToken(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		sse(w, body["id"], map[string]any{"tools": []any{map[string]any{"name": "ha_get_state"}}})
	})
	res, err := newProxy(g, fakeTokens{"s1": "tok-s1"}).List(context.Background(), params(t, map[string]any{"server": "ha", "session_id": "s1", "cursor": "c2"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, res); got != `{"tools":[{"name":"ha_get_state"}]}` {
		t.Fatalf("result: %s", got)
	}
	r := g.last()
	if r.Method != "POST" || r.Path != "/mcp/ha" || r.Auth != "Bearer tok-s1" {
		t.Fatalf("request: %+v", r)
	}
	if !strings.Contains(r.Accept, "application/json") || !strings.Contains(r.Accept, "text/event-stream") {
		t.Fatalf("accept: %q", r.Accept)
	}
	if r.Origin != "" {
		t.Fatalf("gatekeeper refuses requests with an Origin header, got %q", r.Origin)
	}
	if r.Body["method"] != "tools/list" || asJSON(t, r.Body["params"]) != `{"cursor":"c2"}` {
		t.Fatalf("body: %+v", r.Body)
	}
}

func TestCoreServerGoesToTheBareMCPPath(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		sse(w, body["id"], map[string]any{"tools": []any{}})
	})
	if _, err := newProxy(g, fakeTokens{"s1": "t"}).List(context.Background(), params(t, map[string]any{"server": "gatekeeper", "session_id": "s1"})); err != nil {
		t.Fatal(err)
	}
	if p := g.last().Path; p != "/mcp" {
		t.Fatalf("path %q", p)
	}
}

func TestCallForwardsNameAndArgumentsAndReturnsErrorResultsUntouched(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		sse(w, body["id"], map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": "denied by policy"}}})
	})
	res, err := newProxy(g, fakeTokens{"s1": "t"}).Call(context.Background(), params(t, map[string]any{
		"server": "ha", "session_id": "s1", "name": "ha_restart", "arguments": map[string]any{"force": true}}))
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, res); got != `{"content":[{"text":"denied by policy","type":"text"}],"isError":true}` {
		t.Fatalf("result: %s", got)
	}
	b := g.last().Body
	if b["method"] != "tools/call" || asJSON(t, b["params"]) != `{"arguments":{"force":true},"name":"ha_restart"}` {
		t.Fatalf("body: %+v", b)
	}
}

func TestPlainJSONResponseIsAccepted(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": body["id"], "result": map[string]any{"tools": []any{}}})
	})
	res, err := newProxy(g, fakeTokens{"s1": "t"}).List(context.Background(), params(t, map[string]any{"server": "ha", "session_id": "s1"}))
	if err != nil || asJSON(t, res) != `{"tools":[]}` {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

func TestRejectedBeforeAnyRequest(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		sse(w, body["id"], map[string]any{})
	})
	p := newProxy(g, fakeTokens{"s1": "t"})
	cases := map[string]map[string]any{
		"no session id":     {"server": "ha", "session_id": nil},
		"unknown session":   {"server": "ha", "session_id": "ghost"},
		"bad session id":    {"server": "ha", "session_id": "../x"},
		"path in server":    {"server": "ha/../x", "session_id": "s1"},
		"upper case server": {"server": "HA", "session_id": "s1"},
		"empty server":      {"server": "", "session_id": "s1"},
		"core look-alike":   {"server": "gatekeeper/x", "session_id": "s1"},
	}
	for name, c := range cases {
		if _, err := p.List(context.Background(), params(t, c)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := p.Call(context.Background(), params(t, map[string]any{"server": "ha", "session_id": "s1"})); err == nil {
		t.Error("call without a tool name: want error")
	}
	if _, err := p.List(context.Background(), json.RawMessage(`not json`)); err == nil {
		t.Error("malformed params: want error")
	}
	if n := g.n.Load(); n != 0 {
		t.Fatalf("%d requests reached gatekeeper", n)
	}
}

func TestFailuresHaveFixedTextAndNeverEchoUpstreamOrToken(t *testing.T) {
	const secret = "UPSTREAM-SECRET"
	handlers := map[string]func(w http.ResponseWriter, r *http.Request, body map[string]any){
		"http 401": func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			http.Error(w, secret, http.StatusUnauthorized)
		},
		"http 500": func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			http.Error(w, secret, http.StatusInternalServerError)
		},
		"rpc error": func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": body["id"], "error": map[string]any{"code": -1, "message": secret}})
		},
		"garbage": func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, secret)
		},
		"empty stream": func(w http.ResponseWriter, _ *http.Request, _ map[string]any) {
			w.Header().Set("Content-Type", "text/event-stream")
		},
	}
	for name, h := range handlers {
		g := newGK(t, h)
		_, err := newProxy(g, fakeTokens{"s1": "TOKEN-VALUE"}).List(context.Background(), params(t, map[string]any{"server": "ha", "session_id": "s1"}))
		if err == nil {
			t.Errorf("%s: want error", name)
			continue
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "TOKEN-VALUE") {
			t.Errorf("%s: leaked into %q", name, err)
		}
	}
}

func TestTokenStoreFailureIsAnErrorNotAnUnknownSession(t *testing.T) {
	g := newGK(t, func(http.ResponseWriter, *http.Request, map[string]any) {})
	_, err := newProxy(g, errTokens{}).List(context.Background(), params(t, map[string]any{"server": "ha", "session_id": "s1"}))
	if err == nil || g.n.Load() != 0 {
		t.Fatalf("err=%v requests=%d", err, g.n.Load())
	}
}

func TestOversizedResponseIsRejected(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		sse(w, body["id"], map[string]any{"content": []any{map[string]any{"type": "text", "text": strings.Repeat("x", MaxResult+1)}}})
	})
	if _, err := newProxy(g, fakeTokens{"s1": "t"}).Call(context.Background(), params(t, map[string]any{"server": "ha", "session_id": "s1", "name": "big"})); err == nil {
		t.Fatal("want error for a result over the cap")
	}
}

func TestCallsAreBoundedByTheCeiling(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, r *http.Request, _ map[string]any) { <-r.Context().Done() })
	p := newProxy(g, fakeTokens{"s1": "t"})
	p.Ceiling = 50 * time.Millisecond
	start := time.Now()
	if _, err := p.Call(context.Background(), params(t, map[string]any{"server": "ha", "session_id": "s1", "name": "slow"})); err == nil {
		t.Fatal("want error")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("ceiling not applied")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startConn runs the proxy behind a real jsonrpc.Conn, as the worker does, so
// the host request id reaches the handler and mcp.cancel finds it.
func startConn(t *testing.T, p *Proxy) (send func(string), out *syncBuf) {
	t.Helper()
	pr, pw := io.Pipe()
	out = &syncBuf{}
	c := jsonrpc.NewConn(out)
	p.Register(c)
	done := make(chan struct{})
	go func() { _ = c.Serve(context.Background(), pr); close(done) }()
	t.Cleanup(func() { _ = pw.Close(); <-done })
	return func(line string) { _, _ = io.WriteString(pw, line+"\n") }, out
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestCancelNotificationAbortsTheMatchingCallOnly(t *testing.T) {
	var started, aborted atomic.Int32
	g := newGK(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		started.Add(1)
		select {
		case <-r.Context().Done():
			aborted.Add(1)
		case <-time.After(500 * time.Millisecond):
			sse(w, body["id"], map[string]any{"content": []any{}})
		}
	})
	send, out := startConn(t, newProxy(g, fakeTokens{"s1": "t"}))
	call := `{"jsonrpc":"2.0","id":"h-%d","method":"mcp.tools.call","params":{"server":"ha","session_id":"s1","name":"slow"}}`
	send(fmt.Sprintf(call, 1))
	send(fmt.Sprintf(call, 2))
	eventually(t, "both calls in flight", func() bool { return started.Load() == 2 })
	send(`{"jsonrpc":"2.0","method":"mcp.cancel","params":{"server":"ha","session_id":"s1","request_id":"h-1"}}`)
	eventually(t, "h-1 aborted", func() bool { return aborted.Load() == 1 })
	eventually(t, "both answered", func() bool {
		return strings.Contains(out.String(), `"id":"h-1"`) && strings.Contains(out.String(), `"id":"h-2"`)
	})
	replies := map[string]map[string]json.RawMessage{}
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		var m map[string]json.RawMessage
		_ = json.Unmarshal([]byte(line), &m)
		replies[string(m["id"])] = m
	}
	if replies[`"h-1"`]["error"] == nil {
		t.Errorf("cancelled call must end in an error reply: %v", replies[`"h-1"`])
	}
	if replies[`"h-2"`]["result"] == nil {
		t.Errorf("the other call must still succeed: %v", replies[`"h-2"`])
	}
}

func TestCancelForUnknownRequestIsHarmless(t *testing.T) {
	g := newGK(t, func(http.ResponseWriter, *http.Request, map[string]any) {})
	p := newProxy(g, fakeTokens{})
	p.Cancel(json.RawMessage(`{"server":"ha","session_id":"s1","request_id":"h-99"}`))
	p.Cancel(json.RawMessage(`garbage`))
	if n := p.inflightCount(); n != 0 {
		t.Fatalf("inflight %d", n)
	}
}

func TestInflightIsCleanedUpAfterCompletion(t *testing.T) {
	g := newGK(t, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		sse(w, body["id"], map[string]any{})
	})
	p := newProxy(g, fakeTokens{"s1": "t"})
	send, out := startConn(t, p)
	send(`{"jsonrpc":"2.0","id":"h-1","method":"mcp.tools.list","params":{"server":"ha","session_id":"s1"}}`)
	eventually(t, "answer", func() bool { return strings.Contains(out.String(), `"id":"h-1"`) })
	eventually(t, "cleanup", func() bool { return p.inflightCount() == 0 })
}
