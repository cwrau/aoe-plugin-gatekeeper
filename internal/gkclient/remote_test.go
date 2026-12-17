package gkclient

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

type tape struct {
	mu   sync.Mutex
	reqs []string
}

func (p *tape) add(r *http.Request, body string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, r.Method+" "+r.URL.Path+" "+body)
}

func (p *tape) all() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.reqs, "\n")
}

func fakeRemote(t *testing.T, h func(w http.ResponseWriter, r *http.Request, body string)) (*Remote, *tape) {
	t.Helper()
	sock := socketPath(t, "r.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	rec := &tape{}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec.add(r, string(b))
		h(w, r, string(b))
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return NewRemote(sock), rec
}

func TestRemoteSetUpstreamsSendsNamesAndNothingElse(t *testing.T) {
	c, rec := fakeRemote(t, func(w http.ResponseWriter, _ *http.Request, _ string) { w.WriteHeader(http.StatusNoContent) })
	err := c.SetUpstreams(context.Background(), "abc", map[string]rewrite.Server{
		"ha": {Name: "ha", Type: "stdio", Command: "uvx", Args: []string{"ha-mcp"}, Env: map[string]string{"HA_TOKEN": "s3cr3t-value"}},
		"cf": {Name: "cf", Type: "http", URL: "https://example.test/mcp", Headers: map[string]string{"Authorization": "Bearer s3cr3t-header"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rec.all(), `PUT /sessions/abc/upstreams {"names":["cf","ha"]}`; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	for _, bad := range []string{"s3cr3t", "uvx", "ha-mcp", "example.test", "Bearer"} {
		if strings.Contains(rec.all(), bad) {
			t.Errorf("a %d-byte definition value reached the remote proxy", len(bad))
		}
	}
}

func TestRemoteSetUpstreamsWithNoServersSendsAnEmptyList(t *testing.T) {
	c, rec := fakeRemote(t, func(w http.ResponseWriter, _ *http.Request, _ string) { w.WriteHeader(http.StatusNoContent) })
	if err := c.SetUpstreams(context.Background(), "abc", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := rec.all(), `PUT /sessions/abc/upstreams {"names":[]}`; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRemoteRegisterSendsNoProfileAndTheProxyAnswerIsParsed(t *testing.T) {
	c, rec := fakeRemote(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		_, _ = w.Write([]byte(`{"id":"0123456789abcdef","token":"tok","expires_at":"2026-12-03T00:00:00Z","upstreams":[]}`))
	})
	id, tok, err := c.Register(context.Background(), "aoe:s1", "dev", []pathmap.Pair{{Container: "/workspace/x", Host: "/h/x"}}, 24*time.Hour, false)
	if err != nil || id != "0123456789abcdef" || tok != "tok" {
		t.Fatalf("%q %q %v", id, tok, err)
	}
	var body map[string]any
	line := rec.all()
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "POST /sessions ")), &body); err != nil {
		t.Fatalf("%v: %q", err, line)
	}
	if _, has := body["profile"]; has {
		t.Fatalf("a remote host's profile is decided on the main gatekeeper: %v", body)
	}
	if _, has := body["sandboxed"]; has {
		t.Fatalf("the remote admin socket does not take sandboxed: %v", body)
	}
	if body["label"] != "aoe:s1" || body["expires_in"] != "24h0m0s" {
		t.Fatalf("%v", body)
	}
}

func TestRemoteListAndRevokeUseTheSameRoutes(t *testing.T) {
	c, rec := fakeRemote(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.Method == "GET" {
			_, _ = w.Write([]byte(`[{"id":"ab","label":"aoe:s1"}]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	got, err := c.List(context.Background())
	if err != nil || len(got) != 1 || got[0].Label != "aoe:s1" {
		t.Fatalf("%v %v", got, err)
	}
	if err := c.Revoke(context.Background(), "ab"); err != nil {
		t.Fatalf("an unknown session counts as revoked: %v", err)
	}
	if !strings.Contains(rec.all(), "DELETE /sessions/ab") {
		t.Fatal(rec.all())
	}
}

func TestRemoteRegisterNamedSendsTheNamesWithTheRegistration(t *testing.T) {
	c, rec := fakeRemote(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		_, _ = w.Write([]byte(`{"id":"0123456789abcdef","token":"tok"}`))
	})
	if _, _, err := c.RegisterNamed(context.Background(), "aoe:s1", "", []pathmap.Pair{{Container: "/w", Host: "/h"}}, time.Hour, []string{"cf", "ha"}); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Upstreams []string `json:"upstreams"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(rec.all(), "POST /sessions ")), &body); err != nil {
		t.Fatal(err)
	}
	if strings.Join(body.Upstreams, ",") != "cf,ha" {
		t.Fatalf("%q", rec.all())
	}
}
