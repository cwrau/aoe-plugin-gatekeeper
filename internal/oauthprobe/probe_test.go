package oauthprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

func bearer(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://x/.well-known/oauth-protected-resource"`)
	w.WriteHeader(http.StatusUnauthorized)
}

func TestProbeFindsServersAskingForAnOAuthLogin(t *testing.T) {
	var gotMethod, gotAccept, gotKey atomic.Value
	oauth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod.Store(r.Method)
		gotAccept.Store(r.Header.Get("Accept"))
		gotKey.Store(r.Header.Get("X-Team"))
		bearer(w, r)
	}))
	defer oauth.Close()
	sse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("sse probe used %s", r.Method)
		}
		bearer(w, r)
	}))
	defer sse.Close()
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer open.Close()
	basic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer basic.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, oauth.URL, http.StatusFound)
	}))
	defer redirect.Close()

	p := New()
	got := p.Probe(context.Background(), []rewrite.Server{
		{Name: "oauth", Type: "http", URL: oauth.URL, Headers: map[string]string{"X-Team": "t1"}},
		{Name: "sse", Type: "sse", URL: sse.URL},
		{Name: "open", Type: "http", URL: open.URL},
		{Name: "basic", Type: "http", URL: basic.URL},
		{Name: "redirect", Type: "http", URL: redirect.URL},
		{Name: "down", Type: "http", URL: "http://127.0.0.1:1/mcp"},
	})
	if !got["oauth"] || !got["sse"] || got["open"] || got["basic"] || got["redirect"] || got["down"] || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	if gotMethod.Load() != http.MethodPost || gotKey.Load() != "t1" {
		t.Fatalf("method %v header %v", gotMethod.Load(), gotKey.Load())
	}
}

func TestProbeResultsAreCached(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		bearer(w, r)
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	p := New()
	p.now = func() time.Time { return now }
	s := []rewrite.Server{{Name: "a", Type: "http", URL: srv.URL}}
	p.Probe(context.Background(), s)
	if got := p.Probe(context.Background(), s); !got["a"] || hits.Load() != 1 {
		t.Fatalf("%v hits %d", got, hits.Load())
	}
	now = now.Add(ttl + time.Second)
	p.Probe(context.Background(), s)
	if hits.Load() != 2 {
		t.Fatalf("hits %d", hits.Load())
	}
}

func TestAFailedProbeIsRetriedSoon(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var up atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		bearer(w, r)
	}))
	defer srv.Close()
	p := New()
	p.now = func() time.Time { return now }
	s := []rewrite.Server{{Name: "a", Type: "http", URL: srv.URL}}
	if p.Probe(context.Background(), s)["a"] {
		t.Fatal("a 502 is no login prompt")
	}
	up.Store(true)
	now = now.Add(errTTL + time.Second)
	if !p.Probe(context.Background(), s)["a"] {
		t.Fatal("the answer after recovery counts")
	}
}

func TestProbeStopsAtTheDeadline(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	p := New()
	p.timeout = 100 * time.Millisecond
	start := time.Now()
	got := p.Probe(context.Background(), []rewrite.Server{{Name: "a", Type: "http", URL: srv.URL}, {Name: "b", Type: "sse", URL: srv.URL}})
	if len(got) != 0 || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %s", got, time.Since(start))
	}
}
