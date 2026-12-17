package gkclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

func socketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func fake(t *testing.T, h http.Handler) *Client {
	t.Helper()
	sock := socketPath(t, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return New(sock)
}

func TestRegisterSendsBodyAndParsesToken(t *testing.T) {
	var got map[string]any
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/sessions" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s %s %s", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"abc","token":"tok"}`))
	}))
	id, tok, err := c.Register(context.Background(), "aoe:s1", "dev", []pathmap.Pair{{Container: "/workspace/x", Host: "/h/x"}}, 720*time.Hour, true)
	if err != nil || id != "abc" || tok != "tok" {
		t.Fatalf("%q %q %v", id, tok, err)
	}
	if got["label"] != "aoe:s1" || got["profile"] != "dev" || got["expires_in"] != "720h0m0s" || got["sandboxed"] != true {
		t.Fatalf("%v", got)
	}
	pm := got["path_map"].([]any)[0].(map[string]any)
	if pm["container"] != "/workspace/x" || pm["host"] != "/h/x" {
		t.Fatalf("%v", pm)
	}
	if _, _, err := c.Register(context.Background(), "aoe:h1", "dev", []pathmap.Pair{{Container: "/h/x", Host: "/h/x"}}, time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if v, has := got["sandboxed"]; !has || v != false {
		t.Fatalf("a host session must say sandboxed false, not leave it to gatekeeper's default: %v", got)
	}
}

func TestSetUpstreamsBodyHasNoNameField(t *testing.T) {
	var body string
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" || r.URL.Path != "/sessions/abc/upstreams" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = w.Write([]byte(`[]`))
	}))
	err := c.SetUpstreams(context.Background(), "abc", map[string]rewrite.Server{
		"ha": {Name: "ha", Type: "stdio", Command: "uvx", Env: map[string]string{"T": "v"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	if _, has := m["ha"]["name"]; has || m["ha"]["command"] != "uvx" {
		t.Fatalf("body %s", body)
	}
}

func TestSetUpstreamsEmptyIsObjectNotNull(t *testing.T) {
	var body string
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = w.Write([]byte(`[]`))
	}))
	if err := c.SetUpstreams(context.Background(), "abc", nil); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(body) != "{}" {
		t.Fatalf("body %q", body)
	}
}

func TestStatusErrorCarriesGatekeeperMessageOnly(t *testing.T) {
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"upstream ha: bad definition"}`))
	}))
	err := c.SetUpstreams(context.Background(), "abc", map[string]rewrite.Server{"ha": {Name: "ha", Env: map[string]string{"T": "SECRET"}}})
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 400 || se.Msg != "upstream ha: bad definition" || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("%v", err)
	}
}

func TestListAndRevoke(t *testing.T) {
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/sessions":
			_, _ = w.Write([]byte(`[{"id":"a","label":"aoe:s1"},{"id":"b","label":"other"}]`))
		case r.Method == "DELETE" && r.URL.Path == "/sessions/dead":
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"no such session"}`))
		case r.Method == "DELETE" && r.URL.Path == "/sessions/a":
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	l, err := c.List(context.Background())
	if err != nil || len(l) != 2 || l[0] != (Session{ID: "a", Label: "aoe:s1"}) {
		t.Fatalf("%v %v", l, err)
	}
	if err := c.Revoke(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(context.Background(), "dead"); err != nil {
		t.Fatalf("404 must count as success: %v", err)
	}
}

func TestDialFailureIsAnError(t *testing.T) {
	c := New(filepath.Join(t.TempDir(), "missing.sock"))
	if _, err := c.List(context.Background()); err == nil {
		t.Fatal("want error")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits atomic.Int32
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/sessions" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		t.Errorf("redirect followed to %s", r.URL.Path)
	}))
	_, err := c.List(context.Background())
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusFound || hits.Load() != 1 {
		t.Fatalf("%v hits=%d", err, hits.Load())
	}
}

func TestOversizedResponseIsRejected(t *testing.T) {
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[]"))
		_, _ = w.Write([]byte(strings.Repeat(" ", maxResponse+10)))
	}))
	l, err := c.List(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exceeds") || strings.Contains(err.Error(), "[]") {
		t.Fatalf("want size error, got %v %v", l, err)
	}
}

func TestInvalidIDsFailWithoutRequest(t *testing.T) {
	var hits atomic.Int32
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	for _, id := range []string{"", "..", ".", "abc/upstreams", "ABC", "a%2fb", strings.Repeat("a", 65)} {
		if err := c.Revoke(context.Background(), id); err == nil {
			t.Errorf("Revoke(%q) want error", id)
		}
		if err := c.SetUpstreams(context.Background(), id, nil); err == nil {
			t.Errorf("SetUpstreams(%q) want error", id)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("server saw %d requests", hits.Load())
	}
}
