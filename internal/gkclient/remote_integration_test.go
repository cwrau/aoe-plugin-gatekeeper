package gkclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

type liveProxy struct {
	c    *Remote
	mcp  string
	work string
}

func liveRemote(t *testing.T) liveProxy {
	t.Helper()
	sock, mcp, work := os.Getenv("GK_REMOTE_ADMIN_SOCKET"), os.Getenv("GK_REMOTE_MCP_URL"), os.Getenv("GK_REMOTE_WORKDIR")
	if sock == "" || mcp == "" || work == "" {
		t.Skip("set GK_REMOTE_ADMIN_SOCKET, GK_REMOTE_MCP_URL and GK_REMOTE_WORKDIR to run against a real remote proxy")
	}
	return liveProxy{c: NewRemote(sock), mcp: mcp, work: work}
}

func (p liveProxy) post(t *testing.T, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("POST", p.mcp+path, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const listTools = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`

func patient(f func() error) error {
	deadline := time.Now().Add(40 * time.Second)
	for {
		err := f()
		var se *StatusError
		if !errors.As(err, &se) || se.Code != 429 || time.Now().After(deadline) {
			return err
		}
		time.Sleep(3 * time.Second)
	}
}

func (p liveProxy) register(t *testing.T, label string, expires time.Duration) (string, string) {
	t.Helper()
	var id, tok string
	err := patient(func() (err error) {
		id, tok, err = p.c.Register(context.Background(), label, "ignored-profile", []pathmap.Pair{{Container: "/workspace/x", Host: p.work}}, expires, false)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.c.Revoke(context.Background(), id) })
	return id, tok
}

func TestLiveRemoteSessionLifecycle(t *testing.T) {
	p := liveRemote(t)
	ctx := context.Background()
	id, tok := p.register(t, "aoe:live-1", 3*time.Hour)

	list, err := p.c.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range list {
		found = found || (s.ID == id && s.Label == "aoe:live-1")
	}
	if !found {
		t.Fatalf("session %s not listed: %+v", id, list)
	}

	if code, body := p.post(t, "/mcp", tok, listTools); code != 200 || !strings.Contains(body, "git_commit") {
		t.Fatalf("core tools: %d %.200s", code, body)
	}
	if code, _ := p.post(t, "/mcp/fixture", tok, listTools); code != 404 {
		t.Fatalf("an upstream the session has not named must be 404, got %d", code)
	}

	defs := map[string]rewrite.Server{"fixture": {Name: "fixture", Type: "stdio", Command: "secret-cmd", Env: map[string]string{"T": "secret-env"}}}
	if err := patient(func() error { return p.c.SetUpstreams(ctx, id, defs) }); err != nil {
		t.Fatal(err)
	}
	if code, _ := p.post(t, "/mcp/fixture", tok, listTools); code == 404 || code == 401 {
		t.Fatalf("a named upstream must be routed with the unchanged local token, got %d", code)
	}
	if code, _ := p.post(t, "/mcp", tok, listTools); code != 200 {
		t.Fatalf("the token must survive the upstream change: %d", code)
	}

	bad := map[string]rewrite.Server{"fixture": {Name: "fixture"}, "nope": {Name: "nope"}}
	err = patient(func() error { return p.c.SetUpstreams(ctx, id, bad) })
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 422 || !strings.Contains(se.Msg, "unknown upstream") {
		t.Fatalf("unknown name: %v", err)
	}
	if strings.Contains(err.Error(), "nope") {
		t.Fatalf("the error must not name values: %v", err)
	}
	if code, _ := p.post(t, "/mcp/fixture", tok, listTools); code == 404 || code == 401 {
		t.Fatalf("a refused change must leave the set as it was, got %d", code)
	}

	if err := patient(func() error { return p.c.SetUpstreams(ctx, id, nil) }); err != nil {
		t.Fatalf("an empty set: %v", err)
	}
	if code, _ := p.post(t, "/mcp/fixture", tok, listTools); code != 404 {
		t.Fatalf("after an empty set the upstream is gone, got %d", code)
	}

	if err := p.c.Revoke(ctx, id); err != nil {
		t.Fatal(err)
	}
	if code, _ := p.post(t, "/mcp", tok, listTools); code != 401 {
		t.Fatalf("a revoked token must be refused, got %d", code)
	}
	if err := p.c.Revoke(ctx, id); err != nil {
		t.Fatalf("revoking twice is fine: %v", err)
	}
	if err := p.c.SetUpstreams(ctx, id, nil); err == nil {
		t.Fatal("upstreams of a revoked session must fail")
	}
}

func TestLiveRemoteRegisterRequestBodiesAreAccepted(t *testing.T) {
	p := liveRemote(t)
	ctx := context.Background()
	if _, _, err := p.c.Register(ctx, "aoe:bad", "", []pathmap.Pair{{Container: "/workspace/x", Host: "relative/path"}}, time.Hour, false); err == nil {
		t.Fatal("a relative host path must be refused")
	}
	if _, _, err := p.c.Register(ctx, "aoe:bad", "", nil, time.Hour, false); err == nil {
		t.Fatal("no path map must be refused")
	}
}

func TestLiveRemoteSessionLifetimeIsCappedAndExpires(t *testing.T) {
	p := liveRemote(t)
	ctx := context.Background()
	rawOnce := func(body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest("POST", "http://gatekeeper/sessions", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := p.c.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		b, _ := io.ReadAll(resp.Body)
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("%v: %.200s", err, b)
		}
		return resp.StatusCode, out
	}
	raw := func(body string) map[string]any {
		t.Helper()
		deadline := time.Now().Add(40 * time.Second)
		for {
			code, out := rawOnce(body)
			if code == 429 && time.Now().Before(deadline) {
				time.Sleep(3 * time.Second)
				continue
			}
			if id, ok := out["id"].(string); ok {
				t.Cleanup(func() { _ = p.c.Revoke(ctx, id) })
			}
			return out
		}
	}
	capped := raw(`{"label":"aoe:cap","path_map":[{"container":"/workspace/x","host":"` + p.work + `"}],"expires_in":"720h0m0s"}`)
	at, _ := time.Parse(time.RFC3339, capped["expires_at"].(string))
	if d := time.Until(at); d <= 0 || d > 2*time.Hour+time.Minute {
		t.Fatalf("a 720h request must be cut to the host's session_ttl (2h): expires_at %v", capped["expires_at"])
	}

	id, tok := p.register(t, "aoe:short", 2*time.Second)
	if code, _ := p.post(t, "/mcp", tok, listTools); code != 200 {
		t.Fatalf("fresh short session: %d", code)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		code, _ := p.post(t, "/mcp", tok, listTools)
		if code == 401 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("an expired session still answers %d", code)
		}
		time.Sleep(500 * time.Millisecond)
	}
	list, err := p.c.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.ID == id {
			t.Logf("expired session %s is still listed (the sweep by label will revoke it on the next launch)", id)
		}
	}
}

func TestLiveRemoteRegisterNamedCreatesOneSessionWithTheUpstreams(t *testing.T) {
	p := liveRemote(t)
	ctx := context.Background()
	paths := []pathmap.Pair{{Container: "/workspace/x", Host: p.work}}
	var id, tok string
	if err := patient(func() (err error) {
		id, tok, err = p.c.RegisterNamed(ctx, "aoe:named", "", paths, time.Hour, []string{"fixture"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.c.Revoke(ctx, id) })
	if code, _ := p.post(t, "/mcp/fixture", tok, listTools); code == 404 || code == 401 {
		t.Fatalf("the upstream named at registration must be routed, got %d", code)
	}
	err := patient(func() error {
		_, _, err := p.c.RegisterNamed(ctx, "aoe:named-bad", "", paths, time.Hour, []string{"fixture", "nope"})
		return err
	})
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 422 || !strings.Contains(se.Msg, "unknown upstream") || strings.Contains(err.Error(), "nope") {
		t.Fatalf("an unknown name at registration: %v", err)
	}
	list, err := p.c.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.Label == "aoe:named-bad" {
			t.Fatalf("a refused registration must not leave a session: %+v", s)
		}
	}
}
