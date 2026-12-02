package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/approvals"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/gkclient"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/testkv"
)

func TestRemoteModeSendsOnlyUpstreamNamesToTheProxy(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	line, _, logs := runWorker(t, map[string]string{
		"mode":         `"remote"`,
		"admin_socket": string(sockJSON),
		"rules":        `[{"match":"fs","mode":"passthrough"}]`,
	}, e2eRequest)
	secretFree(t, "worker log", logs)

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
	if len(reply.Result.Add) != 2 || strings.Join(reply.Result.Drop, ",") != "ha" {
		t.Fatalf("the agent still gets the proxied server and the core entry: %+v", reply.Result)
	}

	reqs := admin.snapshot()
	var got []string
	for _, r := range reqs {
		got = append(got, r.method+" "+r.path)
	}
	want := "GET /sessions|POST /sessions|DELETE /sessions/01d5e55"
	if strings.Join(got, "|") != want {
		t.Fatalf("admin requests: got %q want %q", got, want)
	}
	for _, r := range reqs {
		secretFree(t, r.method+" "+r.path, r.body)
	}
	var post map[string]any
	if err := json.Unmarshal([]byte(reqs[1].body), &post); err != nil {
		t.Fatal(err)
	}
	if _, has := post["profile"]; has || post["label"] != "aoe:sess-1" {
		t.Fatalf("%v", post)
	}
	if ups, _ := json.Marshal(post["upstreams"]); string(ups) != `["ha"]` {
		t.Fatalf("upstreams %s", ups)
	}
}

func TestRemoteModeWithAProfileFailsTheHookWithoutTouchingTheProxy(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	sockJSON, _ := json.Marshal(sock)
	line, _, _ := runWorker(t, map[string]string{"mode": `"remote"`, "admin_socket": string(sockJSON), "profile": `"strict"`}, e2eRequest)
	if !strings.Contains(line, `"error"`) || strings.Contains(line, e2eSecret) {
		t.Fatalf("%d bytes", len(line))
	}
	if n := len(admin.snapshot()); n != 0 {
		t.Fatalf("%d admin requests", n)
	}
}

func approvalsProbe(dials *atomic.Int32) *approvals.Service {
	conn := jsonrpc.NewConn(io.Discard)
	return approvals.NewService(conn, func(context.Context) (approvals.Gatekeeper, error) {
		dials.Add(1)
		return nil, context.Canceled
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestRemoteModeDoesNotFollowApprovals(t *testing.T) {
	var dials atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		runApprovals(ctx, approvalsProbe(&dials), fakeCall(map[string]string{"mode": `"remote"`}, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("remote mode must return at once: approvals are decided on the main gatekeeper's host")
	}
	if dials.Load() != 0 {
		t.Fatalf("dialed %d times", dials.Load())
	}
}

func TestLocalModeFollowsApprovals(t *testing.T) {
	var dials atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runApprovals(ctx, approvalsProbe(&dials), fakeCall(nil, nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	deadline := time.After(5 * time.Second)
	for dials.Load() == 0 {
		select {
		case <-deadline:
			cancel()
			t.Fatal("local mode never dialed")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop with its context")
	}
}

func TestLiveRemoteModeRotatesTheSessionOnEachLaunch(t *testing.T) {
	sock, work := os.Getenv("GK_REMOTE_ADMIN_SOCKET"), os.Getenv("GK_REMOTE_WORKDIR")
	if sock == "" || work == "" {
		t.Skip("set GK_REMOTE_ADMIN_SOCKET and GK_REMOTE_WORKDIR to run against a real remote proxy")
	}
	sockJSON, _ := json.Marshal(sock)
	workJSON, _ := json.Marshal(work)
	request := func(id string) string {
		return `{"jsonrpc":"2.0","id":"` + id + `","method":"mcp.rewrite","params":{"session_id":"sess-live","agent":"claude","sandboxed":true,"profile":null,"cwd":` + string(workJSON) + `,` +
			`"sandbox":{"container_workdir":"/workspace/x","mounts":[{"host":` + string(workJSON) + `,"container":"/workspace/x","read_only":false}]},` +
			`"servers":[{"name":"fixture","type":"stdio","command":"uvx","env":{"T":"` + e2eSecret + `"}}]}}`
	}
	values := map[string]string{"mode": `"remote"`, "admin_socket": string(sockJSON)}
	lines, _, logs := runWorkerSeq(t, testkv.New(), []map[string]string{values, values}, []string{request("h-1"), request("h-2")})
	secretFree(t, "worker log", logs)
	for i, line := range lines {
		if !strings.Contains(line, `"result"`) || strings.Contains(line, `"error"`) || strings.Contains(line, e2eSecret) {
			t.Fatalf("launch %d: %s", i+1, strings.ReplaceAll(line, e2eSecret, "REDACTED"))
		}
	}
	c := gkclient.NewRemote(sock)
	t.Cleanup(func() {
		list, _ := c.List(context.Background())
		for _, s := range list {
			if s.Label == "aoe:sess-live" {
				_ = c.Revoke(context.Background(), s.ID)
			}
		}
	})
	list, err := c.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range list {
		if s.Label == "aoe:sess-live" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d sessions with the label after two launches, want 1", n)
	}
}
