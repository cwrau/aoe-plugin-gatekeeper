package jsonrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestStringIDRequestIsAnsweredWithSameID(t *testing.T) {
	out := &lockedBuf{}
	c := NewConn(out)
	c.Handle("mcp.rewrite", func(ctx context.Context, p json.RawMessage) (any, error) {
		return map[string]any{"drop": []string{}}, nil
	})
	in := `{"jsonrpc":"2.0","id":"h-7","method":"mcp.rewrite","params":{}}` + "\n"
	if err := c.Serve(context.Background(), strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return strings.Contains(out.String(), `"id":"h-7"`) })
	if !strings.Contains(out.String(), `"result":{"drop":[]}`) {
		t.Fatalf("%s", out.String())
	}
}

func TestHandlerErrorBecomesRPCError(t *testing.T) {
	out := &lockedBuf{}
	c := NewConn(out)
	c.Handle("m", func(context.Context, json.RawMessage) (any, error) { return nil, errors.New("boom") })
	_ = c.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":"h-1","method":"m"}`+"\n"))
	waitFor(t, func() bool { return strings.Contains(out.String(), `"error"`) })
	if !strings.Contains(out.String(), `"message":"boom"`) || !strings.Contains(out.String(), `"id":"h-1"`) {
		t.Fatalf("%s", out.String())
	}
}

func TestUnknownMethodGetsMethodNotFound(t *testing.T) {
	out := &lockedBuf{}
	c := NewConn(out)
	_ = c.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"nope"}`+"\n"))
	waitFor(t, func() bool { return strings.Contains(out.String(), "-32601") })
	if !strings.Contains(out.String(), `"id":5`) {
		t.Fatalf("%s", out.String())
	}
}

func TestSlowHandlerDoesNotBlockReplyDelivery(t *testing.T) {
	// A Call issued from inside a handler must complete while that handler is
	// still running, which only works if handlers run off the read loop.
	pr, pw := io.Pipe()
	out := &lockedBuf{}
	c := NewConn(out)
	done := make(chan json.RawMessage, 1)
	c.Handle("m", func(ctx context.Context, _ json.RawMessage) (any, error) {
		raw, err := c.Call(ctx, "config.get", map[string]any{"key": "rules"})
		if err != nil {
			return nil, err
		}
		done <- raw
		return "ok", nil
	})
	go func() { _ = c.Serve(context.Background(), pr) }()
	_, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":"h-1","method":"m"}` + "\n"))
	waitFor(t, func() bool { return strings.Contains(out.String(), `"method":"config.get"`) })
	var req struct {
		ID int `json:"id"`
	}
	line := strings.SplitN(out.String(), "\n", 2)[0]
	if err := json.Unmarshal([]byte(line), &req); err != nil || req.ID < 1_000_000 {
		t.Fatalf("call id: %s", line)
	}
	_, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(req.ID) + `,"result":{"value":[]}}` + "\n"))
	select {
	case raw := <-done:
		if string(raw) != `{"value":[]}` {
			t.Fatalf("%s", raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Call did not complete")
	}
	_ = pw.Close()
}

func TestCallErrorReply(t *testing.T) {
	pr, pw := io.Pipe()
	out := &lockedBuf{}
	c := NewConn(out)
	go func() { _ = c.Serve(context.Background(), pr) }()
	errc := make(chan error, 1)
	go func() {
		_, err := c.Call(context.Background(), "config.get", nil)
		errc <- err
	}()
	waitFor(t, func() bool { return strings.Contains(out.String(), "config.get") })
	var req struct {
		ID int `json:"id"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(out.String(), "\n", 2)[0]), &req); err != nil {
		t.Fatal(err)
	}
	_, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(req.ID) + `,"error":{"code":-1,"message":"nope"}}` + "\n"))
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("%v", err)
	}
	_ = pw.Close()
}

func TestCallHonorsContext(t *testing.T) {
	c := NewConn(&lockedBuf{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := c.Call(ctx, "x", nil); err == nil {
		t.Fatal("want timeout")
	}
}

func TestNotifyAndGarbageAreHarmless(t *testing.T) {
	got := make(chan string, 1)
	c := NewConn(&lockedBuf{})
	c.OnNotify("plugin.settings.changed", func(p json.RawMessage) { got <- string(p) })
	in := "garbage\n" + `{"jsonrpc":"2.0","id":99,"result":1}` + "\n" +
		`{"jsonrpc":"2.0","method":"plugin.settings.changed","params":{"revision":2}}` + "\n"
	_ = c.Serve(context.Background(), strings.NewReader(in))
	select {
	case p := <-got:
		if p != `{"revision":2}` {
			t.Fatal(p)
		}
	case <-time.After(time.Second):
		t.Fatal("notification not delivered")
	}
}

func itoa(i int) string {
	b, err := json.Marshal(i)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}
