package jsonrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	go func() { _, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":"h-1","method":"m"}` + "\n")) }()
	waitFor(t, func() bool { return strings.Contains(out.String(), `"method":"config.get"`) })
	var req struct {
		ID int `json:"id"`
	}
	line := strings.SplitN(out.String(), "\n", 2)[0]
	if err := json.Unmarshal([]byte(line), &req); err != nil || req.ID < 1_000_000 {
		t.Fatalf("call id: %s", line)
	}
	go func() {
		_, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(req.ID) + `,"result":{"value":[]}}` + "\n"))
	}()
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
	go func() {
		_, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(req.ID) + `,"error":{"code":-1,"message":"nope"}}` + "\n"))
	}()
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

func (c *Conn) pendingLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

func TestUnmarshalableResultGetsInternalError(t *testing.T) {
	out := &lockedBuf{}
	c := NewConn(out)
	c.Handle("m", func(context.Context, json.RawMessage) (any, error) { return make(chan int), nil })
	_ = c.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":"h-3","method":"m"}`+"\n"))
	waitFor(t, func() bool { return strings.Contains(out.String(), `"error"`) })
	if !strings.Contains(out.String(), `"code":-32603`) || !strings.Contains(out.String(), `"id":"h-3"`) {
		t.Fatalf("%s", out.String())
	}
}

func TestPanickingHandlerGetsInternalErrorAndWorkerSurvives(t *testing.T) {
	out := &lockedBuf{}
	c := NewConn(out)
	c.Handle("boom", func(context.Context, json.RawMessage) (any, error) { panic("SECRET-xyz") })
	c.Handle("ok", func(context.Context, json.RawMessage) (any, error) { return "fine", nil })
	pr, pw := io.Pipe()
	go func() { _ = c.Serve(context.Background(), pr) }()
	go func() { _, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":"h-1","method":"boom"}` + "\n")) }()
	waitFor(t, func() bool { return strings.Contains(out.String(), `"id":"h-1"`) })
	go func() { _, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":"h-2","method":"ok"}` + "\n")) }()
	waitFor(t, func() bool { return strings.Contains(out.String(), `"id":"h-2"`) })
	_ = pw.Close()
	got := out.String()
	if !strings.Contains(got, `"code":-32603`) || !strings.Contains(got, `"message":"internal error"`) ||
		!strings.Contains(got, `"result":"fine"`) {
		t.Fatalf("%s", got)
	}
	if strings.Contains(got, "SECRET") {
		t.Fatalf("panic value leaked: %s", got)
	}
}

type panicMarshal struct{}

func (panicMarshal) MarshalJSON() ([]byte, error) { panic("SECRET-marshal") }

type myErr struct{ msg string }

func (e *myErr) Error() string { return e.msg } // nil receiver derefs and panics

func serveOne(t *testing.T, h Handler) string {
	t.Helper()
	out := &lockedBuf{}
	c := NewConn(out)
	c.Handle("m", h)
	_ = c.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":"h-9","method":"m"}`+"\n"))
	waitFor(t, func() bool { return strings.Contains(out.String(), `"id":"h-9"`) })
	return out.String()
}

func requireInternalError(t *testing.T, got string) {
	t.Helper()
	if !strings.Contains(got, `"code":-32603`) || !strings.Contains(got, `"message":"internal error"`) ||
		strings.Contains(got, "SECRET") || strings.Contains(got, `"error":null`) {
		t.Fatalf("%s", got)
	}
}

func TestPanickingMarshalJSONGetsInternalError(t *testing.T) {
	got := serveOne(t, func(context.Context, json.RawMessage) (any, error) { return panicMarshal{}, nil })
	requireInternalError(t, got)
}

func TestTypedNilErrorGetsInternalError(t *testing.T) {
	got := serveOne(t, func(context.Context, json.RawMessage) (any, error) {
		var e *myErr
		return nil, e
	})
	requireInternalError(t, got)
}

func TestTypedNilRPCErrorGetsInternalError(t *testing.T) {
	got := serveOne(t, func(context.Context, json.RawMessage) (any, error) {
		var e *RPCError
		return nil, e
	})
	requireInternalError(t, got)
}

func TestPendingCallFailsWhenServeReturns(t *testing.T) {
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
	_ = pw.Close()
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "connection closed") {
			t.Fatalf("%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending Call not failed")
	}
}

func TestHandlerContextCancelledAfterServeReturns(t *testing.T) {
	c := NewConn(&lockedBuf{})
	release := make(chan struct{})
	got := make(chan error, 1)
	c.Handle("m", func(ctx context.Context, _ json.RawMessage) (any, error) {
		<-release
		got <- ctx.Err()
		return nil, nil
	})
	_ = c.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"m"}`+"\n"))
	close(release)
	select {
	case err := <-got:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ctx err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not finish")
	}
}

func TestMalformedReplyCompletesPendingCall(t *testing.T) {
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
	go func() { _, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(req.ID) + `,"error":"str"}` + "\n")) }()
	select {
	case err := <-errc:
		var re *RPCError
		if !errors.As(err, &re) || re.Code != -32700 || re.Message != "malformed reply" {
			t.Fatalf("want -32700 malformed reply, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("malformed reply left Call waiting")
	}
	_ = pw.Close()
}

func TestDuplicateRepliesDoNotBlockReadLoop(t *testing.T) {
	c := NewConn(&lockedBuf{})
	c.pending[5] = make(chan envelope, 1) // no consumer: second reply must not block
	got := make(chan string, 1)
	c.OnNotify("n", func(p json.RawMessage) { got <- string(p) })
	in := `{"jsonrpc":"2.0","id":5,"result":1}` + "\n" + `{"jsonrpc":"2.0","id":5,"result":2}` + "\n" +
		`{"jsonrpc":"2.0","method":"n","params":{"a":1}}` + "\n"
	done := make(chan struct{})
	go func() { _ = c.Serve(context.Background(), strings.NewReader(in)); close(done) }()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("notification not delivered after duplicate replies")
	}
	<-done
}

func TestWrappedRPCErrorKeepsCode(t *testing.T) {
	out := &lockedBuf{}
	c := NewConn(out)
	c.Handle("m", func(context.Context, json.RawMessage) (any, error) {
		return nil, fmt.Errorf("ctx: %w", &RPCError{Code: -32602, Message: "bad params"})
	})
	_ = c.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":"h-4","method":"m"}`+"\n"))
	waitFor(t, func() bool { return strings.Contains(out.String(), `"error"`) })
	if !strings.Contains(out.String(), `"code":-32602`) {
		t.Fatalf("%s", out.String())
	}
}

func TestTimedOutCallLeavesNoPending(t *testing.T) {
	c := NewConn(&lockedBuf{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.Call(ctx, "x", nil); err == nil {
		t.Fatal("want timeout")
	}
	if n := c.pendingLen(); n != 0 {
		t.Fatalf("pending = %d", n)
	}
}

func TestNonReplyLinesLeavePendingCallPending(t *testing.T) {
	pr, pw := io.Pipe()
	out := &lockedBuf{}
	c := NewConn(out)
	sentinel := make(chan struct{}, 1)
	c.OnNotify("done", func(json.RawMessage) { sentinel <- struct{}{} })
	go func() { _ = c.Serve(context.Background(), pr) }()
	type result struct {
		raw json.RawMessage
		err error
	}
	resc := make(chan result, 1)
	go func() {
		raw, err := c.Call(context.Background(), "config.get", nil)
		resc <- result{raw, err}
	}()
	waitFor(t, func() bool { return strings.Contains(out.String(), "config.get") })
	var req struct {
		ID int `json:"id"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(out.String(), "\n", 2)[0]), &req); err != nil {
		t.Fatal(err)
	}
	id := itoa(req.ID)
	bad := `{"jsonrpc":"2.0","id":` + id + `,"method":"x","result":1}` + "\n" +
		`{"jsonrpc":"2.0","id":"` + id + `","result":1}` + "\n" +
		`{"jsonrpc":"2.0","id":` + id + `.0,"result":1}` + "\n" +
		`{"jsonrpc":"2.0","id":null,"result":1}` + "\n" +
		`{"jsonrpc":"2.0","method":"done"}` + "\n"
	go func() { _, _ = pw.Write([]byte(bad)) }()
	select {
	case <-sentinel:
	case <-time.After(2 * time.Second):
		t.Fatal("sentinel not delivered")
	}
	select {
	case r := <-resc:
		t.Fatalf("Call completed by a non-reply line: %s %v", r.raw, r.err)
	default:
	}
	go func() { _, _ = pw.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"ok":true}}` + "\n")) }()
	select {
	case r := <-resc:
		if r.err != nil || string(r.raw) != `{"ok":true}` {
			t.Fatalf("%s %v", r.raw, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("real reply did not complete Call")
	}
	_ = pw.Close()
}

func TestHandlerSeesHostRequestID(t *testing.T) {
	out := &lockedBuf{}
	c := NewConn(out)
	got := make(chan string, 1)
	c.Handle("m", func(ctx context.Context, _ json.RawMessage) (any, error) {
		got <- RequestID(ctx)
		return nil, nil
	})
	_ = c.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":"h-12","method":"m"}`+"\n"))
	select {
	case id := <-got:
		if id != "h-12" {
			t.Fatalf("request id = %q, want h-12", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not run")
	}
}

// Two clicks that arrive one after the other (Arm, then Approve) must reach the
// service in that order. Plain OnNotify handlers each get a goroutine, so they
// can swap; an ordered handler runs on the read loop in arrival order.
func TestOrderedNotificationsArriveInOrder(t *testing.T) {
	const n = 500
	var mu sync.Mutex
	var seen []int
	c := NewConn(&lockedBuf{})
	c.OnNotifyOrdered("approval.arm", func(p json.RawMessage) {
		var v struct{ N int }
		_ = json.Unmarshal(p, &v)
		mu.Lock()
		seen = append(seen, v.N)
		mu.Unlock()
	})
	var in strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","method":"approval.arm","params":{"N":%d}}`+"\n", i)
	}
	_ = c.Serve(context.Background(), strings.NewReader(in.String()))
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != n {
		t.Fatalf("handled %d of %d notifications by the time Serve returned", len(seen), n)
	}
	for i, v := range seen {
		if v != i {
			t.Fatalf("notification %d was handled at position %d", v, i)
		}
	}
}
