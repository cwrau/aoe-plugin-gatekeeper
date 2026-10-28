package gkclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// sseHandler writes body as a text/event-stream, flushing so a reader sees it at
// once, then ends the response.
func sseHandler(t *testing.T, check func(r *http.Request), body string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if check != nil {
			check(r)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, body)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
}

func collect(t *testing.T, s *EventStream) []Event {
	t.Helper()
	var out []Event
	for {
		ev, err := s.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		out = append(out, ev)
	}
}

func TestEventsParsesSnapshotPendingAndDecided(t *testing.T) {
	body := "id: 100\nevent: snapshot\ndata: {\"reset\":false,\"pending\":[]}\n\n" +
		": keepalive\n\n" +
		"id: 101\nevent: pending\ndata: {\"id\":\"a1\"}\n\n" +
		"id: 102\nevent: decided\ndata: {\"id\":\"a1\",\"outcome\":\"approved\"}\n\n"
	var gotPath, gotMethod string
	c := fake(t, sseHandler(t, func(r *http.Request) { gotPath, gotMethod = r.URL.Path, r.Method }, body))
	s, err := c.Events(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	evs := collect(t, s)
	if gotMethod != "GET" || gotPath != "/pending/events" {
		t.Fatalf("%s %s", gotMethod, gotPath)
	}
	if len(evs) != 3 {
		t.Fatalf("want 3 events (the keepalive comment is not one), got %d: %+v", len(evs), evs)
	}
	want := []struct{ id, kind, data string }{
		{"100", "snapshot", `{"reset":false,"pending":[]}`},
		{"101", "pending", `{"id":"a1"}`},
		{"102", "decided", `{"id":"a1","outcome":"approved"}`},
	}
	for i, w := range want {
		if evs[i].ID != w.id || evs[i].Kind != w.kind || string(evs[i].Data) != w.data {
			t.Errorf("event %d: %+v, want %+v", i, evs[i], w)
		}
	}
}

func TestEventsJoinsMultiLineDataAndAcceptsCRLF(t *testing.T) {
	body := "id: 7\r\nevent: pending\r\ndata: {\"a\":\r\ndata: 1}\r\n\r\n"
	c := fake(t, sseHandler(t, nil, body))
	s, err := c.Events(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	evs := collect(t, s)
	if len(evs) != 1 || string(evs[0].Data) != "{\"a\":\n1}" {
		t.Fatalf("%+v", evs)
	}
}

func TestEventsSendsLastEventIDOnlyWhenResuming(t *testing.T) {
	var got []string
	c := fake(t, sseHandler(t, func(r *http.Request) { got = append(got, r.Header.Get("Last-Event-ID")) }, ""))
	for _, id := range []string{"", "123"} {
		s, err := c.Events(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		_ = collect(t, s)
		_ = s.Close()
	}
	if len(got) != 2 || got[0] != "" || got[1] != "123" {
		t.Fatalf("Last-Event-ID headers %q", got)
	}
}

func TestEventsRejectsAnIDThatIsNotANumber(t *testing.T) {
	c := fake(t, sseHandler(t, nil, ""))
	for _, id := range []string{"abc", "1 2", "-1", strings.Repeat("9", 30), "1\nX: y"} {
		if _, err := c.Events(context.Background(), id); err == nil {
			t.Errorf("id %q: want error", id)
		}
	}
}

func TestEventsHasNoOverallTimeout(t *testing.T) {
	// A stream sits quiet between keepalives and lives for hours; the unary
	// client's 5 s timeout would cut it.
	c := New("/nonexistent.sock")
	if c.stream.Timeout != 0 {
		t.Fatalf("stream client timeout %v, want none", c.stream.Timeout)
	}
	if c.http.Timeout == 0 {
		t.Fatal("unary client lost its timeout")
	}
}

func TestEventsStatusErrorsDoNotEchoTheBody(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusServiceUnavailable} {
		c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, `{"error":"too many streams"}`)
		}))
		_, err := c.Events(context.Background(), "")
		var se *StatusError
		if !errors.As(err, &se) || se.Code != code {
			t.Fatalf("code %d: %v", code, err)
		}
	}
}

func TestEventsContextCancelEndsNext(t *testing.T) {
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	s, err := c.Events(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	done := make(chan error, 1)
	go func() { _, err := s.Next(); done <- err }()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("want an error after cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Next did not return after the context was canceled")
	}
}

func TestEventsRejectsAnOversizedEvent(t *testing.T) {
	huge := "id: 1\nevent: pending\ndata: " + strings.Repeat("x", maxEventBytes+10) + "\n\n"
	c := fake(t, sseHandler(t, nil, huge))
	s, err := c.Events(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Next(); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("want a size error, got %v", err)
	}
}

func TestDecideApproveSendsTheChannelOnly(t *testing.T) {
	var gotPath, gotMethod, gotType string
	var body map[string]any
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod, gotType = r.URL.Path, r.Method, r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		_, _ = io.WriteString(w, `{"status":"recorded"}`)
	}))
	if err := c.Decide(context.Background(), "ab12", true, DecideOptions{Channel: "ext:aoe-ui", Reason: "ignored on approve"}); err != nil {
		t.Fatal(err)
	}
	if gotMethod != "POST" || gotPath != "/pending/ab12/approve" || gotType != "application/json" {
		t.Fatalf("%s %s %s", gotMethod, gotPath, gotType)
	}
	if len(body) != 1 || body["channel"] != "ext:aoe-ui" {
		t.Fatalf("body %v: approve must carry the channel and no reason", body)
	}
}

func TestDecideDenyCarriesTheReason(t *testing.T) {
	var gotPath string
	var body map[string]any
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		_, _ = io.WriteString(w, `{"status":"recorded"}`)
	}))
	if err := c.Decide(context.Background(), "ab12", false, DecideOptions{Channel: "ext:aoe-ui", Reason: "not now"}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/pending/ab12/deny" || body["channel"] != "ext:aoe-ui" || body["reason"] != "not now" {
		t.Fatalf("%s %v", gotPath, body)
	}
}

func TestDecideDenyWithoutReasonOmitsIt(t *testing.T) {
	var body map[string]any
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		_, _ = io.WriteString(w, `{"status":"recorded"}`)
	}))
	if err := c.Decide(context.Background(), "ab12", false, DecideOptions{Channel: "ext:aoe-ui"}); err != nil {
		t.Fatal(err)
	}
	if _, has := body["reason"]; has {
		t.Fatalf("empty reason must not be sent: %v", body)
	}
}

func TestDecideNotPendingIsATypedError(t *testing.T) {
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"no such pending approval"}`)
	}))
	err := c.Decide(context.Background(), "ab12", true, DecideOptions{Channel: "ext:aoe-ui"})
	if !errors.Is(err, ErrNotPending) {
		t.Fatalf("want ErrNotPending, got %v", err)
	}
}

func TestDecideOtherFailuresAreStatusErrors(t *testing.T) {
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	err := c.Decide(context.Background(), "ab12", true, DecideOptions{Channel: "ext:aoe-ui"})
	var se *StatusError
	if !errors.As(err, &se) || errors.Is(err, ErrNotPending) {
		t.Fatalf("%v", err)
	}
}

func TestDecideRejectsAnUnsafeIDWithoutARequest(t *testing.T) {
	var hits int
	c := fake(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	for _, id := range []string{"", "../sessions", "a/b", "ab 12", "AB12", strings.Repeat("a", 65)} {
		if err := c.Decide(context.Background(), id, true, DecideOptions{Channel: "ext:aoe-ui"}); err == nil {
			t.Errorf("id %q: want error", id)
		}
	}
	if hits != 0 {
		t.Fatalf("%d requests went out for unsafe ids", hits)
	}
}
