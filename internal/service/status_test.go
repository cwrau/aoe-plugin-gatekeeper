package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

type hostCalls struct {
	mu    sync.Mutex
	calls []string
	fail  error
}

func (h *hostCalls) call(_ context.Context, method string, params any) (json.RawMessage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, _ := json.Marshal(params)
	h.calls = append(h.calls, method+" "+string(b))
	return json.RawMessage(`{}`), h.fail
}

func TestRowStatusShowsTheReasonUntilTheNextGoodRegistration(t *testing.T) {
	h := &hostCalls{}
	st := NewRowStatus(h.call, slog.New(slog.NewTextHandler(io.Discard, nil)))
	st.Registered(context.Background(), "h1")
	if len(h.calls) != 0 {
		t.Fatalf("nothing to clear: %v", h.calls)
	}
	st.Failed(context.Background(), "h1", "gatekeeper down "+strings.Repeat("x", 400))
	if len(h.calls) != 1 || !strings.HasPrefix(h.calls[0], "ui.state.set ") {
		t.Fatalf("%v", h.calls)
	}
	var p struct {
		Slot    string `json:"slot"`
		ID      string `json:"id"`
		Session string `json:"session_id"`
		Payload struct {
			Text, Tone, Tooltip string
		} `json:"payload"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(h.calls[0], "ui.state.set ")), &p); err != nil {
		t.Fatal(err)
	}
	if p.Slot != StatusSlot || p.ID != StatusID || p.Session != "h1" || p.Payload.Text == "" || p.Payload.Tone != "danger" {
		t.Fatalf("%+v", p)
	}
	if !strings.HasPrefix(p.Payload.Tooltip, "gatekeeper down") || utf8.RuneCountInString(p.Payload.Tooltip) > 240 {
		t.Fatalf("tooltip %q", p.Payload.Tooltip)
	}
	st.Registered(context.Background(), "h1")
	if len(h.calls) != 2 || h.calls[1] != `ui.state.remove {"id":"registration","session_id":"h1","slot":"row-badge"}` {
		t.Fatalf("%v", h.calls)
	}
	st.Registered(context.Background(), "h1")
	if len(h.calls) != 2 {
		t.Fatalf("cleared twice: %v", h.calls)
	}
}

func TestRowStatusRetriesAClearThatFailed(t *testing.T) {
	h := &hostCalls{}
	st := NewRowStatus(h.call, slog.New(slog.NewTextHandler(io.Discard, nil)))
	st.Failed(context.Background(), "h1", "down")
	h.fail = errors.New("host busy")
	st.Registered(context.Background(), "h1")
	h.fail = nil
	st.Registered(context.Background(), "h1")
	if len(h.calls) != 3 || !strings.HasPrefix(h.calls[2], "ui.state.remove ") {
		t.Fatalf("%v", h.calls)
	}
}
