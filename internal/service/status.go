package service

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"unicode/utf8"
)

// StatusSlot and StatusID name the manifest's registration row badge.
const (
	StatusSlot = "row-badge"
	StatusID   = "registration"
)

const statusTooltipRunes = 240

// RowStatus is the Status that shows on the session's row in AoE.
type RowStatus struct {
	call   func(ctx context.Context, method string, params any) (json.RawMessage, error)
	logger *slog.Logger

	mu    sync.Mutex
	shown map[string]bool
}

// NewRowStatus pushes the row badge through the host call function.
func NewRowStatus(call func(ctx context.Context, method string, params any) (json.RawMessage, error), logger *slog.Logger) *RowStatus {
	return &RowStatus{call: call, logger: logger, shown: map[string]bool{}}
}

func (r *RowStatus) Failed(ctx context.Context, sessionID, reason string) {
	if utf8.RuneCountInString(reason) > statusTooltipRunes {
		reason = string([]rune(reason)[:statusTooltipRunes-1]) + "…"
	}
	params := map[string]any{
		"slot": StatusSlot, "id": StatusID, "session_id": sessionID,
		"payload": map[string]any{"text": "no MCP servers", "icon": "shield-off", "tone": "danger", "tooltip": reason},
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.call(ctx, "ui.state.set", params); err != nil {
		r.logger.Warn("pushing the registration badge failed", "aoe_session", sessionID, "error", err)
		return
	}
	r.shown[sessionID] = true
}

func (r *RowStatus) Registered(ctx context.Context, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.shown[sessionID] {
		return
	}
	if _, err := r.call(ctx, "ui.state.remove", map[string]any{"slot": StatusSlot, "id": StatusID, "session_id": sessionID}); err != nil {
		r.logger.Warn("clearing the registration badge failed", "aoe_session", sessionID, "error", err)
		return
	}
	delete(r.shown, sessionID)
}
