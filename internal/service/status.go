package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"unicode/utf8"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

// StatusSlot and StatusID name the manifest's registration row badge.
const (
	StatusSlot = "row-badge"
	StatusID   = "registration"
)

// RemovedSlot and RemovedID name the manifest's removed servers pane.
const (
	RemovedSlot = "pane"
	RemovedID   = "removed"
)

const (
	statusTooltipRunes = 240
	removedRows        = 100
	removedNameRunes   = 80
)

// RowStatus is the Status that shows on the session's row and pane in AoE.
type RowStatus struct {
	call   func(ctx context.Context, method string, params any) (json.RawMessage, error)
	logger *slog.Logger

	mu    sync.Mutex
	shown map[string]bool
	panes map[string]bool
}

// NewRowStatus pushes the row badge and pane through the host call function.
func NewRowStatus(call func(ctx context.Context, method string, params any) (json.RawMessage, error), logger *slog.Logger) *RowStatus {
	return &RowStatus{call: call, logger: logger, shown: map[string]bool{}, panes: map[string]bool{}}
}

func (r *RowStatus) Failed(ctx context.Context, sessionID, reason string) {
	reason = clipRunes(reason, statusTooltipRunes)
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

// Removed shows the servers the session does not get in a pane, and clears
// the pane once none are removed.
func (r *RowStatus) Removed(ctx context.Context, sessionID string, list []rewrite.Removal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(list) == 0 {
		if !r.panes[sessionID] {
			return
		}
		if _, err := r.call(ctx, "ui.state.remove", map[string]any{"slot": RemovedSlot, "id": RemovedID, "session_id": sessionID}); err != nil {
			r.logger.Warn("clearing the removed servers pane failed", "aoe_session", sessionID, "error", err)
			return
		}
		delete(r.panes, sessionID)
		return
	}
	blocks := []any{map[string]any{"kind": "note", "tone": "warn", "text": "Every MCP server goes through gatekeeper. These could not, so this session does not have them."}}
	for i, rm := range list {
		if i == removedRows {
			blocks = append(blocks, map[string]any{"kind": "note", "text": fmt.Sprintf("%d more, see the plugin log.", len(list)-i)})
			break
		}
		blocks = append(blocks, map[string]any{"kind": "row", "label": clipRunes(rm.Name, removedNameRunes), "value": rm.Reason})
	}
	params := map[string]any{
		"slot": RemovedSlot, "id": RemovedID, "session_id": sessionID,
		"payload": map[string]any{"title": "Removed MCP servers", "default_location": "right", "icon": "shield-off", "blocks": blocks},
	}
	if _, err := r.call(ctx, "ui.state.set", params); err != nil {
		r.logger.Warn("pushing the removed servers pane failed", "aoe_session", sessionID, "error", err)
		return
	}
	r.panes[sessionID] = true
}

func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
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
