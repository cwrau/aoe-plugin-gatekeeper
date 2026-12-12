package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"
)

const MethodOpenAction = "action.open"

var (
	actionIDPattern   = regexp.MustCompile(`^[0-9a-f]{12}$`)
	actionKindPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// Action is one open human action: something only the user can do on
// gatekeeper's side, such as a browser login or plugging in a card. gatekeeper
// raises and closes them; the plugin only shows them.
type Action struct {
	ID        string
	Kind      string
	Summary   string
	URL       string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type wireAction struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary"`
	URL       string    `json:"url"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type wireActionDone struct {
	ID string `json:"id"`
}

func toAction(w wireAction) (Action, error) {
	if !actionIDPattern.MatchString(w.ID) {
		return Action{}, errors.New("action has an invalid id")
	}
	if !actionKindPattern.MatchString(w.Kind) {
		return Action{}, errors.New("action has an invalid kind")
	}
	summary := clip(oneLine(w.Summary), summaryRunes)
	if summary == "" {
		summary = w.Kind
	}
	a := Action{ID: w.ID, Kind: w.Kind, Summary: summary, CreatedAt: w.CreatedAt, ExpiresAt: w.ExpiresAt}
	a.URL, _ = gatekeeperURL(w.URL, "/act/"+w.ID)
	return a, nil
}

func toActions(ws []wireAction) (map[string]Action, error) {
	out := make(map[string]Action, len(ws))
	for _, w := range ws {
		a, err := toAction(w)
		if err != nil {
			return nil, err
		}
		out[a.ID] = a
	}
	return out, nil
}

func parseAction(data []byte) (Action, error) {
	var w wireAction
	if err := json.Unmarshal(data, &w); err != nil {
		return Action{}, fmt.Errorf("action: %w", err)
	}
	a, err := toAction(w)
	if err != nil {
		return Action{}, fmt.Errorf("action: %w", err)
	}
	return a, nil
}

func parseActionDone(data []byte) (string, error) {
	var d wireActionDone
	if err := json.Unmarshal(data, &d); err != nil {
		return "", fmt.Errorf("action_done: %w", err)
	}
	if !actionIDPattern.MatchString(d.ID) {
		return "", errors.New("action_done: invalid id")
	}
	return d.ID, nil
}

// Actions returns the open human actions, oldest first.
func (s *Store) Actions() []Action {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Action, 0, len(s.actions))
	for _, a := range s.actions {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) action(id string) (Action, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.actions[id]
	return a, ok
}

// OpenAction asks AoE to open gatekeeper's page for a listed action. Only the
// id comes from the request; the URL is the one gatekeeper sent.
func (s *Service) OpenAction(ctx context.Context, params json.RawMessage) {
	var p struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(params, &p) != nil || !actionIDPattern.MatchString(p.ID) {
		s.Log.Warn("ignored an action open request without a usable id")
		return
	}
	a, ok := s.Store.action(p.ID)
	if !ok || a.URL == "" {
		s.Log.Warn("no gatekeeper page known for an action open request")
		return
	}
	if !s.claimOpen("action:" + p.ID) {
		return
	}
	req := map[string]any{"url": a.URL, "title": clip("Open on gatekeeper: "+a.Summary, 200)}
	if _, err := s.Host.Call(ctx, "ui.open_url", req); err != nil {
		s.Log.Warn("opening gatekeeper's page failed", "error", err)
	}
}
