// Package tokens remembers the gatekeeper bearer token of each AoE session, in
// memory and in the plugin's host-backed key/value store. gatekeeper keeps only
// a hash of a token and never returns it again, so a restarted worker could not
// proxy for sessions that are still running without this.
package tokens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	storageKey = "tokens"
	// maxEntries and maxEncoded keep the single stored value well inside the
	// host's 64 KiB per-value quota. The soonest-expiring entries go first.
	maxEntries = 256
	maxEncoded = 48 << 10
	casRetries = 16
)

// CallFunc is the worker's host RPC call.
type CallFunc func(ctx context.Context, method string, params any) (json.RawMessage, error)

type entry struct {
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
}

// Store maps AoE session ids to gatekeeper tokens. Everything is kept in one
// storage key and updated with compare-and-swap, so concurrent updates, or two
// workers during a restart, never lose each other's entries.
type Store struct {
	call CallFunc
	now  func() time.Time

	mu  sync.Mutex
	mem map[string]entry
}

func New(call CallFunc) *Store {
	return &Store{call: call, now: time.Now, mem: map[string]entry{}}
}

// Put records the token of a session until expires, replacing any previous one.
func (s *Store) Put(ctx context.Context, sessionID, token string, expires time.Time) error {
	e := entry{Token: token, Expires: expires}
	if err := s.update(ctx, func(m map[string]entry) { m[sessionID] = e }); err != nil {
		return err
	}
	s.mu.Lock()
	s.mem[sessionID] = e
	s.mu.Unlock()
	return nil
}

// Delete forgets the token of a session.
func (s *Store) Delete(ctx context.Context, sessionID string) error {
	s.mu.Lock()
	delete(s.mem, sessionID)
	s.mu.Unlock()
	return s.update(ctx, func(m map[string]entry) { delete(m, sessionID) })
}

// Get returns the live token of a session. A session without one is not an
// error; a storage failure is, so callers can tell the two apart.
func (s *Store) Get(ctx context.Context, sessionID string) (string, bool, error) {
	s.mu.Lock()
	e, ok := s.mem[sessionID]
	s.mu.Unlock()
	if ok && e.Expires.After(s.now()) {
		return e.Token, true, nil
	}
	_, m, err := s.load(ctx)
	if err != nil {
		return "", false, err
	}
	e, ok = m[sessionID]
	if !ok || !e.Expires.After(s.now()) {
		return "", false, nil
	}
	s.mu.Lock()
	s.mem[sessionID] = e
	s.mu.Unlock()
	return e.Token, true, nil
}

// load reads the stored map along with the raw value to compare-and-swap on.
func (s *Store) load(ctx context.Context) (json.RawMessage, map[string]entry, error) {
	raw, err := s.call(ctx, "plugin.storage.get", map[string]any{"key": storageKey})
	if err != nil {
		return nil, nil, fmt.Errorf("read token store: %w", err)
	}
	var reply struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, nil, errors.New("read token store: malformed reply")
	}
	m := map[string]entry{}
	if len(reply.Value) > 0 && string(reply.Value) != "null" {
		if err := json.Unmarshal(reply.Value, &m); err != nil {
			return nil, nil, errors.New("read token store: malformed content")
		}
	}
	if len(reply.Value) == 0 {
		reply.Value = json.RawMessage("null")
	}
	return reply.Value, m, nil
}

func (s *Store) update(ctx context.Context, change func(map[string]entry)) error {
	for range casRetries {
		cur, m, err := s.load(ctx)
		if err != nil {
			return err
		}
		change(m)
		s.trim(m)
		value, err := json.Marshal(m)
		if err != nil {
			return errors.New("encode token store")
		}
		raw, err := s.call(ctx, "plugin.storage.cas", map[string]any{"key": storageKey, "expected": cur, "value": json.RawMessage(value)})
		if err != nil {
			return fmt.Errorf("write token store: %w", err)
		}
		var reply struct {
			Swapped bool `json:"swapped"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil {
			return errors.New("write token store: malformed reply")
		}
		if reply.Swapped {
			return nil
		}
	}
	return errors.New("write token store: too much contention")
}

// trim drops expired entries, then the soonest-expiring ones above the caps.
func (s *Store) trim(m map[string]entry) {
	now := s.now()
	for id, e := range m {
		if !e.Expires.After(now) {
			delete(m, id)
		}
	}
	for len(m) > maxEntries || encodedSize(m) > maxEncoded {
		ids := make([]string, 0, len(m))
		for id := range m {
			ids = append(ids, id)
		}
		delete(m, slices.MinFunc(ids, func(a, b string) int { return m[a].Expires.Compare(m[b].Expires) }))
	}
}

func encodedSize(m map[string]entry) int {
	b, _ := json.Marshal(m)
	return len(b)
}
