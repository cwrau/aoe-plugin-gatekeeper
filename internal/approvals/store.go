// Package approvals holds the state of gatekeeper's pending approvals as the
// worker learns it from gatekeeper's event stream, and builds the payloads
// that show it in AoE. It does no I/O: the worker feeds it events and pushes
// what it builds.
package approvals

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxHistory = 50
	// maxFactBytes caps one fact value. gatekeeper itself caps MCP arguments at
	// 16 KiB; the margin keeps a pretty-printed argument whole.
	maxFactBytes = 20 << 10
	// armTTL is how long an Approve click stays armed for its confirmation.
	armTTL = 30 * time.Second
)

var (
	approvalIDPattern = regexp.MustCompile(`^[0-9a-f]{1,64}$`)
	sessionIDPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)
)

// Fact is one gatekeeper fact of an approval that is not shown as a field.
type Fact struct{ Key, Value string }

// Item is one pending approval.
type Item struct {
	ID        string // gatekeeper approval id
	SessionID string // gatekeeper session id
	Label     string // gatekeeper session label at request time
	Session   string // AoE session id parsed from the label, "" when it is not an "aoe:<id>" label or the session belongs to a remote host
	Host      string // remote host of the session, "" for a session of this daemon
	Tool      string // "mcp:<server>/<tool>" for a proxied call, else a git or PR tool
	Server    string // proxied calls only
	Name      string // proxied calls only: the upstream's tool name
	Arguments string // proxied calls only: pretty-printed JSON arguments
	Facts     []Fact // everything else gatekeeper shows for the call, sorted by key
	Rule      string
	Tier      int
	// Incomplete is set when a fact or the arguments were cut to fit, so what
	// the UI can show is not the whole call. Such an approval may be denied but
	// never approved from AoE.
	Incomplete bool

	RequestedAt, ExpiresAt time.Time
}

// Decision is one finished approval.
type Decision struct {
	ID, Tool, Server, Name string
	Session                string
	Outcome                string // approved, denied, timeout, canceled, or gone (decided while the stream was away)
	Channel                string
	Reason                 string
	At                     time.Time
}

// Store is the worker's view of gatekeeper's approvals. Methods are safe for
// concurrent use.
type Store struct {
	now func() time.Time

	mu      sync.Mutex
	items   map[string]Item
	history []Decision // newest first
	last    string
	armed   map[string]time.Time
}

func NewStore() *Store {
	return &Store{now: time.Now, items: map[string]Item{}, armed: map[string]time.Time{}}
}

type wireEntry struct {
	ID           string            `json:"id"`
	SessionID    string            `json:"session_id"`
	SessionLabel string            `json:"session_label"`
	Tool         string            `json:"tool"`
	Facts        map[string]string `json:"facts"`
	Tier         int               `json:"tier"`
	Rule         string            `json:"rule"`
	RequestedAt  time.Time         `json:"requested_at"`
	ExpiresAt    time.Time         `json:"expires_at"`
}

type wireSnapshot struct {
	Reset   bool        `json:"reset"`
	Pending []wireEntry `json:"pending"`
}

type wireDecided struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id"`
	Outcome   string    `json:"outcome"`
	Channel   string    `json:"channel"`
	Reason    string    `json:"reason"`
	At        time.Time `json:"at"`
}

// aoeSession returns the AoE session id of a gatekeeper session label
// ("aoe:<id>", as the plugin registers them) or "".
func aoeSession(label string) string {
	id, ok := strings.CutPrefix(label, "aoe:")
	if !ok || !sessionIDPattern.MatchString(id) {
		return ""
	}
	return id
}

const truncationMarker = "…[truncated]"

// truncate cuts s to at most max bytes on a rune boundary and says so.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncationMarker
}

func toItem(e wireEntry) (Item, error) {
	if !approvalIDPattern.MatchString(e.ID) {
		return Item{}, errors.New("approval entry has an invalid id")
	}
	it := Item{
		ID: e.ID, SessionID: e.SessionID, Label: e.SessionLabel, Session: aoeSession(e.SessionLabel),
		Tool: e.Tool, Rule: e.Rule, Tier: e.Tier, RequestedAt: e.RequestedAt, ExpiresAt: e.ExpiresAt,
		Host: e.Facts["session_host"],
	}
	if it.Host != "" {
		it.Session = ""
	}
	mcp := strings.HasPrefix(e.Tool, "mcp:")
	keys := make([]string, 0, len(e.Facts))
	for k := range e.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := truncate(e.Facts[k], maxFactBytes)
		if len(e.Facts[k]) > maxFactBytes {
			it.Incomplete = true
		}
		switch {
		case mcp && k == "server":
			it.Server = v
		case mcp && k == "tool":
			it.Name = v
		case mcp && k == "arguments":
			it.Arguments = v
		default:
			it.Facts = append(it.Facts, Fact{Key: k, Value: v})
		}
	}
	return it, nil
}

func (s *Store) record(d Decision) {
	s.history = append([]Decision{d}, s.history...)
	if len(s.history) > maxHistory {
		s.history = s.history[:maxHistory]
	}
}

func decisionOf(it Item, outcome, channel, reason string, at time.Time) Decision {
	return Decision{ID: it.ID, Tool: it.Tool, Server: it.Server, Name: it.Name, Session: it.Session, Outcome: outcome, Channel: channel, Reason: reason, At: at}
}

// Apply feeds one gatekeeper event into the store. A malformed event is an
// error and changes nothing; an event kind this version does not know is
// skipped.
func (s *Store) Apply(kind, id string, data []byte) error {
	switch kind {
	case "snapshot":
		var snap wireSnapshot
		if err := json.Unmarshal(data, &snap); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		next := make(map[string]Item, len(snap.Pending))
		for _, e := range snap.Pending {
			it, err := toItem(e)
			if err != nil {
				return fmt.Errorf("snapshot: %w", err)
			}
			next[it.ID] = it
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for oldID, old := range s.items {
			if _, kept := next[oldID]; !kept {
				s.record(decisionOf(old, "gone", "", "", s.now()))
				delete(s.armed, oldID)
			}
		}
		s.items = next
	case "pending":
		var e wireEntry
		if err := json.Unmarshal(data, &e); err != nil {
			return fmt.Errorf("pending: %w", err)
		}
		it, err := toItem(e)
		if err != nil {
			return fmt.Errorf("pending: %w", err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.items[it.ID] = it
	case "decided":
		var d wireDecided
		if err := json.Unmarshal(data, &d); err != nil {
			return fmt.Errorf("decided: %w", err)
		}
		if d.ID == "" {
			return errors.New("decided: missing id")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		it := s.items[d.ID] // zero when unknown: still worth a history line
		it.ID = d.ID
		s.record(decisionOf(it, d.Outcome, d.Channel, d.Reason, d.At))
		delete(s.items, d.ID)
		delete(s.armed, d.ID)
	default:
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	s.last = id
	return nil
}

// LastEventID is the id of the last event applied, to resume the stream with.
func (s *Store) LastEventID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// Items returns the pending approvals, oldest request first.
func (s *Store) Items() []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Item, 0, len(s.items))
	for _, it := range s.items {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].RequestedAt.Equal(out[j].RequestedAt) {
			return out[i].RequestedAt.Before(out[j].RequestedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// BySession groups the pending approvals by AoE session; approvals of a
// gatekeeper session that is not an AoE one are left out.
func (s *Store) BySession() map[string][]Item {
	out := map[string][]Item{}
	for _, it := range s.Items() {
		if it.Session != "" {
			out[it.Session] = append(out[it.Session], it)
		}
	}
	return out
}

// History returns the finished approvals, newest first.
func (s *Store) History() []Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Decision(nil), s.history...)
}

// Has reports whether id is a pending approval.
func (s *Store) Has(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.items[id]
	return ok
}

// Arm marks a pending approval as ready for its Approve confirmation. It
// reports false for an approval that is not pending.
func (s *Store) Arm(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[id]; !ok {
		return false
	}
	s.armed[id] = s.now()
	return true
}

// Armed reports whether an Approve click on id is still waiting for its
// confirmation.
func (s *Store) Armed(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.armed[id]
	return ok && s.now().Sub(at) < armTTL
}

// Disarm cancels a pending confirmation.
func (s *Store) Disarm(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.armed, id)
}
