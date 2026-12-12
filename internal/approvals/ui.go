package approvals

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Identifiers of the manifest's [[ui]] entries and the page route AoE serves
// them at.
const (
	PluginID = "io.cwrau.gatekeeper"
	PageID   = "approvals"
	PagePath = "/plugins/" + PluginID + "/" + PageID

	SlotHeader    = "header-start"
	SlotStatusBar = "status-bar"
	HeaderID      = "pending"
	ActionsID     = "actions"
	SlotBadge     = "row-badge"
	BadgeID       = "approval"
	SlotPane      = "pane"
	PaneID        = "approvals"
	SlotPage      = "page"
)

const MethodOpen = "approval.open"

const (
	// payloadBudget keeps every pushed payload under the host's 64 KiB cap with
	// room for the envelope.
	payloadBudget = 60 << 10
	// paneArgumentBytes is how much of an argument list the narrow pane shows.
	paneArgumentBytes = 2000
	// paneFactRunes is how much of a fact value the pane shows per row.
	paneFactRunes = 300
	// pageShrunkBytes is how much of an argument list the page keeps for an
	// approval that no longer fits whole.
	pageShrunkBytes = 1024
)

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// clip shortens s to at most max runes for a label or tooltip.
func clip(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max-1]) + "…"
}

// HeaderBadge is the header chip: the number of approvals waiting, or a
// warning that the stream to gatekeeper is down. ok is false when nothing is
// worth showing.
func HeaderBadge(n int, offline bool) (payload map[string]any, ok bool) {
	switch {
	case offline:
		return map[string]any{
			"text": "approvals offline", "icon": "shield-off", "tone": "danger", "href": PagePath,
			"tooltip": "Cannot reach gatekeeper, so waiting approvals are not shown here",
		}, true
	case n > 0:
		return map[string]any{
			"text": fmt.Sprintf("%d pending", n), "icon": "shield-alert", "tone": "warn", "href": PagePath,
			"tooltip": fmt.Sprintf("%d gatekeeper %s %s waiting", n, plural(n, "approval", "approvals"), plural(n, "is", "are")),
		}, true
	}
	return nil, false
}

// ActionsBadge is the header chip for open human actions. It is absent while
// the stream is down, when the approvals chip already says gatekeeper is
// offline.
func ActionsBadge(n int, offline bool) (payload map[string]any, ok bool) {
	if offline || n <= 0 {
		return nil, false
	}
	return map[string]any{
		"text": fmt.Sprintf("%d %s needed", n, plural(n, "action", "actions")), "icon": "hand", "tone": "warn", "href": PagePath,
		"tooltip": fmt.Sprintf("Gatekeeper needs you for %d %s, such as a login or the card", n, plural(n, "thing", "things")),
	}, true
}

// StatusPendingBadge is the status-bar chip for waiting approvals.
func StatusPendingBadge(n int, offline bool) (payload map[string]any, ok bool) {
	if offline || n <= 0 {
		return nil, false
	}
	return HeaderBadge(n, false)
}

// StatusActionsBadge is the status-bar chip for open human actions.
func StatusActionsBadge(n int, offline bool) (payload map[string]any, ok bool) {
	return ActionsBadge(n, offline)
}

// SessionBadge is the chip on a session's row.
func SessionBadge(items []Item) map[string]any {
	text := "approval"
	if len(items) > 1 {
		text = fmt.Sprintf("%d approvals", len(items))
	}
	var tools []string
	for _, it := range items {
		if !slices.Contains(tools, it.Tool) {
			tools = append(tools, it.Tool)
		}
	}
	more := ""
	if len(tools) > 3 {
		tools, more = tools[:3], ", …"
	}
	return map[string]any{
		"text": text, "icon": "shield-alert", "tone": "warn", "href": PagePath,
		"tooltip": clip("Waiting: "+strings.Join(tools, ", ")+more, 240),
	}
}

// Toast is the ui.notify payload for a new approval. sessionTitle may be empty.
func Toast(it Item, sessionTitle string) map[string]any {
	who := sessionTitle
	switch {
	case who != "":
	case it.Session != "":
		who = it.Session
	case it.Label != "":
		who = it.Label
	default:
		who = "gatekeeper"
	}
	out := map[string]any{
		"title": "Approval needed", "tone": "warn",
		"body": clip(who+": "+Summary(it), 200),
	}
	if it.Session != "" {
		out["session_id"] = it.Session
	}
	// Clicking the toast opens the Approvals page on this approval. A host
	// without deep links ignores the field.
	if linkValuePattern.MatchString(it.ID) {
		out["link"] = map[string]any{"page": PageID, "value": it.ID}
	}
	return out
}

// linkValuePattern is what AoE accepts as a page link value.
var linkValuePattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

// fence is a code fence longer than any run of backticks in s, so untrusted
// text cannot close it early.
func fence(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}

func expiry(it Item, now time.Time) (text, tone string) {
	left := it.ExpiresAt.Sub(now)
	switch {
	case it.ExpiresAt.IsZero():
		return "", ""
	case left <= 0:
		return "expired", "danger"
	case left < time.Minute:
		return "expires in <1m", "danger"
	default:
		return fmt.Sprintf("expires in %dm", int(left.Round(time.Minute)/time.Minute)), "warn"
	}
}

// paneItem is one approval as a pane section. argBytes caps the arguments
// shown.
func paneItem(it Item, now time.Time, argBytes int) map[string]any {
	var children []any
	if s := Summary(it); s != it.Tool {
		children = append(children, map[string]any{"kind": "note", "text": s})
	}
	if it.Rule != "" {
		children = append(children, map[string]any{"kind": "row", "label": "rule", "value": clip(it.Rule, 80)})
	}
	cut := it.Incomplete
	for _, f := range it.Facts {
		if utf8.RuneCountInString(f.Value) > paneFactRunes {
			cut = true
		}
		children = append(children, map[string]any{"kind": "row", "label": f.Key, "value": clip(f.Value, paneFactRunes), "mono": true})
	}
	if it.Arguments != "" {
		shown := it.Arguments
		if argBytes <= 0 {
			cut = true
		} else if len(shown) > argBytes {
			shown, cut = truncate(shown, argBytes), true
		}
		if argBytes > 0 {
			f := fence(shown)
			children = append(children, map[string]any{"kind": "markdown", "text": f + "json\n" + shown + "\n" + f})
		}
	}
	if cut {
		children = append(children, map[string]any{"kind": "note", "tone": "warn", "text": "Part of this call is longer than this pane shows. The Approvals page and gatekeeper's page show all of it."})
	}

	page := map[string]any{"kind": "action", "label": "Approvals page", "href": PagePath}
	if it.URL == "" {
		children = append(children,
			map[string]any{"kind": "note", "tone": "warn", "text": "Gatekeeper sent no link for this call. Decide it on gatekeeper's web page or from its notification."},
			map[string]any{"kind": "columns", "children": []any{page}})
	} else {
		children = append(children, map[string]any{"kind": "columns", "children": []any{
			map[string]any{"kind": "action", "label": "Decide on gatekeeper", "href": it.URL, "icon": "external-link", "variant": "primary", "tooltip": "Opens gatekeeper's page for this call in a new tab"},
			page,
		}})
	}

	text, tone := expiry(it, now)
	return map[string]any{
		"kind": "section", "title": clip(it.Tool, 100), "boxed": true,
		"value": text, "value_tone": tone, "children": children,
	}
}

// SessionPane is the pane of one session's waiting approvals. It always fits
// the host's payload cap, trimming arguments and then whole approvals.
func SessionPane(items []Item, now time.Time) map[string]any {
	build := func(shown []Item, argBytes, hidden int) map[string]any {
		blocks := []any{map[string]any{"kind": "note", "text": "These tool calls wait for a decision on gatekeeper's page. Approving there runs the call exactly as shown."}}
		for _, it := range shown {
			blocks = append(blocks, paneItem(it, now, argBytes))
		}
		if hidden > 0 {
			blocks = append(blocks, map[string]any{"kind": "note", "tone": "warn", "text": fmt.Sprintf("%d more waiting: see the Approvals page.", hidden)})
		}
		return map[string]any{"title": "Approvals", "default_location": "right", "icon": "shield-alert", "blocks": blocks}
	}
	size := func(p map[string]any) int { b, _ := json.Marshal(p); return len(b) }
	for _, argBytes := range []int{paneArgumentBytes, 500, 0} {
		if p := build(items, argBytes, 0); size(p) <= payloadBudget {
			return p
		}
	}
	for n := len(items) - 1; n > 0; n-- {
		if p := build(items[:n], 0, len(items)-n); size(p) <= payloadBudget {
			return p
		}
	}
	return build(items[:1], 0, len(items)-1)
}

// PageItem and PageDecision are the page's view of an approval and of a
// finished one. The page renders them with textContent only.
type PageItem struct {
	ID      string `json:"id"`
	Session string `json:"session"`
	Label   string `json:"label"`
	Tool    string `json:"tool"`
	Server  string `json:"server"`
	Name    string `json:"name"`
	// Summary is one plain line saying what the call does.
	Summary   string `json:"summary"`
	Arguments string `json:"arguments"`
	// Truncated means what the page shows is not the whole call (a long value
	// was cut by the store or to fit the payload).
	Truncated   bool       `json:"truncated"`
	Facts       []PageFact `json:"facts"`
	Rule        string     `json:"rule"`
	Tier        int        `json:"tier"`
	RequestedAt string     `json:"requestedAt"`
	ExpiresAt   string     `json:"expiresAt"`
	URL         string     `json:"url"`
}

type PageFact struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type PageDecision struct {
	ID      string `json:"id"`
	Session string `json:"session"`
	Tool    string `json:"tool"`
	Outcome string `json:"outcome"`
	Channel string `json:"channel"`
	Reason  string `json:"reason"`
	At      string `json:"at"`
}

type PageAction struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Summary   string `json:"summary"`
	CreatedAt string `json:"createdAt"`
	ExpiresAt string `json:"expiresAt"`
	URL       string `json:"url"`
}

// PageStateView is the JSON the page reads through plugins.uiState.
type PageStateView struct {
	Version    int            `json:"version"`
	Connected  bool           `json:"connected"`
	Now        string         `json:"now"`
	Gatekeeper string         `json:"gatekeeper"`
	Actions    []PageAction   `json:"actions"`
	Pending    []PageItem     `json:"pending"`
	More       int            `json:"more"`
	History    []PageDecision `json:"history"`
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func pageItem(it Item, argBytes int) PageItem {
	p := PageItem{
		ID: it.ID, Session: it.Session, Label: it.Label, Tool: it.Tool, Server: it.Server, Name: it.Name, Summary: Summary(it),
		Arguments: it.Arguments, Rule: it.Rule, Tier: it.Tier, RequestedAt: rfc(it.RequestedAt), ExpiresAt: rfc(it.ExpiresAt),
		Facts: make([]PageFact, 0, len(it.Facts)), Truncated: it.Incomplete, URL: it.URL,
	}
	if argBytes >= 0 && len(it.Arguments) > argBytes {
		p.Arguments, p.Truncated = truncate(it.Arguments, argBytes), true
	}
	for _, f := range it.Facts {
		p.Facts = append(p.Facts, PageFact(f))
	}
	return p
}

// PageState builds the page's state. It always fits the host's payload cap:
// the oldest approvals keep their arguments whole for as long as the budget
// lasts, later ones are cut (and flagged), and what still does not fit is
// counted in More.
func PageState(items []Item, history []Decision, actions []Action, origin string, connected bool, now time.Time) PageStateView {
	st := PageStateView{Version: 1, Connected: connected, Now: rfc(now), Gatekeeper: origin, Actions: make([]PageAction, 0, len(actions)), Pending: []PageItem{}, History: make([]PageDecision, 0, len(history))}
	for _, a := range actions {
		st.Actions = append(st.Actions, PageAction{ID: a.ID, Kind: a.Kind, Summary: a.Summary, CreatedAt: rfc(a.CreatedAt), ExpiresAt: rfc(a.ExpiresAt), URL: a.URL})
	}
	for _, d := range history {
		st.History = append(st.History, PageDecision{ID: d.ID, Session: d.Session, Tool: d.Tool, Outcome: d.Outcome, Channel: d.Channel, Reason: d.Reason, At: rfc(d.At)})
	}
	sorted := slices.Clone(items)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].RequestedAt.Before(sorted[j].RequestedAt) })
	size := func() int { b, _ := json.Marshal(st); return len(b) }
	for i, it := range sorted {
		whole := pageItem(it, -1)
		st.Pending = append(st.Pending, whole)
		if size() <= payloadBudget {
			continue
		}
		st.Pending[len(st.Pending)-1] = pageItem(it, pageShrunkBytes)
		if size() <= payloadBudget {
			continue
		}
		st.Pending = st.Pending[:len(st.Pending)-1]
		st.More = len(sorted) - i
		break
	}
	return st
}

// summaryRunes bounds Summary so it stays a label, not a document.
const summaryRunes = 240

// Per-piece bounds for agent-controlled text in a Summary, so one long value
// cannot crowd out the rest of the label.
const (
	targetRunes = 60  // repo, branch, remote
	textRunes   = 100 // title, commit subject
)

// oneLine folds every line break and control character into a space, so an
// agent-controlled value cannot start a second line of a plain-text label. Other
// characters that draw nothing or reorder text (zero-width, bidi, tag, private
// use, unassigned, non-ASCII spaces) become a visible ⟦U+XXXX⟧ marker, because a
// toast or pane shows plain text and would carry them unseen.
func oneLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < ' ' || r == 0x7f || r == 0x85 || unicode.In(r, unicode.Zl, unicode.Zp):
			b.WriteByte(' ')
		case r != ' ' && (!unicode.IsGraphic(r) || unicode.Is(unicode.Zs, r)):
			fmt.Fprintf(&b, "⟦U+%04X⟧", r)
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func (it Item) fact(key string) string {
	for _, f := range it.Facts {
		if f.Key == key {
			return f.Value
		}
	}
	return ""
}

// firstOf is the first non-empty fact among keys, as one line.
func (it Item) firstOf(keys ...string) string {
	for _, k := range keys {
		if v := oneLine(it.fact(k)); v != "" {
			return v
		}
	}
	return ""
}

// Summary is one plain line saying what an approval would do. It is built from
// gatekeeper's facts and is never markdown; the page and the toast show it as
// text.
func Summary(it Item) string {
	target := func(keys ...string) string { return clip(it.firstOf(keys...), targetRunes) }
	repo := target("repo", "repo_path")
	remote := target("remote")
	inRemote := func(s string) string {
		if remote != "" {
			return s + " (" + remote + ")"
		}
		return s
	}
	var s string
	switch {
	case it.Server != "" || it.Name != "":
		s = oneLine(it.Server + " · " + it.Name)
	case it.Tool == "git_commit":
		s = "Commit"
		if repo != "" {
			s += " in " + repo
		}
		if first, _, _ := strings.Cut(strings.TrimSpace(it.fact("message")), "\n"); oneLine(first) != "" {
			s += ": " + clip(oneLine(first), textRunes)
		}
	case it.Tool == "pr_create":
		// Where it goes comes first, the agent's own words last, so they can
		// neither push the target out of the label nor pose as it.
		s = "Open PR"
		if head, base := target("head"), target("base"); head != "" && base != "" {
			s += " " + head + " → " + base
		}
		s = inRemote(s)
		if t := clip(it.firstOf("title"), textRunes); t != "" {
			s += `: "` + t + `"`
		}
	case it.Tool == "pr_merge":
		s = "Merge PR"
		if n := target("number"); n != "" {
			s += " #" + n
		}
		if m := target("method"); m != "" {
			s += " with " + m
		}
		s = inRemote(s)
	default:
		s = oneLine(it.Tool)
	}
	return clip(s, summaryRunes)
}
