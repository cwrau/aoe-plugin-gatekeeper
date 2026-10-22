// Package proxy answers the mcp.tools.* requests AoE forwards from an agent by
// replaying them against gatekeeper's MCP listener with the gatekeeper token of
// the calling AoE session. gatekeeper does the policy and approval work; this
// only moves JSON-RPC across.
//
// Error text is fixed. Anything gatekeeper or the token store said stays out of
// the replies, since AoE shows them to the agent and logs them.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/jsonrpc"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

const (
	// MaxResult caps one gatekeeper response, the same ceiling AoE applies to
	// forwarded results.
	MaxResult = 4 << 20
	// DefaultCeiling is AoE's own limit for a forwarded call. gatekeeper
	// approvals can wait up to 10 minutes, so it must not be lower.
	DefaultCeiling = 600 * time.Second
)

var (
	sessionIDPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,120}$`)
	upstreamNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

	errBadRequest = errors.New("invalid MCP request")
	errNoSession  = errors.New("no gatekeeper session for this AoE session")
	errUpstream   = errors.New("gatekeeper request failed")
)

// TokenSource finds the gatekeeper token of an AoE session. An unknown session
// is (_, false, nil); a failing store is an error.
type TokenSource interface {
	Get(ctx context.Context, sessionID string) (string, bool, error)
}

// Proxy forwards tools/list and tools/call to gatekeeper.
type Proxy struct {
	tokens TokenSource
	mcpURL func(context.Context) (string, error)
	http   *http.Client
	// Ceiling bounds one forwarded call.
	Ceiling time.Duration

	mu       sync.Mutex
	inflight map[string]context.CancelFunc
}

// New builds a Proxy. mcpURL returns gatekeeper's MCP listener as the host
// reaches it, read per call so a changed setting applies at once.
func New(tokens TokenSource, mcpURL func(context.Context) (string, error)) *Proxy {
	return &Proxy{
		tokens:  tokens,
		mcpURL:  mcpURL,
		Ceiling: DefaultCeiling,
		http: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		inflight: map[string]context.CancelFunc{},
	}
}

// Register installs the mcp.tools.* handlers and the mcp.cancel notification.
func (p *Proxy) Register(c *jsonrpc.Conn) {
	c.Handle("mcp.tools.list", p.List)
	c.Handle("mcp.tools.call", p.Call)
	c.OnNotify("mcp.cancel", p.Cancel)
}

type request struct {
	Server    string          `json:"server"`
	SessionID *string         `json:"session_id"`
	Cursor    string          `json:"cursor"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// List answers mcp.tools.list.
func (p *Proxy) List(ctx context.Context, raw json.RawMessage) (any, error) {
	return p.forward(ctx, raw, "tools/list", func(r request) (map[string]any, error) {
		params := map[string]any{}
		if r.Cursor != "" {
			params["cursor"] = r.Cursor
		}
		return params, nil
	})
}

// Call answers mcp.tools.call. A tool-level failure, including a policy denial,
// is a normal result with isError set and passes through unchanged.
func (p *Proxy) Call(ctx context.Context, raw json.RawMessage) (any, error) {
	return p.forward(ctx, raw, "tools/call", func(r request) (map[string]any, error) {
		if r.Name == "" {
			return nil, errBadRequest
		}
		params := map[string]any{"name": r.Name}
		if len(r.Arguments) > 0 && string(r.Arguments) != "null" {
			params["arguments"] = r.Arguments
		}
		return params, nil
	})
}

// Cancel answers the mcp.cancel notification by aborting the named request.
// It needs no reply, and a request that already finished is not an error.
func (p *Proxy) Cancel(raw json.RawMessage) {
	var r struct {
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(raw, &r) != nil || r.RequestID == "" {
		return
	}
	p.mu.Lock()
	cancel := p.inflight[r.RequestID]
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (p *Proxy) inflightCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.inflight)
}

func (p *Proxy) forward(ctx context.Context, raw json.RawMessage, method string, build func(request) (map[string]any, error)) (any, error) {
	var r request
	if json.Unmarshal(raw, &r) != nil || r.SessionID == nil || !sessionIDPattern.MatchString(*r.SessionID) {
		return nil, errBadRequest
	}
	path, ok := endpointPath(r.Server)
	if !ok {
		return nil, errBadRequest
	}
	params, err := build(r)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, p.Ceiling)
	defer cancel()
	if id := jsonrpc.RequestID(ctx); id != "" {
		p.mu.Lock()
		p.inflight[id] = cancel
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			delete(p.inflight, id)
			p.mu.Unlock()
		}()
	}

	token, found, err := p.tokens.Get(ctx, *r.SessionID)
	switch {
	case err != nil:
		return nil, errUpstream
	case !found:
		return nil, errNoSession
	}
	base, err := p.mcpURL(ctx)
	if err != nil {
		return nil, errUpstream
	}
	return p.post(ctx, strings.TrimRight(base, "/")+path, token, method, params)
}

// endpointPath maps a served server name to gatekeeper's path: the core tools
// live at /mcp, every proxied upstream at /mcp/<name>.
func endpointPath(server string) (string, bool) {
	switch {
	case server == rewrite.CoreName:
		return "/mcp", true
	case upstreamNameRegex.MatchString(server):
		return "/mcp/" + server, true
	}
	return "", false
}

func (p *Proxy) post(ctx context.Context, url, token, method string, params map[string]any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, errBadRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, errUpstream
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, errUpstream
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return nil, errUpstream
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResult+1))
	if err != nil || len(data) > MaxResult {
		return nil, errUpstream
	}
	var msgs [][]byte
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		msgs = sseMessages(data)
	} else {
		msgs = [][]byte{data}
	}
	for _, m := range msgs {
		var env struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(m, &env) != nil || string(env.ID) != "1" {
			continue
		}
		if len(env.Error) > 0 && string(env.Error) != "null" || len(env.Result) == 0 {
			return nil, errUpstream
		}
		return env.Result, nil
	}
	return nil, errUpstream
}

// sseMessages returns the data payload of each event in a text/event-stream
// body; multi-line data is joined with newlines as the format defines.
func sseMessages(data []byte) [][]byte {
	var out [][]byte
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, []byte(strings.Join(cur, "\n")))
			cur = nil
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), MaxResult+1)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if rest, ok := strings.CutPrefix(line, "data:"); ok {
			cur = append(cur, strings.TrimPrefix(rest, " "))
		}
	}
	flush()
	return out
}
