// Package oauthprobe finds MCP servers that need an OAuth login: an http or
// sse server answering a plain call with 401 and a Bearer challenge.
package oauthprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

const (
	ttl            = 10 * time.Minute
	errTTL         = time.Minute
	defaultTimeout = 3 * time.Second
	maxCache       = 1024
)

var initialize = []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"aoe-plugin-gatekeeper-probe","version":"1"}}}`)

type entry struct {
	oauth bool
	until time.Time
}

// Prober probes servers and caches the answers.
type Prober struct {
	client  *http.Client
	timeout time.Duration
	now     func() time.Time

	mu    sync.Mutex
	cache map[[32]byte]entry
}

// New returns a Prober that never follows redirects.
func New() *Prober {
	return &Prober{
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		timeout: defaultTimeout,
		now:     time.Now,
		cache:   map[[32]byte]entry{},
	}
}

// Probe returns the names of the servers that asked for an OAuth login. A
// server that did not answer in time counts as not asking.
func (p *Prober) Probe(ctx context.Context, servers []rewrite.Server) map[string]bool {
	out := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, s := range servers {
		key := cacheKey(s)
		if e, ok := p.cached(key); ok {
			if e {
				out[s.Name] = true
			}
			continue
		}
		wg.Add(1)
		go func(s rewrite.Server) {
			defer wg.Done()
			oauth, err := p.probe(ctx, s)
			life := ttl
			if err != nil {
				life = errTTL
			}
			p.store(key, entry{oauth: oauth, until: p.now().Add(life)})
			if oauth {
				mu.Lock()
				out[s.Name] = true
				mu.Unlock()
			}
		}(s)
	}
	wg.Wait()
	return out
}

func (p *Prober) cached(key [32]byte) (bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.cache[key]
	if !ok || !p.now().Before(e.until) {
		return false, false
	}
	return e.oauth, true
}

func (p *Prober) store(key [32]byte, e entry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.cache) >= maxCache {
		now := p.now()
		for k, old := range p.cache {
			if !now.Before(old.until) {
				delete(p.cache, k)
			}
		}
		if len(p.cache) >= maxCache {
			clear(p.cache)
		}
	}
	p.cache[key] = e
}

var errNoAnswer = errors.New("no usable answer")

func (p *Prober) probe(ctx context.Context, s rewrite.Server) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	var req *http.Request
	var err error
	if s.Type == "sse" {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
		if err == nil {
			req.Header.Set("Accept", "text/event-stream")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(initialize))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
		}
	}
	if err != nil {
		return false, err
	}
	for k, v := range s.Headers {
		req.Header.Set(k, v)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return false, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		for _, v := range resp.Header.Values("WWW-Authenticate") {
			if len(v) >= 6 && strings.EqualFold(v[:6], "bearer") {
				return true, nil
			}
		}
		return false, nil
	}
	if resp.StatusCode >= 500 {
		return false, errNoAnswer
	}
	return false, nil
}

func cacheKey(s rewrite.Server) [32]byte {
	b, _ := json.Marshal([]any{s.Type, s.URL, s.Headers})
	return sha256.Sum256(b)
}
