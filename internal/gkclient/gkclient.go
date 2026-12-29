// Package gkclient is a minimal client for gatekeeper-mcp's admin API on its
// unix socket. Errors never contain request bodies, so secrets in upstream
// definitions cannot leak through them.
package gkclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rewrite"
)

const (
	requestTimeout = 5 * time.Second
	maxResponse    = 1 << 20
)

// idPattern matches gatekeeper session ids (hex). Validating client-side keeps
// empty or dot ids from turning into router 404s (which Revoke would treat as
// success) and lets paths be built without escaping.
var idPattern = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

var errInvalidID = errors.New("invalid gatekeeper session id")

// Client talks to the admin socket: http for one-shot requests, stream for the
// long-lived event stream, which must not have an overall timeout.
type Client struct {
	http, stream *http.Client
	remote       bool
}

type Session struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("gatekeeper returned %d: %s", e.Code, e.Msg)
}

func New(socketPath string) *Client {
	client := func(timeout time.Duration) *http.Client {
		return &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
				},
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Client{http: client(requestTimeout), stream: client(0)}
}

// NewRemote talks to the admin socket of a remote proxy. It registers sessions
// the same way, but only ever names upstreams: definitions stay on the host
// that holds the secrets, and the profile is chosen there too.
func NewRemote(socketPath string) *Remote {
	c := New(socketPath)
	c.remote = true
	return &Remote{c}
}

type Remote struct{ *Client }

func (r *Remote) RegisterNamed(ctx context.Context, label, profile string, paths []pathmap.Pair, expiresIn time.Duration, names []string) (string, string, error) {
	return r.register(ctx, label, profile, paths, expiresIn, names, nil)
}

// def is the upstream definition as gatekeeper accepts it: rewrite.Server
// without Name, which gatekeeper rejects as an unknown field.
type def struct {
	Type    string            `json:"type,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	u := url.URL{Scheme: "http", Host: "gatekeeper", Path: path}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("gatekeeper admin socket: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("read gatekeeper response: %w", err)
	}
	if len(data) > maxResponse {
		return fmt.Errorf("gatekeeper response exceeds %d bytes", maxResponse)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return &StatusError{Code: resp.StatusCode, Msg: e.Error}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode gatekeeper response: %w", err)
		}
	}
	return nil
}

func (c *Client) Register(ctx context.Context, label, profile string, paths []pathmap.Pair, expiresIn time.Duration, sandboxed bool) (string, string, error) {
	return c.register(ctx, label, profile, paths, expiresIn, nil, &sandboxed)
}

func upstreamNames(defs map[string]rewrite.Server) []string {
	names := make([]string, 0, len(defs))
	for name := range defs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Client) register(ctx context.Context, label, profile string, paths []pathmap.Pair, expiresIn time.Duration, names []string, sandboxed *bool) (string, string, error) {
	req := struct {
		Label     string         `json:"label"`
		Profile   string         `json:"profile,omitempty"`
		PathMap   []pathmap.Pair `json:"path_map"`
		ExpiresIn string         `json:"expires_in,omitempty"`
		Upstreams []string       `json:"upstreams,omitempty"`
		Sandboxed *bool          `json:"sandboxed,omitempty"`
	}{Label: label, Profile: profile, PathMap: paths, Upstreams: names, Sandboxed: sandboxed}
	if c.remote {
		req.Profile, req.Sandboxed = "", nil
	}
	if expiresIn > 0 {
		req.ExpiresIn = expiresIn.String()
	}
	var resp struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := c.do(ctx, "POST", "/sessions", req, &resp); err != nil {
		return "", "", err
	}
	if resp.ID == "" || resp.Token == "" {
		return "", "", errors.New("gatekeeper returned an incomplete session")
	}
	return resp.ID, resp.Token, nil
}

func (c *Client) SetUpstreams(ctx context.Context, id string, defs map[string]rewrite.Server) error {
	if !idPattern.MatchString(id) {
		return errInvalidID
	}
	if c.remote {
		return c.do(ctx, "PUT", "/sessions/"+id+"/upstreams", struct {
			Names []string `json:"names"`
		}{upstreamNames(defs)}, nil)
	}
	body := make(map[string]def, len(defs))
	for name, s := range defs {
		body[name] = def{Type: s.Type, Command: s.Command, Args: s.Args, Env: s.Env, URL: s.URL, Headers: s.Headers}
	}
	return c.do(ctx, "PUT", "/sessions/"+id+"/upstreams", body, nil)
}

func (c *Client) List(ctx context.Context) ([]Session, error) {
	var out []Session
	if err := c.do(ctx, "GET", "/sessions", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) Revoke(ctx context.Context, id string) error {
	if !idPattern.MatchString(id) {
		return errInvalidID
	}
	err := c.do(ctx, "DELETE", "/sessions/"+id, nil, nil)
	var se *StatusError
	if errors.As(err, &se) && se.Code == http.StatusNotFound {
		return nil
	}
	return err
}

func (c *Client) SetTitles(ctx context.Context, titles map[string]string) error {
	return c.do(ctx, "PUT", "/aoe/titles", titles, nil)
}
