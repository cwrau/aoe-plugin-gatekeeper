// Package rewrite holds the mcp.rewrite wire types and the pure logic that
// turns a request plus the user's rules into the upstream set to register and
// the response to return.
package rewrite

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rules"
)

// CoreName is the name of the gatekeeper core MCP entry added to every session.
const CoreName = "gatekeeper"

var upstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Server is an MCP server definition in the AoE wire format.
type Server struct {
	Name    string            `json:"name"`
	Type    string            `json:"type,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Sandbox describes the container a sandboxed session runs in.
type Sandbox struct {
	ContainerWorkdir *string         `json:"container_workdir"`
	Mounts           []pathmap.Mount `json:"mounts"`
}

// Request is the mcp.rewrite hook input.
type Request struct {
	SessionID string   `json:"session_id"`
	Agent     string   `json:"agent"`
	Sandboxed bool     `json:"sandboxed"`
	Profile   *string  `json:"profile"`
	Cwd       string   `json:"cwd"`
	Sandbox   *Sandbox `json:"sandbox"`
	Servers   []Server `json:"servers"`
}

// Response is the mcp.rewrite hook output.
type Response struct {
	Drop []string `json:"drop"`
	Add  []Server `json:"add"`
}

// Plan is the classification of a request's servers.
type Plan struct {
	Upstreams map[string]Server
	Proxied   []string
	Dropped   []string
}

// MakePlan classifies every server. A proxied server whose name gatekeeper
// cannot use as a URL segment is an error (fail closed): forwarding it
// unproxied would defeat the plugin, and silently omitting it would hide the
// problem. Errors name the server, never its values.
func MakePlan(req Request, rs []rules.Rule) (Plan, error) {
	p := Plan{Upstreams: map[string]Server{}}
	for _, s := range req.Servers {
		if s.Name == CoreName {
			p.Dropped = append(p.Dropped, s.Name)
			continue
		}
		switch rules.ModeFor(rs, s.Name) {
		case rules.Passthrough:
		case rules.Drop:
			p.Dropped = append(p.Dropped, s.Name)
		default:
			if !upstreamName.MatchString(s.Name) {
				return Plan{}, fmt.Errorf("cannot proxy MCP server %q: name must match [a-z0-9][a-z0-9_-]{0,63}; rename it, or add a passthrough or drop rule", s.Name)
			}
			p.Upstreams[s.Name] = s
			p.Proxied = append(p.Proxied, s.Name)
		}
	}
	sort.Strings(p.Proxied)
	sort.Strings(p.Dropped)
	return p, nil
}

// Response builds the hook answer. Only names, gateway URLs and the bearer
// token appear in it, never a value from an original server.
func (p Plan) Response(gatewayURL, token string) Response {
	base := strings.TrimRight(gatewayURL, "/")
	auth := map[string]string{"Authorization": "Bearer " + token}
	drop := append(append([]string{}, p.Proxied...), p.Dropped...)
	sort.Strings(drop)
	add := make([]Server, 0, len(p.Proxied)+1)
	for _, name := range p.Proxied {
		add = append(add, Server{Name: name, Type: "http", URL: base + "/mcp/" + name, Headers: auth})
	}
	add = append(add, Server{Name: CoreName, Type: "http", URL: base + "/mcp", Headers: auth})
	return Response{Drop: drop, Add: add}
}
