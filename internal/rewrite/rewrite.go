// Package rewrite holds the mcp.rewrite wire types and the pure logic that
// turns a request plus the user's rules into the upstream set to register and
// the response to return.
package rewrite

import (
	"fmt"
	"regexp"
	"sort"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rules"
)

// CoreName is the name of the gatekeeper core MCP entry added to every session.
const CoreName = "gatekeeper"

var upstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Serve marks a server as served by a plugin worker through the AoE daemon.
// In a hook reply AoE fills in the daemon URL and credential after the last
// hook. Prefix defaults to true (agent-visible key <plugin prefix>__<name>);
// false keeps the bare server name, and the entry then replaces a server of
// that name like any other added entry.
type Serve struct {
	Prefix *bool `json:"prefix,omitempty"`
}

// bareName serves an entry under its own name, replacing the original.
func bareName() *Serve {
	no := false
	return &Serve{Prefix: &no}
}

// Server is an MCP server definition in the AoE wire format. A server with
// Serve set carries no url, credential or command: it is a plugin-served
// marker (in a reply, an entry for AoE to resolve; in a request, one an earlier
// hook added).
type Server struct {
	Name    string            `json:"name"`
	Type    string            `json:"type,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Serve   *Serve            `json:"serve,omitempty"`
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
		if s.Serve != nil && s.Name != CoreName {
			// A plugin-served marker has no definition, so gatekeeper cannot
			// proxy it, and keeping it would let its calls skip gatekeeper's
			// policy. It is dropped unless a passthrough rule opts it through.
			// Anything beyond a bare marker fails closed.
			if s.Type != "" || s.Command != "" || len(s.Args) != 0 || len(s.Env) != 0 || s.URL != "" || len(s.Headers) != 0 {
				return Plan{}, fmt.Errorf("MCP server %q is plugin-served but carries a definition", s.Name)
			}
			if rules.ModeFor(rs, s.Name) != rules.Passthrough {
				p.Dropped = append(p.Dropped, s.Name)
			}
			continue
		}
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

// Response builds the hook answer: every proxied server and the core entry are
// replaced by an entry of the same name that AoE serves through this plugin
// without a prefix, so agents keep their tool names. Only names appear in it,
// never a value from an original server and no credential. Only names present
// in the request are dropped; the core entry replaces nothing.
func (p Plan) Response() Response {
	drop := append(append([]string{}, p.Proxied...), p.Dropped...)
	sort.Strings(drop)
	add := make([]Server, 0, len(p.Proxied)+1)
	for _, name := range p.Proxied {
		add = append(add, Server{Name: name, Serve: bareName()})
	}
	add = append(add, Server{Name: CoreName, Serve: bareName()})
	return Response{Drop: drop, Add: add}
}
