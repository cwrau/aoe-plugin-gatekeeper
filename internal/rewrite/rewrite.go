// Package rewrite holds the mcp.rewrite wire types and the pure logic that
// turns a request into the upstream set to register and the response to return.
package rewrite

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/pathmap"
)

// CoreName is the name of the gatekeeper core MCP entry added to every session.
const CoreName = "gatekeeper"

const credRef = "AOE_PLUGIN_MCP_CRED_"

const (
	maxCommandBytes = 4096
	maxArgs         = 256
	maxArgBytes     = 8192
	maxEnvEntries   = 256
	maxHeaders      = 64
	maxValueBytes   = 8192
	maxURLBytes     = 4096
)

var upstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Reasons a server is removed from a session.
const (
	ReasonNoCredential = "AoE handed no credential for it; pick this plugin as the MCP gateway in AoE's settings"
	ReasonRemote       = "plugin-served servers are not supported in remote mode yet"
	ReasonOAuth        = "it needs an OAuth login, which gatekeeper cannot do yet"
	ReasonName         = "gatekeeper needs a name matching [a-z0-9][a-z0-9_-]{0,63}"
)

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

// Upstream is where the MCP gateway reaches an entry AoE serves, with the
// credential AoE minted for this session.
type Upstream struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Server is an MCP server definition in the AoE wire format. A server with
// Serve set carries no url, credential or command: it is a plugin-served
// marker. Plugin names the contributing plugin and Upstream is only set in
// the gateway hook's request; neither is ever sent back.
type Server struct {
	Name     string            `json:"name"`
	Type     string            `json:"type,omitempty"`
	Command  string            `json:"command,omitempty"`
	Args     []string          `json:"args,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	URL      string            `json:"url,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Serve    *Serve            `json:"serve,omitempty"`
	Plugin   string            `json:"plugin,omitempty"`
	Upstream *Upstream         `json:"upstream,omitempty"`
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

// Removal is a server the session does not get, and why.
type Removal struct {
	Name   string
	Reason string
}

// Options tune MakePlan. Remote registers names only, so definitions are not
// checked and AoE-served entries cannot be forwarded. OAuth names the servers
// a probe found to need an OAuth login.
type Options struct {
	Remote bool
	OAuth  map[string]bool
}

// Plan is the classification of a request's servers.
type Plan struct {
	Upstreams map[string]Server
	Proxied   []string
	Dropped   []string
	Removed   []Removal
}

// MakePlan routes every server through gatekeeper. A server gatekeeper cannot
// take is removed with a reason instead of being forwarded unproxied. Reasons
// never contain a value from the definition.
func MakePlan(req Request, o Options) Plan {
	p := Plan{Upstreams: map[string]Server{}}
	for _, s := range req.Servers {
		if s.Name == CoreName {
			p.Dropped = append(p.Dropped, s.Name)
			continue
		}
		def, reason := classify(s, o)
		if reason != "" {
			p.Removed = append(p.Removed, Removal{Name: s.Name, Reason: reason})
			continue
		}
		p.Upstreams[s.Name] = def
		p.Proxied = append(p.Proxied, s.Name)
	}
	sort.Strings(p.Proxied)
	sort.Strings(p.Dropped)
	sort.Slice(p.Removed, func(i, j int) bool { return p.Removed[i].Name < p.Removed[j].Name })
	return p
}

func classify(s Server, o Options) (Server, string) {
	if !upstreamName.MatchString(s.Name) {
		return Server{}, ReasonName
	}
	if s.Upstream != nil || aoeServed(s) {
		if o.Remote {
			return Server{}, ReasonRemote
		}
		if s.Upstream == nil {
			return Server{}, ReasonNoCredential
		}
		def := Server{Name: s.Name, Type: "http", URL: s.Upstream.URL, Headers: s.Upstream.Headers}
		if err := validate(def); err != "" {
			return Server{}, err
		}
		return def, ""
	}
	def := Server{Name: s.Name, Type: s.Type, Command: s.Command, Args: s.Args, Env: s.Env, URL: s.URL, Headers: s.Headers}
	if o.Remote {
		return def, ""
	}
	if err := validate(def); err != "" {
		return Server{}, err
	}
	if o.OAuth[s.Name] {
		return Server{}, ReasonOAuth
	}
	return def, ""
}

// aoeServed reports an entry whose credential only AoE holds: a serve marker,
// a plugin's entry, or one carrying a credential reference.
func aoeServed(s Server) bool {
	if s.Serve != nil || s.Plugin != "" {
		return true
	}
	for _, m := range []map[string]string{s.Env, s.Headers} {
		for _, v := range m {
			if strings.Contains(v, credRef) {
				return true
			}
		}
	}
	return false
}

// OAuthCandidates are the servers MakePlan would proxy as http or sse without
// an Authorization header: the only ones that can need an OAuth login.
func OAuthCandidates(req Request) []Server {
	var out []Server
	for _, s := range req.Servers {
		if s.Name == CoreName || (s.Type != "http" && s.Type != "sse") || s.Upstream != nil || aoeServed(s) {
			continue
		}
		if _, reason := classify(s, Options{}); reason != "" {
			continue
		}
		if !hasAuthorization(s.Headers) {
			out = append(out, s)
		}
	}
	return out
}

func hasAuthorization(h map[string]string) bool {
	for k := range h {
		if strings.EqualFold(k, "Authorization") {
			return true
		}
	}
	return false
}

// validate mirrors gatekeeper's own check of an upstream definition, so one
// bad server is removed instead of failing the whole registration.
func validate(d Server) string {
	switch d.Type {
	case "", "stdio":
		switch {
		case d.Command == "":
			return "a stdio server needs a command"
		case d.URL != "" || len(d.Headers) > 0:
			return "a stdio server must not set url or headers"
		case len(d.Command) > maxCommandBytes || hasNUL(d.Command):
			return "its command is too long or invalid"
		case len(d.Args) > maxArgs:
			return "it has too many args"
		case len(d.Env) > maxEnvEntries:
			return "it has too many env entries"
		}
		for _, a := range d.Args {
			if len(a) > maxArgBytes || hasNUL(a) {
				return "an arg is too long or invalid"
			}
		}
		for k, v := range d.Env {
			if !validEnvKey(k) {
				return "an env name is invalid"
			}
			if len(v) > maxValueBytes || hasNUL(v) {
				return "an env value is too long or invalid"
			}
		}
	case "http", "sse":
		if d.Command != "" || len(d.Args) > 0 || len(d.Env) > 0 {
			return "an " + d.Type + " server must not set command, args or env"
		}
		if d.URL == "" {
			return "an " + d.Type + " server needs a url"
		}
		if len(d.URL) > maxURLBytes {
			return "its url is too long"
		}
		u, err := url.Parse(d.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "its url must be an absolute http(s) URL"
		}
		if len(d.Headers) > maxHeaders {
			return "it has too many headers"
		}
		for k, v := range d.Headers {
			if !validHeaderName(k) {
				return "a header name is invalid"
			}
			if len(v) > maxValueBytes || hasControl(v) {
				return "a header value is too long or invalid"
			}
		}
	default:
		return "gatekeeper does not know its server type"
	}
	return ""
}

func hasNUL(s string) bool { return strings.IndexByte(s, 0) >= 0 }

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

func validEnvKey(k string) bool {
	if k == "" || len(k) > 256 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c == '_', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func validHeaderName(k string) bool {
	if k == "" || len(k) > 256 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// Response builds the hook answer: every proxied server and the core entry are
// replaced by an entry of the same name that AoE serves through this plugin
// without a prefix, so agents keep their tool names. Removed servers are
// dropped. Only names appear in it, never a value from an original server and
// no credential.
func (p Plan) Response() Response {
	drop := append(append([]string{}, p.Proxied...), p.Dropped...)
	for _, r := range p.Removed {
		drop = append(drop, r.Name)
	}
	sort.Strings(drop)
	add := make([]Server, 0, len(p.Proxied)+1)
	for _, name := range p.Proxied {
		add = append(add, Server{Name: name, Serve: bareName()})
	}
	add = append(add, Server{Name: CoreName, Serve: bareName()})
	return Response{Drop: drop, Add: add}
}
