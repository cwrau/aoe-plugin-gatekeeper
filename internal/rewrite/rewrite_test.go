package rewrite

import (
	"encoding/json"
	"strings"
	"testing"
)

func srv(name, typ string) Server { return Server{Name: name, Type: typ, Command: "c"} }

func httpSrv(name, url string, headers map[string]string) Server {
	return Server{Name: name, Type: "http", URL: url, Headers: headers}
}

func removed(p Plan) map[string]string {
	out := map[string]string{}
	for _, r := range p.Removed {
		out[r.Name] = r.Reason
	}
	return out
}

func TestEveryServerIsProxied(t *testing.T) {
	req := Request{Servers: []Server{
		{Name: "home-assistant", Type: "stdio", Command: "uvx", Env: map[string]string{"TOKEN": "s3cret"}},
		srv("filesystem", "stdio"),
		httpSrv("docs", "https://docs.example/mcp", map[string]string{"Authorization": "Bearer k"}),
	}}
	p := MakePlan(req, Options{})
	if len(p.Upstreams) != 3 || p.Upstreams["home-assistant"].Env["TOKEN"] != "s3cret" || len(p.Removed) != 0 {
		t.Fatalf("%+v", p)
	}
	resp := p.Response()
	if strings.Join(resp.Drop, ",") != "docs,filesystem,home-assistant" {
		t.Fatalf("drop: %v", resp.Drop)
	}
	if len(resp.Add) != 4 {
		t.Fatalf("add: %+v", resp.Add)
	}
	for i, name := range []string{"docs", "filesystem", "home-assistant", CoreName} {
		a := resp.Add[i]
		if a.Name != name || a.Serve == nil || a.Serve.Prefix == nil || *a.Serve.Prefix {
			t.Fatalf("add[%d]: %+v", i, a)
		}
		if a.Type != "" || a.URL != "" || a.Command != "" || len(a.Args) != 0 || len(a.Env) != 0 || len(a.Headers) != 0 || a.Upstream != nil {
			t.Fatalf("add[%d] carries more than name and serve: %+v", i, a)
		}
	}
}

func TestResponseJSONShape(t *testing.T) {
	b, _ := json.Marshal(MakePlan(Request{Servers: []Server{srv("ha", "stdio")}}, Options{}).Response())
	want := `{"drop":["ha"],"add":[{"name":"ha","serve":{"prefix":false}},{"name":"gatekeeper","serve":{"prefix":false}}]}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

func TestAPluginServedEntryGoesThroughGatekeeperWithTheGatewayCredential(t *testing.T) {
	up := &Upstream{URL: "http://127.0.0.1:8080/mcp/plugins/io.cwrau.jobs/jobs", Headers: map[string]string{"Authorization": "Bearer CRED", "X-AoE-Session": "s1"}}
	req := Request{Servers: []Server{
		{Name: "jobs", Type: "http", URL: "http://127.0.0.1:8080/mcp/plugins/io.cwrau.jobs/jobs", Plugin: "io.cwrau.jobs",
			Headers: map[string]string{"Authorization": "Bearer ${AOE_PLUGIN_MCP_CRED_abc}", "X-AoE-Session": "s1"}, Upstream: up},
		{Name: "aoe", Type: "http", URL: "http://127.0.0.1:8080/mcp",
			Headers: map[string]string{"Authorization": "Bearer ${AOE_PLUGIN_MCP_CRED_def}"}, Upstream: &Upstream{URL: "http://127.0.0.1:8080/mcp", Headers: map[string]string{"Authorization": "Bearer CRED2"}}},
		{Name: "wakeup", Serve: &Serve{}, Plugin: "io.cwrau.wakeup", Upstream: &Upstream{URL: "http://127.0.0.1:8080/mcp/plugins/io.cwrau.wakeup/wakeup", Headers: map[string]string{"Authorization": "Bearer CRED3"}}},
	}}
	p := MakePlan(req, Options{})
	if len(p.Removed) != 0 {
		t.Fatalf("%v", p.Removed)
	}
	jobs := p.Upstreams["jobs"]
	if jobs.Type != "http" || jobs.URL != up.URL || jobs.Headers["Authorization"] != "Bearer CRED" || jobs.Headers["X-AoE-Session"] != "s1" || jobs.Upstream != nil || jobs.Plugin != "" {
		t.Fatalf("jobs: %+v", jobs)
	}
	if p.Upstreams["aoe"].Headers["Authorization"] != "Bearer CRED2" || p.Upstreams["wakeup"].URL == "" || p.Upstreams["wakeup"].Serve != nil {
		t.Fatalf("%+v", p.Upstreams)
	}
	b, _ := json.Marshal(p.Response())
	if strings.Contains(string(b), "CRED") || strings.Contains(string(b), "upstream") {
		t.Fatalf("a handed credential must never go back to AoE: %s", b)
	}
}

func TestAPluginServedEntryWithoutACredentialIsRemoved(t *testing.T) {
	req := Request{Servers: []Server{
		{Name: "wakeup", Serve: &Serve{}, Plugin: "io.cwrau.wakeup"},
		{Name: "jobs", Type: "http", URL: "http://127.0.0.1:8080/mcp/plugins/io.cwrau.jobs/jobs", Plugin: "io.cwrau.jobs", Headers: map[string]string{"Authorization": "Bearer ${AOE_PLUGIN_MCP_CRED_abc}"}},
		{Name: "aoe", Type: "http", URL: "http://127.0.0.1:8080/mcp", Headers: map[string]string{"Authorization": "Bearer ${AOE_PLUGIN_MCP_CRED_def}"}},
		{Name: "fwd", Type: "stdio", Command: "aoe-forwarder", Env: map[string]string{"AOE_PLUGIN_MCP_TOKEN": "${AOE_PLUGIN_MCP_CRED_x}"}},
	}}
	p := MakePlan(req, Options{})
	if len(p.Upstreams) != 0 {
		t.Fatalf("%+v", p.Upstreams)
	}
	got := removed(p)
	for _, name := range []string{"wakeup", "jobs", "aoe", "fwd"} {
		if !strings.Contains(got[name], "gateway") {
			t.Fatalf("%s: %q", name, got[name])
		}
	}
	if strings.Join(p.Response().Drop, ",") != "aoe,fwd,jobs,wakeup" {
		t.Fatalf("%v", p.Response().Drop)
	}
}

func TestRemoteModeRemovesPluginServedEntries(t *testing.T) {
	req := Request{Servers: []Server{
		{Name: "jobs", Type: "http", URL: "http://d/mcp/plugins/j/jobs", Plugin: "j", Upstream: &Upstream{URL: "http://d", Headers: map[string]string{"Authorization": "Bearer CRED"}}},
		srv("ha", "stdio"),
	}}
	p := MakePlan(req, Options{Remote: true})
	if _, ok := p.Upstreams["jobs"]; ok || !strings.Contains(removed(p)["jobs"], "remote") || len(p.Upstreams) != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestServersGatekeeperCannotTakeAreRemovedWithAReason(t *testing.T) {
	req := Request{Servers: []Server{
		srv("Upper", "stdio"),
		srv("has.dot", "stdio"),
		{Name: "nocmd", Type: "stdio"},
		{Name: "stdiourl", Type: "stdio", Command: "c", URL: "https://x"},
		{Name: "nourl", Type: "http"},
		{Name: "relurl", Type: "http", URL: "/mcp?k=SECRET"},
		{Name: "ftp", Type: "http", URL: "ftp://h/x"},
		{Name: "httpcmd", Type: "http", URL: "https://h", Command: "c"},
		{Name: "weird", Type: "websocket", URL: "wss://h"},
		{Name: "markerdef", Serve: &Serve{}, Command: "uvx", Env: map[string]string{"K": "SECRET"}},
		srv("ok", "stdio"),
	}}
	p := MakePlan(req, Options{})
	if len(p.Upstreams) != 1 || p.Upstreams["ok"].Command == "" {
		t.Fatalf("%+v", p.Upstreams)
	}
	got := removed(p)
	if len(got) != 10 {
		t.Fatalf("%v", got)
	}
	for name, reason := range got {
		if reason == "" || strings.Contains(reason, "SECRET") {
			t.Fatalf("%s: %q", name, reason)
		}
	}
	if !strings.Contains(got["Upper"], "name") {
		t.Fatalf("%q", got["Upper"])
	}
}

func TestOAuthServersAreRemovedUntilGatekeeperCanLogIn(t *testing.T) {
	req := Request{Servers: []Server{httpSrv("linear", "https://mcp.linear.app/mcp", nil), httpSrv("public", "https://p/mcp", nil)}}
	p := MakePlan(req, Options{OAuth: map[string]bool{"linear": true}})
	if _, ok := p.Upstreams["linear"]; ok || !strings.Contains(removed(p)["linear"], "OAuth") {
		t.Fatalf("%+v", p)
	}
	if _, ok := p.Upstreams["public"]; !ok {
		t.Fatal("a server that answered without asking for a login stays")
	}
}

func TestOAuthCandidatesAreHTTPServersWithoutAnAuthorizationHeader(t *testing.T) {
	req := Request{Servers: []Server{
		httpSrv("a", "https://a", nil),
		{Name: "b", Type: "sse", URL: "https://b"},
		httpSrv("c", "https://c", map[string]string{"authorization": "Bearer x"}),
		srv("d", "stdio"),
		{Name: "e", Type: "http", URL: "http://d/mcp", Upstream: &Upstream{URL: "http://d/mcp"}},
		{Name: "f", Type: "http", URL: "http://d/mcp/plugins/p/f", Plugin: "p"},
		httpSrv("Bad.Name", "https://g", nil),
	}}
	var got []string
	for _, s := range OAuthCandidates(req) {
		got = append(got, s.Name)
	}
	if strings.Join(got, ",") != "a,b" {
		t.Fatalf("%v", got)
	}
}

func TestEmptyServerListStillAddsCoreEntry(t *testing.T) {
	r := MakePlan(Request{}, Options{}).Response()
	if len(r.Drop) != 0 || len(r.Add) != 1 || r.Add[0].Name != CoreName {
		t.Fatalf("%+v", r)
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"drop":[]`) {
		t.Fatalf("drop must marshal as []: %s", b)
	}
}

func TestUserServerNamedGatekeeperIsReplacedByCoreEntry(t *testing.T) {
	p := MakePlan(Request{Servers: []Server{httpSrv("gatekeeper", "https://x", nil)}}, Options{})
	if _, ok := p.Upstreams["gatekeeper"]; ok || len(p.Removed) != 0 {
		t.Fatalf("%+v", p)
	}
	r := p.Response()
	if len(r.Drop) != 1 || r.Drop[0] != "gatekeeper" || len(r.Add) != 1 || r.Add[0].Name != CoreName || r.Add[0].Serve == nil {
		t.Fatalf("%+v", r)
	}
}

func TestRequestDecodesAoEShape(t *testing.T) {
	raw := `{"session_id":"s1","agent":"claude","sandboxed":true,"profile":null,"cwd":"/h/wt",
	  "sandbox":{"container_workdir":"/workspace/wt","mounts":[{"host":"/h/wt","container":"/workspace/wt","read_only":false}]},
	  "servers":[{"name":"a","type":"stdio","command":"c","args":["x"],"env":{"K":"V"},"timeout":30},
	    {"name":"acme_s__docs","type":"http","url":"http://d/x","plugin":"acme.s","upstream":{"url":"http://127.0.0.1:1/mcp/plugins/acme.s/docs","headers":{"Authorization":"Bearer C"}}}]}`
	var r Request
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	if r.SessionID != "s1" || !r.Sandboxed || r.Sandbox == nil || len(r.Sandbox.Mounts) != 1 || r.Servers[0].Env["K"] != "V" {
		t.Fatalf("%+v", r)
	}
	if r.Servers[1].Plugin != "acme.s" || r.Servers[1].Upstream == nil || r.Servers[1].Upstream.Headers["Authorization"] != "Bearer C" {
		t.Fatalf("%+v", r.Servers[1])
	}
}
