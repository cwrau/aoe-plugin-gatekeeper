package rewrite

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rules"
)

func srv(name, typ string) Server { return Server{Name: name, Type: typ} }

func TestMakePlanModes(t *testing.T) {
	req := Request{Servers: []Server{
		{Name: "home-assistant", Type: "stdio", Command: "uvx", Env: map[string]string{"TOKEN": "s3cret"}},
		srv("filesystem", "stdio"),
		srv("noisy", "http"),
	}}
	rs := []rules.Rule{
		{Match: "filesystem", Mode: rules.Passthrough},
		{Match: "noisy", Mode: rules.Drop},
	}
	p, err := MakePlan(req, rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Upstreams) != 1 || p.Upstreams["home-assistant"].Env["TOKEN"] != "s3cret" {
		t.Fatalf("upstreams: %+v", p.Upstreams)
	}
	resp := p.Response("http://gw:8787/", "tok")
	if strings.Join(resp.Drop, ",") != "home-assistant,noisy" {
		t.Fatalf("drop: %v", resp.Drop)
	}
	if len(resp.Add) != 2 {
		t.Fatalf("add: %+v", resp.Add)
	}
	if resp.Add[0].Name != "home-assistant" || resp.Add[0].URL != "http://gw:8787/mcp/home-assistant" || resp.Add[0].Type != "http" {
		t.Fatalf("add[0]: %+v", resp.Add[0])
	}
	if resp.Add[1].Name != CoreName || resp.Add[1].URL != "http://gw:8787/mcp" {
		t.Fatalf("core: %+v", resp.Add[1])
	}
	for _, a := range resp.Add {
		if a.Headers["Authorization"] != "Bearer tok" {
			t.Fatalf("auth: %+v", a)
		}
	}
}

func TestResponseNeverCarriesOriginalSecrets(t *testing.T) {
	req := Request{Servers: []Server{{Name: "x", Type: "http", URL: "https://h/?k=SECRET", Headers: map[string]string{"A": "SECRET"}}}}
	p, err := MakePlan(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p.Response("http://gw", "tok"))
	if strings.Contains(string(b), "SECRET") {
		t.Fatalf("secret leaked into response: %s", b)
	}
}

func TestEmptyServerListStillAddsCoreEntry(t *testing.T) {
	p, err := MakePlan(Request{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := p.Response("http://gw", "t")
	if len(r.Drop) != 0 || len(r.Add) != 1 || r.Add[0].Name != CoreName {
		t.Fatalf("%+v", r)
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"drop":[]`) {
		t.Fatalf("drop must marshal as []: %s", b)
	}
}

func TestInvalidUpstreamNameFailsClosedOnlyWhenProxied(t *testing.T) {
	for _, bad := range []string{"Upper", "has.dot", "", strings.Repeat("a", 65), "-lead"} {
		if _, err := MakePlan(Request{Servers: []Server{srv(bad, "stdio")}}, nil); err == nil {
			t.Errorf("proxied name %q: want error", bad)
		}
	}
	// the same names are fine when not proxied
	rs := []rules.Rule{{Match: "*", Mode: rules.Drop}}
	if _, err := MakePlan(Request{Servers: []Server{srv("Upper", "stdio")}}, rs); err != nil {
		t.Fatalf("dropped bad name: %v", err)
	}
	rs = []rules.Rule{{Match: "*", Mode: rules.Passthrough}}
	if _, err := MakePlan(Request{Servers: []Server{srv("Upper", "stdio")}}, rs); err != nil {
		t.Fatalf("passthrough bad name: %v", err)
	}
}

func TestErrorNamesTheServerButNotItsValues(t *testing.T) {
	_, err := MakePlan(Request{Servers: []Server{{Name: "Bad", Type: "http", URL: "https://h/?k=SECRET"}}}, nil)
	if err == nil || !strings.Contains(err.Error(), "Bad") || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err: %v", err)
	}
}

func TestUserServerNamedGatekeeperIsReplacedByCoreEntry(t *testing.T) {
	p, err := MakePlan(Request{Servers: []Server{srv("gatekeeper", "http")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Upstreams["gatekeeper"]; ok {
		t.Fatal("must not register a user server named gatekeeper")
	}
	r := p.Response("http://gw", "t")
	if len(r.Drop) != 1 || r.Drop[0] != "gatekeeper" || len(r.Add) != 1 || r.Add[0].URL != "http://gw/mcp" {
		t.Fatalf("%+v", r)
	}
}

func TestRequestDecodesAoEShape(t *testing.T) {
	raw := `{"session_id":"s1","agent":"claude","sandboxed":true,"profile":null,"cwd":"/h/wt",
	  "sandbox":{"container_workdir":"/workspace/wt","mounts":[{"host":"/h/wt","container":"/workspace/wt","read_only":false}]},
	  "servers":[{"name":"a","type":"stdio","command":"c","args":["x"],"env":{"K":"V"}}]}`
	var r Request
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	if r.SessionID != "s1" || !r.Sandboxed || r.Sandbox == nil || len(r.Sandbox.Mounts) != 1 || r.Servers[0].Env["K"] != "V" {
		t.Fatalf("%+v", r)
	}
}
