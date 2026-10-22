package rewrite

import (
	"encoding/json"
	"slices"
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
	resp := p.Response()
	if strings.Join(resp.Drop, ",") != "home-assistant,noisy" {
		t.Fatalf("drop: %v", resp.Drop)
	}
	if len(resp.Add) != 2 {
		t.Fatalf("add: %+v", resp.Add)
	}
	// Served entries keep the bare name (no prefix), so each replaces the
	// original of that name, and carry nothing else: aoe fills in the daemon URL
	// and credential after the last hook.
	for i, name := range []string{"home-assistant", CoreName} {
		a := resp.Add[i]
		if a.Name != name || a.Serve == nil || a.Serve.Prefix == nil || *a.Serve.Prefix {
			t.Fatalf("add[%d]: %+v", i, a)
		}
		if a.Type != "" || a.URL != "" || a.Command != "" || len(a.Args) != 0 || len(a.Env) != 0 || len(a.Headers) != 0 {
			t.Fatalf("add[%d] carries more than name and serve: %+v", i, a)
		}
	}
}

func TestResponseJSONShape(t *testing.T) {
	p, err := MakePlan(Request{Servers: []Server{srv("ha", "stdio")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p.Response())
	want := `{"drop":["ha"],"add":[{"name":"ha","serve":{"prefix":false}},{"name":"gatekeeper","serve":{"prefix":false}}]}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

func TestServedEntryCarryingADefinitionFailsClosed(t *testing.T) {
	// AoE sends plugin-served entries as bare markers. One that also carries a
	// definition is not a marker, and skipping it would bypass the rules.
	for name, s := range map[string]Server{
		"command": {Name: "other", Serve: &Serve{}, Command: "uvx"},
		"url":     {Name: "other", Serve: &Serve{}, URL: "https://h/?k=SECRET"},
		"env":     {Name: "other", Serve: &Serve{}, Env: map[string]string{"K": "SECRET"}},
		"headers": {Name: "other", Serve: &Serve{}, Headers: map[string]string{"A": "SECRET"}},
		"type":    {Name: "other", Serve: &Serve{}, Type: "http"},
		"args":    {Name: "other", Serve: &Serve{}, Args: []string{"x"}},
	} {
		_, err := MakePlan(Request{Servers: []Server{s}}, nil)
		if err == nil || !strings.Contains(err.Error(), "other") || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestDropRuleAppliesToServedMarkers(t *testing.T) {
	rs := []rules.Rule{{Match: "other", Mode: rules.Drop}}
	p, err := MakePlan(Request{Servers: []Server{{Name: "other", Serve: &Serve{}}}}, rs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Response().Drop, "other") {
		t.Fatalf("drop rule ignored for a served marker: %v", p.Response().Drop)
	}
}

func TestServedMarkerIsDroppedUnlessPassedThrough(t *testing.T) {
	// An earlier hook may have added a plugin-served marker entry (no url, no
	// credential). gatekeeper cannot proxy it, so keeping it would let its calls
	// skip gatekeeper's policy: it is dropped unless a rule opts it through.
	req := Request{Servers: []Server{{Name: "other", Serve: &Serve{}}, srv("ha", "stdio")}}
	for name, c := range map[string]struct {
		rs       []rules.Rule
		wantDrop bool
	}{
		"no rule":     {nil, true},
		"proxy rule":  {[]rules.Rule{{Match: "other", Mode: rules.Proxy}}, true},
		"drop rule":   {[]rules.Rule{{Match: "other", Mode: rules.Drop}}, true},
		"passthrough": {[]rules.Rule{{Match: "other", Mode: rules.Passthrough}}, false},
	} {
		p, err := MakePlan(req, c.rs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, ok := p.Upstreams["other"]; ok || len(p.Upstreams) != 1 {
			t.Fatalf("%s: upstreams: %+v", name, p.Upstreams)
		}
		if got := slices.Contains(p.Response().Drop, "other"); got != c.wantDrop {
			t.Errorf("%s: dropped=%v, want %v", name, got, c.wantDrop)
		}
	}
}

func TestResponseNeverCarriesOriginalSecrets(t *testing.T) {
	req := Request{Servers: []Server{{Name: "x", Type: "http", URL: "https://h/?k=SECRET", Headers: map[string]string{"A": "SECRET"}}}}
	p, err := MakePlan(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p.Response())
	if strings.Contains(string(b), "SECRET") {
		t.Fatalf("secret leaked into response: %s", b)
	}
}

func TestEmptyServerListStillAddsCoreEntry(t *testing.T) {
	p, err := MakePlan(Request{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := p.Response()
	// Nothing to drop: the core entry replaces nothing, and an absent name is
	// never listed in drop.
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
	r := p.Response()
	if len(r.Drop) != 1 || r.Drop[0] != "gatekeeper" || len(r.Add) != 1 || r.Add[0].Name != CoreName || r.Add[0].Serve == nil {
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
