package rules

import "testing"

func TestModeFor(t *testing.T) {
	rs := []Rule{
		{Match: "filesystem", Mode: Passthrough},
		{Match: "internal-*", Mode: Drop},
		{Match: "*", Mode: Proxy},
	}
	cases := []struct {
		name string
		want Mode
	}{
		{"filesystem", Passthrough},
		{"filesystem2", Proxy},
		{"internal-x", Drop},
		{"Internal-x", Proxy}, // case-sensitive: falls to the * rule
		{"anything", Proxy},
	}
	for _, c := range cases {
		if got := ModeFor(rs, c.name); got != c.want {
			t.Errorf("ModeFor(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestModeForDefaultsToProxy(t *testing.T) {
	if got := ModeFor(nil, "x"); got != Proxy {
		t.Fatalf("got %q", got)
	}
}

func TestModeForFirstMatchWins(t *testing.T) {
	rs := []Rule{{"a*", Drop}, {"ab", Passthrough}}
	if got := ModeFor(rs, "ab"); got != Drop {
		t.Fatalf("got %q", got)
	}
}

func TestParse(t *testing.T) {
	good, err := Parse([]map[string]any{{"match": "fs", "mode": "passthrough"}})
	if err != nil || len(good) != 1 || good[0] != (Rule{"fs", Passthrough}) {
		t.Fatalf("good: %v %v", good, err)
	}
	bad := [][]map[string]any{
		{{"match": "", "mode": "proxy"}},
		{{"match": "x", "mode": "allow"}},
		{{"match": "x"}},
		{{"mode": "proxy"}},
		{{"match": 3, "mode": "proxy"}},
		{{"match": "[", "mode": "proxy"}}, // malformed glob
	}
	for i, b := range bad {
		if _, err := Parse(b); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}
