// Package rules decides, per MCP server name, whether the sandbox gets a
// gatekeeper-proxied endpoint, the original server, or nothing.
package rules

import (
	"fmt"
	"path"
)

type Mode string

const (
	Proxy       Mode = "proxy"
	Passthrough Mode = "passthrough"
	Drop        Mode = "drop"
)

type Rule struct {
	Match string
	Mode  Mode
}

// Parse validates the raw `rules` setting items. Malformed globs are
// rejected here so ModeFor never has to guess.
func Parse(raw []map[string]any) ([]Rule, error) {
	out := make([]Rule, 0, len(raw))
	for i, item := range raw {
		match, ok := item["match"].(string)
		if !ok || match == "" {
			return nil, fmt.Errorf("rules[%d]: match must be a non-empty string", i)
		}
		if _, err := path.Match(match, ""); err != nil {
			return nil, fmt.Errorf("rules[%d]: malformed glob", i)
		}
		mode, _ := item["mode"].(string)
		switch Mode(mode) {
		case Proxy, Passthrough, Drop:
		default:
			return nil, fmt.Errorf("rules[%d]: mode must be proxy, passthrough or drop", i)
		}
		out = append(out, Rule{Match: match, Mode: Mode(mode)})
	}
	return out, nil
}

// ModeFor returns the mode of the first rule whose glob matches name; a
// server matching no rule is proxied so a newly added MCP is protected from
// day one. path.Match treats '/' specially, but MCP server names never
// contain one, so '*' spans the whole name.
func ModeFor(rules []Rule, name string) Mode {
	for _, r := range rules {
		if ok, err := path.Match(r.Match, name); err == nil && ok {
			return r.Mode
		}
	}
	return Proxy
}
