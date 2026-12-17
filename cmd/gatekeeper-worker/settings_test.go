package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rules"
)

func fakeCall(values map[string]string, fail map[string]bool) func(context.Context, string, any) (json.RawMessage, error) {
	return func(_ context.Context, _ string, params any) (json.RawMessage, error) {
		key := params.(map[string]any)["key"].(string)
		if fail[key] {
			return nil, errors.New("host error")
		}
		v, ok := values[key]
		if !ok {
			return json.RawMessage(`{"value":null}`), nil
		}
		return json.RawMessage(`{"value":` + v + `}`), nil
	}
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadSettingsDefaults(t *testing.T) {
	s, sock, err := loadSettings(context.Background(), fakeCall(nil, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Expiry != 720*time.Hour || s.Profile != "" || len(s.Rules) != 0 {
		t.Fatalf("%+v", s)
	}
	if sock != "/run/user/1000/gatekeeper/admin.sock" {
		t.Fatal(sock)
	}
}

func TestHostPassthroughDefaultsOnAndCanBeTurnedOff(t *testing.T) {
	e := env(map[string]string{"XDG_RUNTIME_DIR": "/r"})
	s, _, err := loadSettings(context.Background(), fakeCall(nil, nil), e)
	if err != nil || !s.HostPassthrough {
		t.Fatalf("%+v %v", s, err)
	}
	s, _, err = loadSettings(context.Background(), fakeCall(map[string]string{"host_passthrough": `false`}, nil), e)
	if err != nil || s.HostPassthrough {
		t.Fatalf("%+v %v", s, err)
	}
	if _, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"host_passthrough": `"no"`}, nil), e); err == nil || !strings.Contains(err.Error(), "host_passthrough") {
		t.Fatalf("%v", err)
	}
}

func TestStateDirFollowsXDG(t *testing.T) {
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"xdg":          {map[string]string{"XDG_STATE_HOME": "/s", "HOME": "/home/u"}, "/s/aoe-plugin-gatekeeper"},
		"home":         {map[string]string{"HOME": "/home/u"}, "/home/u/.local/state/aoe-plugin-gatekeeper"},
		"relative xdg": {map[string]string{"XDG_STATE_HOME": "s", "HOME": "/home/u"}, "/home/u/.local/state/aoe-plugin-gatekeeper"},
		"none":         {map[string]string{}, ""},
		"relative":     {map[string]string{"HOME": "home"}, ""},
	} {
		c.env["XDG_RUNTIME_DIR"] = "/r"
		s, _, err := loadSettings(context.Background(), fakeCall(nil, nil), env(c.env))
		if err != nil || s.StateDir != c.want {
			t.Errorf("%s: %q %v", name, s.StateDir, err)
		}
	}
}

func TestLoadSettingsValues(t *testing.T) {
	s, sock, err := loadSettings(context.Background(), fakeCall(map[string]string{
		"profile":              `"strict"`,
		"session_expiry_hours": `24`,
		"admin_socket":         `"/tmp/a.sock"`,
		"rules":                `[{"_id":"1","match":"fs","mode":"passthrough"},{"match":"*","mode":"proxy"}]`,
	}, nil), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.Profile != "strict" || s.Expiry != 24*time.Hour || sock != "/tmp/a.sock" {
		t.Fatalf("%+v %s", s, sock)
	}
	if len(s.Rules) != 2 || s.Rules[0] != (rules.Rule{Match: "fs", Mode: rules.Passthrough}) {
		t.Fatalf("%+v", s.Rules)
	}
}

func TestLoadSettingsErrors(t *testing.T) {
	good := env(map[string]string{"XDG_RUNTIME_DIR": "/r"})
	cases := map[string]struct {
		call func(context.Context, string, any) (json.RawMessage, error)
		env  func(string) string
	}{
		"host error":      {fakeCall(nil, map[string]bool{"rules": true}), good},
		"bad rules":       {fakeCall(map[string]string{"rules": `[{"match":"x","mode":"nope"}]`}, nil), good},
		"rules not list":  {fakeCall(map[string]string{"rules": `"x"`}, nil), good},
		"expiry zero":     {fakeCall(map[string]string{"session_expiry_hours": `0`}, nil), good},
		"expiry negative": {fakeCall(map[string]string{"session_expiry_hours": `-3`}, nil), good},
		"expiry huge":     {fakeCall(map[string]string{"session_expiry_hours": `721`}, nil), good},
		"expiry string":   {fakeCall(map[string]string{"session_expiry_hours": `"abc"`}, nil), good},
		"no socket dir":   {fakeCall(nil, nil), env(nil)},
	}
	for name, c := range cases {
		if _, _, err := loadSettings(context.Background(), c.call, c.env); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestLoadSettingsErrorsDoNotEchoValues(t *testing.T) {
	good := env(map[string]string{"XDG_RUNTIME_DIR": "/r"})
	for _, vals := range []map[string]string{
		{"session_expiry_hours": `"hunter2"`},
		{"rules": `[{"match":"hunter2","mode":"nope"}]`},
		{"rules": `"hunter2"`},
	} {
		_, _, err := loadSettings(context.Background(), fakeCall(vals, nil), good)
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%v: err %v", vals, err)
		}
	}
}

func TestLoadSettingsHonoursContextDeadline(t *testing.T) {
	blocked := func(ctx context.Context, _ string, _ any) (json.RawMessage, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, err := loadSettings(ctx, blocked, env(map[string]string{"XDG_RUNTIME_DIR": "/r"})); err == nil {
		t.Fatal("want error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
}

func TestLoadSettingsRejectsBadAdminSocket(t *testing.T) {
	for _, v := range []string{`"rel/admin.sock"`, `"/tmp/a\u0000b.sock"`, `5`} {
		_, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"admin_socket": v}, nil), env(nil))
		if err == nil || strings.Contains(err.Error(), "rel/admin") {
			t.Errorf("%s: err %v", v, err)
		}
	}
}

func TestLoadMCPURLDefaultAndValue(t *testing.T) {
	got, err := loadMCPURL(context.Background(), fakeCall(nil, nil))
	if err != nil || got != "http://127.0.0.1:8787" {
		t.Fatalf("default: %q %v", got, err)
	}
	got, err = loadMCPURL(context.Background(), fakeCall(map[string]string{"mcp_url": `"https://gw.example:9000/"`}, nil))
	if err != nil || got != "https://gw.example:9000/" {
		t.Fatalf("value: %q %v", got, err)
	}
}

func TestLoadMCPURLErrors(t *testing.T) {
	for name, vals := range map[string]map[string]string{
		"bad scheme":   {"mcp_url": `"ftp://x"`},
		"no host":      {"mcp_url": `"http://"`},
		"userinfo":     {"mcp_url": `"http://u:p@gw:1"`},
		"query":        {"mcp_url": `"http://gw:1/?a=b"`},
		"force query":  {"mcp_url": `"http://gw:1/?"`},
		"fragment":     {"mcp_url": `"http://gw:1/#x"`},
		"not a string": {"mcp_url": `5`},
	} {
		if _, err := loadMCPURL(context.Background(), fakeCall(vals, nil)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := loadMCPURL(context.Background(), fakeCall(nil, map[string]bool{"mcp_url": true})); err == nil {
		t.Error("host error: want error")
	}
}

func TestLoadMCPURLErrorsDoNotEchoValues(t *testing.T) {
	for _, v := range []string{`"http://user:hunter2@gw:1"`, `"ftp://hunter2"`, `"http://gw:1/?token=hunter2"`} {
		_, err := loadMCPURL(context.Background(), fakeCall(map[string]string{"mcp_url": v}, nil))
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: err %v", v, err)
		}
	}
}

func TestLoadSettingsOwnDeadline(t *testing.T) {
	old := settingsTimeout
	settingsTimeout = 50 * time.Millisecond
	t.Cleanup(func() { settingsTimeout = old })
	blocked := func(ctx context.Context, _ string, _ any) (json.RawMessage, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	if _, _, err := loadSettings(context.Background(), blocked, env(map[string]string{"XDG_RUNTIME_DIR": "/r"})); err == nil {
		t.Fatal("want error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
}

func TestLoadSettingsRejectsFractionalExpiry(t *testing.T) {
	for _, v := range []string{`1.5`, `24.25`, `719.9`} {
		_, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"session_expiry_hours": v}, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/r"}))
		if err == nil || !strings.Contains(err.Error(), "whole number") {
			t.Errorf("%s: err %v", v, err)
		}
	}
	// A whole number written with a fraction part is still whole.
	if s, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"session_expiry_hours": `2.0`}, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/r"})); err != nil || s.Expiry != 2*time.Hour {
		t.Errorf("2.0: %v %v", s.Expiry, err)
	}
}

func TestLoadSettingsRelativeXDGRuntimeDirDoesNotBlameTheSetting(t *testing.T) {
	_, _, err := loadSettings(context.Background(), fakeCall(nil, nil), env(map[string]string{"XDG_RUNTIME_DIR": "rel"}))
	if err == nil || !strings.Contains(err.Error(), "XDG_RUNTIME_DIR must be absolute") || strings.Contains(err.Error(), "setting admin_socket") {
		t.Fatalf("err %v", err)
	}
}

func TestLoadSettingsRejectsOverlongSocketPaths(t *testing.T) {
	long := "/" + strings.Repeat("a", 110)
	_, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"admin_socket": `"` + long + `"`}, nil), env(nil))
	if err == nil || !strings.Contains(err.Error(), "too long") || strings.Contains(err.Error(), long) {
		t.Fatalf("setting: %v", err)
	}
	_, _, err = loadSettings(context.Background(), fakeCall(nil, nil), env(map[string]string{"XDG_RUNTIME_DIR": long}))
	if err == nil || !strings.Contains(err.Error(), "too long") || strings.Contains(err.Error(), "setting admin_socket") {
		t.Fatalf("derived: %v", err)
	}
	// Boundary: 103 bytes is accepted, 104 is not (sun_path includes the NUL).
	ok := "/" + strings.Repeat("a", 102)
	if _, sock, err := loadSettings(context.Background(), fakeCall(map[string]string{"admin_socket": `"` + ok + `"`}, nil), env(nil)); err != nil || sock != ok {
		t.Fatalf("103 bytes: %v", err)
	}
	if _, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"admin_socket": `"` + ok + `a"`}, nil), env(nil)); err == nil {
		t.Fatal("104 bytes must fail")
	}
}

func TestLoadAdminSocketDefaultAndValue(t *testing.T) {
	sock, err := loadAdminSocket(context.Background(), fakeCall(nil, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}))
	if err != nil || sock != "/run/user/1000/gatekeeper/admin.sock" {
		t.Fatalf("default: %q %v", sock, err)
	}
	sock, err = loadAdminSocket(context.Background(), fakeCall(map[string]string{"admin_socket": `"/tmp/a.sock"`}, nil), env(nil))
	if err != nil || sock != "/tmp/a.sock" {
		t.Fatalf("value: %q %v", sock, err)
	}
}

func TestLoadAdminSocketIgnoresOtherSettings(t *testing.T) {
	// The approvals stream must not die because the hook's rules are invalid.
	bad := map[string]string{"admin_socket": `"/tmp/a.sock"`, "rules": `[{"match":"x","mode":"nope"}]`, "session_expiry_hours": `0`}
	sock, err := loadAdminSocket(context.Background(), fakeCall(bad, nil), env(nil))
	if err != nil || sock != "/tmp/a.sock" {
		t.Fatalf("%q %v", sock, err)
	}
}

func TestLoadAdminSocketErrors(t *testing.T) {
	for name, c := range map[string]struct {
		call func(context.Context, string, any) (json.RawMessage, error)
		env  func(string) string
	}{
		"relative":       {fakeCall(map[string]string{"admin_socket": `"rel/a.sock"`}, nil), env(nil)},
		"not a string":   {fakeCall(map[string]string{"admin_socket": `5`}, nil), env(nil)},
		"too long":       {fakeCall(map[string]string{"admin_socket": `"/` + strings.Repeat("a", 110) + `"`}, nil), env(nil)},
		"no runtime dir": {fakeCall(nil, nil), env(nil)},
		"host error":     {fakeCall(nil, map[string]bool{"admin_socket": true}), env(map[string]string{"XDG_RUNTIME_DIR": "/r"})},
	} {
		if _, err := loadAdminSocket(context.Background(), c.call, c.env); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestLoadSettingsRemoteMode(t *testing.T) {
	s, sock, err := loadSettings(context.Background(), fakeCall(map[string]string{"mode": `"remote"`}, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}))
	if err != nil {
		t.Fatal(err)
	}
	if !s.Remote || sock != "/run/user/1000/gatekeeper-remote/admin.sock" {
		t.Fatalf("%+v %s", s, sock)
	}
}

func TestLoadSettingsLocalModeIsTheDefault(t *testing.T) {
	for _, vals := range []map[string]string{nil, {"mode": `"local"`}, {"mode": `""`}} {
		s, sock, err := loadSettings(context.Background(), fakeCall(vals, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}))
		if err != nil || s.Remote || sock != "/run/user/1000/gatekeeper/admin.sock" {
			t.Fatalf("%v: %+v %s %v", vals, s, sock, err)
		}
	}
}

func TestLoadSettingsRemoteModeKeepsAnExplicitSocket(t *testing.T) {
	s, sock, err := loadSettings(context.Background(), fakeCall(map[string]string{"mode": `"remote"`, "admin_socket": `"/tmp/r.sock"`}, nil), env(nil))
	if err != nil || !s.Remote || sock != "/tmp/r.sock" {
		t.Fatalf("%+v %s %v", s, sock, err)
	}
}

func TestLoadSettingsRejectsAnUnknownMode(t *testing.T) {
	for _, v := range []string{`"remot"`, `"Remote"`, `1`, `true`} {
		_, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"mode": v}, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}))
		if err == nil || !strings.Contains(err.Error(), "setting mode") {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func TestLoadSettingsRemoteModeRefusesAProfile(t *testing.T) {
	_, _, err := loadSettings(context.Background(), fakeCall(map[string]string{"mode": `"remote"`, "profile": `"strict"`}, nil), env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}))
	if err == nil || !strings.Contains(err.Error(), "profile") || !strings.Contains(err.Error(), "remote") || strings.Contains(err.Error(), "strict") {
		t.Fatalf("a profile is chosen on the main gatekeeper for a remote host, silently ignoring it would mislead: %v", err)
	}
}

func TestLoadMCPURLDefaultsToTheRemoteProxyInRemoteMode(t *testing.T) {
	got, err := loadMCPURL(context.Background(), fakeCall(map[string]string{"mode": `"remote"`}, nil))
	if err != nil || got != "http://127.0.0.1:8790" {
		t.Fatalf("%q %v", got, err)
	}
	got, err = loadMCPURL(context.Background(), fakeCall(map[string]string{"mode": `"remote"`, "mcp_url": `"http://127.0.0.1:9000"`}, nil))
	if err != nil || got != "http://127.0.0.1:9000" {
		t.Fatalf("%q %v", got, err)
	}
	got, err = loadMCPURL(context.Background(), fakeCall(nil, nil))
	if err != nil || got != "http://127.0.0.1:8787" {
		t.Fatalf("%q %v", got, err)
	}
}
