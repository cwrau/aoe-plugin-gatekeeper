package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/rules"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/service"
)

const (
	// defaultMCPURL is where gatekeeper's MCP listener answers on the host: the
	// socket-proxy port from its README, which also reaches a loopback listener.
	defaultMCPURL  = "http://127.0.0.1:8787"
	maxExpiryHours = 720
	// maxSocketPath is the conservative unix socket sun_path limit (104 on
	// BSD/macOS, 108 on Linux, both including the trailing NUL).
	maxSocketPath = 104
)

// settingsTimeout bounds the whole settings load, well below the hook's 10 s.
// A variable so tests can shrink it.
var settingsTimeout = 4 * time.Second

// settingKeys are all keys loadSettings reads, fetched concurrently.
var settingKeys = []string{"profile", "session_expiry_hours", "rules", "admin_socket", "mode", "host_passthrough"}

const stateDirName = "aoe-plugin-gatekeeper"

func stateDir(getenv func(string) string) string {
	if dir := getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, stateDirName)
	}
	if home := getenv("HOME"); filepath.IsAbs(home) {
		return filepath.Join(home, ".local", "state", stateDirName)
	}
	return ""
}

func boolValue(vals map[string]json.RawMessage, key string, def bool) (bool, error) {
	v := vals[key]
	if v == nil {
		return def, nil
	}
	var b bool
	if err := json.Unmarshal(v, &b); err != nil {
		return false, fmt.Errorf("setting %s must be true or false", key)
	}
	return b, nil
}

const (
	defaultRemoteMCPURL = "http://127.0.0.1:8790"
	modeLocal           = "local"
	modeRemote          = "remote"
)

func modeValue(vals map[string]json.RawMessage) (bool, error) {
	mode, err := stringValue(vals, "mode", modeLocal)
	if err != nil {
		return false, err
	}
	switch mode {
	case modeLocal:
		return false, nil
	case modeRemote:
		return true, nil
	}
	return false, errors.New("setting mode must be local or remote")
}

func loadRemote(ctx context.Context, call callFunc) (bool, error) {
	v, err := getValue(ctx, call, "mode")
	if err != nil {
		return false, err
	}
	return modeValue(map[string]json.RawMessage{"mode": v})
}

type callFunc func(ctx context.Context, method string, params any) (json.RawMessage, error)

func getValue(ctx context.Context, call callFunc, key string) (json.RawMessage, error) {
	raw, err := call(ctx, "config.get", map[string]any{"key": key})
	if err != nil {
		return nil, fmt.Errorf("read setting %s: %w", key, err)
	}
	var reply struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, fmt.Errorf("decode setting %s: malformed reply", key)
	}
	if len(reply.Value) == 0 || string(reply.Value) == "null" {
		return nil, nil
	}
	return reply.Value, nil
}

// fetchAll reads every setting key concurrently; any failure fails the load.
func fetchAll(ctx context.Context, call callFunc) (map[string]json.RawMessage, error) {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		out  = map[string]json.RawMessage{}
		errs = map[string]error{}
	)
	for _, key := range settingKeys {
		wg.Go(func() {
			v, err := getValue(ctx, call, key)
			mu.Lock()
			defer mu.Unlock()
			out[key], errs[key] = v, err
		})
	}
	wg.Wait()
	for _, key := range settingKeys { // deterministic error choice
		if errs[key] != nil {
			return nil, errs[key]
		}
	}
	return out, nil
}

func stringValue(vals map[string]json.RawMessage, key, def string) (string, error) {
	v := vals[key]
	if v == nil {
		return def, nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", fmt.Errorf("setting %s must be a string", key)
	}
	if s == "" {
		return def, nil
	}
	return s, nil
}

// loadMCPURL reads gatekeeper's MCP listener as the host reaches it. The proxy
// calls it per request, so a changed setting applies at once. Errors name the
// key, never the value (a URL may hold userinfo).
func loadMCPURL(ctx context.Context, call callFunc) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, settingsTimeout)
	defer cancel()
	v, err := getValue(ctx, call, "mcp_url")
	if err != nil {
		return "", err
	}
	remote, err := loadRemote(ctx, call)
	if err != nil {
		return "", err
	}
	def := defaultMCPURL
	if remote {
		def = defaultRemoteMCPURL
	}
	got, err := stringValue(map[string]json.RawMessage{"mcp_url": v}, "mcp_url", def)
	if err != nil {
		return "", err
	}
	u, perr := url.Parse(got)
	switch {
	case perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "":
		return "", errors.New("setting mcp_url must be an http(s) URL with a host")
	case u.User != nil:
		return "", errors.New("setting mcp_url must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "":
		return "", errors.New("setting mcp_url must not contain a query or fragment")
	}
	return got, nil
}

// loadSettings reads the plugin settings once, under a single deadline, and
// returns them with the resolved admin socket path. Errors reach the host
// verbatim, so they name keys, never values (a URL may hold userinfo).
func loadSettings(ctx context.Context, call callFunc, getenv func(string) string) (service.Settings, string, error) {
	var s service.Settings
	ctx, cancel := context.WithTimeout(ctx, settingsTimeout)
	defer cancel()
	vals, err := fetchAll(ctx, call)
	if err != nil {
		return s, "", err
	}

	if s.Remote, err = modeValue(vals); err != nil {
		return s, "", err
	}
	if s.Profile, err = stringValue(vals, "profile", ""); err != nil {
		return s, "", err
	}
	if s.Remote && s.Profile != "" {
		return s, "", errors.New("setting profile cannot be used in remote mode: the policy profile of a remote host is set on the main gatekeeper")
	}

	hours := float64(maxExpiryHours)
	if v := vals["session_expiry_hours"]; v != nil {
		if err := json.Unmarshal(v, &hours); err != nil {
			return s, "", errors.New("setting session_expiry_hours must be a number")
		}
	}
	if hours != math.Trunc(hours) {
		return s, "", errors.New("setting session_expiry_hours must be a whole number")
	}
	if hours < 1 || hours > maxExpiryHours {
		return s, "", fmt.Errorf("setting session_expiry_hours must be between 1 and %d", maxExpiryHours)
	}
	s.Expiry = time.Duration(hours * float64(time.Hour))

	if s.HostPassthrough, err = boolValue(vals, "host_passthrough", true); err != nil {
		return s, "", err
	}
	s.StateDir = stateDir(getenv)

	if raw := vals["rules"]; raw != nil {
		var items []map[string]any
		if err := json.Unmarshal(raw, &items); err != nil {
			return s, "", errors.New("setting rules must be a list of objects")
		}
		if s.Rules, err = rules.Parse(items); err != nil {
			return s, "", fmt.Errorf("setting rules: %w", err)
		}
	}

	sock, err := adminSocket(vals, getenv, s.Remote)
	return s, sock, err
}

// loadAdminSocket reads only the admin_socket setting, so the approvals stream
// keeps working when an unrelated setting (the hook's rules, say) is invalid.
func loadAdminSocket(ctx context.Context, call callFunc, getenv func(string) string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, settingsTimeout)
	defer cancel()
	v, err := getValue(ctx, call, "admin_socket")
	if err != nil {
		return "", err
	}
	return adminSocket(map[string]json.RawMessage{"admin_socket": v}, getenv, false)
}

// adminSocket resolves gatekeeper's admin socket path from the admin_socket
// setting, falling back to $XDG_RUNTIME_DIR/gatekeeper/admin.sock, or
// $XDG_RUNTIME_DIR/gatekeeper-remote/admin.sock for a remote proxy.
func adminSocket(vals map[string]json.RawMessage, getenv func(string) string, remote bool) (string, error) {
	sock, err := stringValue(vals, "admin_socket", "")
	if err != nil {
		return "", err
	}
	if sock == "" {
		dir := getenv("XDG_RUNTIME_DIR")
		if dir == "" {
			return "", errors.New("admin_socket is unset and XDG_RUNTIME_DIR is empty")
		}
		if !filepath.IsAbs(dir) {
			return "", errors.New("XDG_RUNTIME_DIR must be absolute")
		}
		name := "gatekeeper"
		if remote {
			name = "gatekeeper-remote"
		}
		sock = filepath.Join(dir, name, "admin.sock")
		if len(sock) >= maxSocketPath {
			return "", fmt.Errorf("admin socket path derived from XDG_RUNTIME_DIR is too long (limit %d bytes); set admin_socket to a shorter path", maxSocketPath-1)
		}
		return sock, nil
	}
	if !filepath.IsAbs(sock) || strings.ContainsRune(sock, 0) {
		return "", errors.New("setting admin_socket must be an absolute path")
	}
	if len(sock) >= maxSocketPath {
		return "", fmt.Errorf("setting admin_socket is too long (limit %d bytes)", maxSocketPath-1)
	}
	return sock, nil
}
