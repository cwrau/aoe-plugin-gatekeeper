# aoe-plugin-gatekeeper

An Agent of Empires (AoE) plugin that
routes a sandboxed session's MCP servers through
gatekeeper-mcp. Credentials stay on
the host: the sandbox only gets URLs and a per-launch bearer token (default
expiry 720 h, revoked on the next launch), and tool calls follow gatekeeper's
approval policy.

On every launch and resume (`mcp.rewrite` hook) the worker:

1. registers a fresh gatekeeper session (label `aoe:<aoe-session-id>`, path map
   from the sandbox mounts),
2. hands the original server definitions, secrets included, to gatekeeper's
   admin unix socket as upstreams,
3. revokes the previous session with the same label,
4. replaces the servers in the sandbox with `<gateway_url>/mcp/<name>` entries
   plus the `gatekeeper` core entry.

If the hook errors, AoE forwards zero servers for that sandboxed session (see
"Security model and limits"). A failed revoke of the previous gatekeeper session
is only logged; the hook still succeeds.

## Install

```sh
aoe plugin install /path/to/aoe-plugin-gatekeeper
```

Grant the `runtime.worker` and `mcp.rewrite` capabilities when asked. The
worker is built with `go build` (see `aoe-plugin.toml`).

AoE refuses to install from a source tree that contains the reserved
`.aoe-build` output directory, so install from a clean copy or a fresh clone,
not from a checkout where the worker was already built. A running daemon does
not pick up a newly installed plugin until it is restarted (`aoe serve
--restart`).

gatekeeper needs the upstream proxy enabled (`gatekeeper-mcp`); its policy for
proxied tools lives under `mcp:` in gatekeeper's `config.yaml` (default tier 2).

## Settings

| Key | Default | Meaning |
| --- | --- | --- |
| `gateway_url` | `http://host.containers.internal:8787` | How the sandbox reaches gatekeeper. http(s) only, no credentials, query or fragment. |
| `admin_socket` | `$XDG_RUNTIME_DIR/gatekeeper/admin.sock` | gatekeeper's admin unix socket on the host. |
| `profile` | empty (gatekeeper's default) | Policy profile for registered sessions. |
| `session_expiry_hours` | `720` | Session lifetime, 1 to 720. A backstop; sessions are rotated per launch. |
| `rules` | empty | Ordered list of `{match, mode}`, first match wins. |

Settings are re-read on every hook call, so a changed rule applies to the next
launch. An invalid setting fails the hook; there is no fallback.

## Rules

`match` is a case-sensitive glob on the MCP server name (`*` any characters,
`?` one). `[`, `\` and the other glob characters are glob syntax too, so a
literal-looking rule such as `db[1]` or `a\b` can match more (or other) names than
intended. Modes:

- `proxy` (default for unmatched servers): gatekeeper runs the server on the host.
- `passthrough`: the sandbox keeps the server exactly as AoE resolved it.
  **Any secrets in a passthrough server's env or headers DO reach the sandbox.**
  Use only for path-based servers without secrets (e.g. a filesystem MCP).
- `drop`: removed from the sandbox.

Rules match by server NAME ONLY. A project `.mcp.json` server whose name
matches a passthrough glob goes into the sandbox unproxied with whatever env it
carries. Over-broad globs such as `*` passthrough are dangerous.

gatekeeper accepts at most 64 upstream definitions per session (and caps the
request body size); above that the hook fails.

## Security model and limits

- Fail-closed holds only while the plugin is ACTIVE: on a hook error (no worker
  in time, error reply, invalid reply) AoE forwards zero MCP servers for the
  sandboxed session.
- While the plugin is INACTIVE (disabled, failed to load, or awaiting
  re-approval after an update changed its manifest hash) no hook runs and
  sandboxes get the full resolved MCP set, secrets included. After every plugin
  update, re-approve it before launching sandboxed sessions.
- Known AoE gap: for non-Claude agents, AoE copies their MCP config files into
  the sandbox verbatim, and `.mcp.json` files inside Claude's copied `plugins/`
  directory are copied as they are. The hook does not cover either.
- Hook order matters: a plugin with a higher `order` than 1000 (or order 1000
  and a plugin id sorting after `io.cwrau.gatekeeper`) runs after this hook and
  can add unproxied servers.
- The plugin sees MCP secrets: the `mcp.rewrite` grant delivers every server
  definition, env and header values included, to the worker.
- Secrets are sent only to gatekeeper's admin socket. They are never logged and
  never returned to the host. Errors name keys and servers, never values, but
  AoE discards a failed hook's error text and only records a rejection, so the
  reason is in the worker's log: stderr, which AoE writes to a per-worker file
  under `<app_dir>/plugin-workers/` (AoE's app data directory).
- Sessions are rotated on every launch; the configured session expiry (default
  720 h) is only a backstop.

## Known limits

- The path map comes from the hook's `sandbox.mounts`, which AoE builds the same
  way as the container mounts (needs an AoE with the `mcp.rewrite` hook,
  `api_version` 16). A host path that contains gatekeeper's own state, socket,
  config or audit directory is refused by gatekeeper and fails the whole hook;
  the reason is in the worker log.
- gatekeeper answers MCP requests as `text/event-stream`; a client must send
  `Accept: application/json, text/event-stream`.
- Gatekeeper sessions are not revoked when an AoE session is deleted (they
  expire, or are replaced on the next launch of the same session id).
- OAuth-based MCP servers are out of scope.

## Development

```sh
go run -C magefiles mage.go -w .. check   # fmt, vet, lint, race tests, build
GATEKEEPER_SRC=/path/to/gatekeeper-mcp go run -C magefiles mage.go -w .. e2eReal
```

`e2eReal` builds the worker and a gatekeeper binary (from `GATEKEEPER_SRC`,
default `../gatekeeper-mcp`) into a temp dir and runs `e2e/` (build tag
`realgk`): it plays the AoE host against the real worker and a real gatekeeper
on a scratch config, loopback ports and a stdio fixture upstream. It needs no
network and never touches a running gatekeeper.
