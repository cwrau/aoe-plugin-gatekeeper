# aoe-plugin-gatekeeper

An Agent of Empires (AoE) plugin that
routes every session's MCP servers through
gatekeeper-mcp. Credentials stay on
the host: the sandbox only holds AoE's own per-server credential for the AoE
daemon, never a gatekeeper token or an upstream secret, and tool calls follow
gatekeeper's approval policy. Calls that gatekeeper holds for approval show up
inside AoE as a chip, a toast and an Approvals page, each linking to
gatekeeper's own page where the call is decided (see [Approvals in
AoE](#approvals-in-aoe)). It also works for AoE daemons on other machines (see
[Remote mode](#remote-mode)).

On every launch and resume (`mcp.rewrite` hook) the worker:

1. registers a fresh gatekeeper session (label `aoe:<aoe-session-id>`, path map
   from the sandbox mounts),
2. hands the original server definitions, secrets included, to gatekeeper's
   admin unix socket as upstreams,
3. stores the session's gatekeeper token in the plugin's host storage,
4. revokes the previous session with the same label,
5. answers with `drop` for every proxied server, plus an entry of the same name
   for each and one for the `gatekeeper` core tools, marked `serve` with
   `prefix: false`. A server gatekeeper cannot take is dropped without a
   replacement (see [Which servers go through
   gatekeeper](#which-servers-go-through-gatekeeper)).

AoE turns those entries into servers served through this plugin (`mcp.serve`):
`prefix: false` keeps the bare server name instead of AoE's default
`<plugin prefix>__<name>` key, so the entry replaces the original of that name,
tool names (`mcp__<server>__<tool>`) and
gatekeeper's `mcp:<server>/<tool>` policy rules are unchanged. The sandbox
connects to the AoE daemon with a credential AoE derives per session and server.
The daemon forwards each agent call to this worker (`mcp.tools.list`,
`mcp.tools.call`, `mcp.cancel`), and the worker replays it against gatekeeper's
MCP listener on the host with the session's token. The worker never sees AoE's
credentials and the sandbox never sees gatekeeper's.

If the hook errors, AoE forwards zero servers for that sandboxed session (see
"Security model and limits"). A failed revoke of the previous gatekeeper session
is only logged; the hook still succeeds.

## Host sessions

The hook runs for every session (`applies_to = "all"`), not only sandboxed
ones. Each registration tells gatekeeper whether the session is sandboxed
(`sandboxed`, taken from AoE's own sandbox flag in the hook request, never from
anything the session or a server sends), so gatekeeper's policy can tell the
two apart.

- A host session (no sandbox) is registered with its working directory as its
  only folder, mapped to itself. When gatekeeper refuses that folder (the
  filesystem root, a folder holding gatekeeper's own state, one that does not
  exist) or the session has no absolute working directory, it gets an empty
  folder of its own instead: `$XDG_STATE_HOME/aoe-plugin-gatekeeper/empty/<aoe
  session id>` (falling back to `~/.local/state`), mode `0700`, removed when
  the session ends (see below).
- A host session's servers go through gatekeeper like a sandbox's.
- A host session whose registration fails starts with no MCP servers at all
  (the hook answers `drop: "*"` instead of erroring, because AoE keeps a host
  session's own servers on a hook error). Its row shows a "no MCP servers"
  badge with the reason until a later launch registers it.
- In remote mode host sessions are left alone: no registration, servers
  unchanged.

Every registration, sandboxed or not, is renewed quietly at 80% of its lifetime:
the worker registers a new gatekeeper session with the same label, `sandboxed`
flag, folders and upstreams, swaps the stored token, then revokes the old
session. A failed renewal keeps the old session and retries with a growing
backoff (1 to 30 minutes) until it expires. The renewal records live in the
worker's memory only (they hold the upstream definitions), so a restarted
worker renews nothing until each session's next launch.

In local mode the worker also sends the session titles to gatekeeper (`PUT
/aoe/titles`), which shows them on its approval cards next to the session id: at
start, on every launch, on every `session.lifecycle.changed` (a rename included)
and once a minute. Each call replaces the whole list with the titles of the
sessions AoE lists (not trashed ones), each cut to 128 characters and the whole
body kept below gatekeeper's 64 KiB, unarchived and newest sessions first.

A session that ends loses its gatekeeper registrations at once instead of
living out the session expiry. "Ends" means AoE trashed or deleted it: on
`session.lifecycle.changed` with kind `trashed` or `deleted` the worker revokes
every gatekeeper session labelled `aoe:<id>`, forgets its token and renewal and
removes its empty folder. A trashed session can be restored, but trash stops
it, and its next launch registers it again like any launch; an event older than
the session's current registration (a restore and relaunch that came first) is
ignored. Archived, stopped and restored sessions keep their registration.

Lifecycle events are best effort, so the 10-minute sweep is a backstop: it
revokes the registrations (and empty folders) of sessions AoE lists as trashed,
and of sessions it no longer lists that an earlier sweep of this worker saw
listed. A session it never saw listed is left alone, even one this worker
registered: AoE lists only the daemon's own profile, yet the daemon can launch
sessions of other profiles, and other hosts may share the same gatekeeper and
label scheme. A revoke that fails (gatekeeper down) is retried by the next
sweep. Registrations of sessions purged while no worker was running, or before
a sweep saw them, still expire on their own.

Each session runs its own copy of every stdio upstream in gatekeeper. The
per-session process cost was sized for http servers only: whoever adds stdio
servers must raise gatekeeper's `max_processes` themselves.

## Tool lists for AoE's switches

With this plugin as `mcp.gateway_plugin`, an AoE that knows `mcp.gateway.tools.list` asks the worker for the tools of each `http`/`sse` server instead of connecting itself, so AoE needs no login of its own. The worker asks gatekeeper (`POST /aoe/tools`) for the names and read-only marks. Local mode only, and it needs a gatekeeper with that route.

## Install

```sh
aoe plugin install /path/to/aoe-plugin-gatekeeper
```

Grant the `runtime.worker`, `mcp.rewrite` and `mcp.serve` capabilities when
asked. The worker is built with `go build` (see `aoe-plugin.toml`). It needs an
AoE with the MCP gateway (`api_version` 56). Pick this plugin as AoE's MCP
gateway (global setting `mcp.gateway_plugin`), or every server AoE serves is
removed from every session.

AoE refuses to install from a source tree that contains the reserved
`.aoe-build` output directory, so install from a clean copy or a fresh clone,
not from a checkout where the worker was already built. A running daemon does
not pick up a newly installed plugin until it is restarted (`aoe serve
--restart`).

AoE records the directory a plugin was installed from and `aoe plugin update`
re-reads it, so keep the source somewhere only you can write to, not in `/tmp`.
For example: `git archive <commit> | tar -x -C
~/.local/share/aoe-plugin-sources/io.cwrau.gatekeeper` into a directory with mode
`0700`, then `aoe plugin install` that directory. To ship a new version, extract
an archive of the new commit into a fresh directory of that kind and reinstall
(`aoe plugin uninstall io.cwrau.gatekeeper`, then `aoe plugin install <dir>`):
`aoe plugin update` alone only rebuilds from the old copy.

gatekeeper needs the upstream proxy enabled (`gatekeeper-mcp`); its policy for
proxied tools lives under `mcp:` in gatekeeper's `config.yaml` (default tier 2).

The sandbox reaches the AoE daemon, not gatekeeper. On Linux AoE does this over
a unix socket mounted into the sandbox container, with no bind address or
allowed host to set up. Containers created before AoE added that mount, and VM
backed runtimes (Docker Desktop, a Podman machine), fall back to
`host.containers.internal`, which needs the daemon bound to a non-loopback
address with that host allowed (`--allowed-host`). A session with no route gets
none of gatekeeper's servers and AoE raises a notification naming the cause; see
the AoE plugin API docs.

## Settings

| Key | Default | Meaning |
| --- | --- | --- |
| `mode` | `local` | `local` or `remote`, see [Remote mode](#remote-mode). |
| `mcp_url` | empty: `http://127.0.0.1:8787` (remote mode: `http://127.0.0.1:8790`) | How the worker, on the host, reaches gatekeeper's MCP listener. http(s) only, no credentials, query or fragment. |
| `admin_socket` | empty: `$XDG_RUNTIME_DIR/gatekeeper/admin.sock` (remote mode: `$XDG_RUNTIME_DIR/gatekeeper-remote/admin.sock`) | gatekeeper's admin unix socket on the host. |
| `profile` | empty (gatekeeper's default) | Policy profile for registered sessions. Refused in remote mode. |
| `session_expiry_hours` | `720` | Session lifetime, 1 to 720. Sessions are rotated per launch and renewed at 80% of it. |

Settings are re-read on every hook call and every proxied request, so a changed
setting applies to the next launch. An invalid setting fails the hook; there is
no fallback. The `rules` and `host_passthrough` settings of earlier versions are
not read any more.

## Remote mode

For an AoE daemon on another machine than the one that runs gatekeeper (you
attach to it with `AOE_DAEMON_URL`), install this plugin on that machine too and
set `mode` to `remote`. The plugin then talks to a gatekeeper remote proxy on
the same machine (`gatekeeper remote serve`, see gatekeeper's README section
"Remote hosts") instead of a gatekeeper:

- `admin_socket` is the remote proxy's admin socket (`gatekeeper remote serve
  -admin-socket`) and `mcp_url` its MCP listener.
- The worker registers one proxy session per launch (`POST /sessions` with the
  label, the path map and the names of the proxied servers, as in local mode but
  never a profile) and revokes the previous one (`GET /sessions`,
  `DELETE /sessions/{id}`). It never sends a command, an argument, an
  environment value, a URL or a header: the definitions of the proxied servers
  live in the main gatekeeper's catalog for this host (`gatekeeper host
  upstreams set`), and a name that is not in it fails the launch with the
  proxy's `unknown upstream` and leaves no session behind.
- Every launch creates one session on the main gatekeeper, so the host's limit
  on session creation applies (6 per minute with a burst of 3, 200 per day, in
  gatekeeper's defaults): a launch over it fails with `rate limit exceeded for
  this host` and works again a few seconds later.
- The agent sees the same tools as with a local gatekeeper: `gatekeeper`
  (git and PR tools) and one entry per proxied server, replacing the original.
- `profile` is refused in remote mode: the policy profile of a remote host is
  chosen on the main gatekeeper.
- The worker does not follow approvals in remote mode: there is no header chip,
  row badge, pane, page content or toast on the remote daemon. A tier 2 call of
  a remote session waits on the main gatekeeper and is decided on gatekeeper's
  page, like any other approval. The plugin on the main machine does not list
  it either: it shows only the approvals of that machine's own sessions.
- A change of `mode` needs a worker restart for the approvals part (the hook and
  the proxy read it per call).
- The proxy session lives for the shorter of `session_expiry_hours` and the main
  gatekeeper's `session_ttl` for the host; a launch after that registers a new
  one.

## Which servers go through gatekeeper

Every MCP server of every session goes through gatekeeper; nothing is passed
through unproxied. A server gatekeeper cannot take is removed instead: the
session does not get it, the worker logs it, and the session's **Removed MCP
servers** pane lists each one with the reason (cleared once a launch removes
none). Removed are:

- servers AoE serves (other plugins' servers, served entries an earlier hook
  added, and AoE's own `aoe` server) for which AoE handed this hook no
  credential. AoE hands them only to the plugin its global `mcp.gateway_plugin`
  setting picks, and only for a session whose daemon URL passes its plaintext
  gate. With this plugin picked (it declares `gateway = true`, AoE
  `api_version` 56), the hook runs after every other hook and each such entry
  carries an `upstream` (the daemon URL and the session's credential for that
  server); the worker registers it with gatekeeper as an http upstream and the
  credential never goes back to AoE or the agent.
- servers whose name or definition gatekeeper would refuse (name not matching
  `[a-z0-9][a-z0-9_-]{0,63}`, unknown type, stdio without a command, an http
  url that is not absolute http(s), invalid header or env names, oversized
  values). The worker checks this before registering, so one bad server no
  longer fails the whole launch.
- in remote mode, every server AoE serves: the remote proxy registers servers
  by name from the main gatekeeper's catalog, which has no AoE credentials.

An http or sse server that needs an OAuth login goes to gatekeeper like any
other, as configured. gatekeeper is its OAuth client: it logs in when the server
asks (see "OAuth login" in gatekeeper's README) and raises an `oauth_login`
human action, which shows up here as "actions needed" (see [Human
actions](#human-actions)). The worker itself never contacts an upstream. An AoE
login for the same server (`aoe mcp login`) is not used: AoE attaches it only to
the server's unmodified entry, and this hook replaces that entry with its own,
so the session gets gatekeeper's entry and no second route around it.

gatekeeper's policy matches the servers that go through it like any other, by `mcp:<server>/<tool>`.
A plugin's server keeps the name AoE gave it (for example `aoe` or
`<plugin prefix>__<name>`), so gatekeeper's rules need entries for those names,
or their calls fall to `mcp_default`.

gatekeeper accepts at most 64 upstream definitions per session (and caps the
request body size); above that the hook fails.

## Agents

Nothing in the hook or the approval UI depends on which agent a session runs;
AoE names the agent in the hook request and the plugin ignores it. What differs is
whether the agent can use the servers AoE hands it:

- **Claude Code** takes MCP servers from AoE, so its sandbox sees gatekeeper's
  servers and its tier 2 calls show up as approvals.
- **pi** (through `pi-acp`, checked with 0.0.34) accepts `mcpServers` in
  `session/new` and then ignores them: it advertises no http or sse and does not
  wire the servers to pi. A pi session therefore never sees gatekeeper's servers,
  and no gatekeeper call or approval comes from it through this plugin. The
  launch still works: the hook runs and fails closed as for any sandboxed agent,
  gatekeeper registers a session that stays unused until the next launch, and
  `pi-acp` neither starts the entries nor writes them anywhere (probed with the
  exact entries this plugin produces and a stub key; without a provider
  credential `pi-acp` refuses every `session/new`, with or without MCP servers).
  pi's own MCP route is its MCP adapter configured inside pi; this plugin
  neither configures nor proxies it.

Known AoE gap for pi: AoE copies pi's `agent/auth.json`, `settings.json`,
instruction files and the `extensions`, `npm`, `git`, `skills`, `prompts` and
`themes` directories from the host into a pi sandbox. If pi's MCP adapter keeps
server definitions or tokens in any of those, they reach the sandbox unproxied,
like other agents' config files above. On the machine this was checked on there
is no host pi configuration at all.

## Approvals in AoE

A tool call that gatekeeper holds for approval (tier 2) shows up in AoE. AoE
only shows it: the call is decided on gatekeeper's own page for it
(`<web origin>/p/<approval id>`, behind gatekeeper's login), which gatekeeper
names in the `url` field of each pending entry. The plugin has no way to
approve or deny.

- a header chip with the number waiting (red "approvals offline" if the link to
  gatekeeper is down),
- the same count as a status-bar chip, only while something waits and
  gatekeeper is reachable: AoE hides header chips on phones and next to the
  compact sidebar, the status bar shows at every width,
- a toast per new approval naming the session and the tool; with an AoE that has
  page deep links, clicking it opens the Approvals page on that approval
  (`/plugins/io.cwrau.gatekeeper/approvals?link=<approval id>`),
- a chip on the session's row and a pane in the session with its waiting calls;
  each has a **Decide on gatekeeper** button that opens gatekeeper's page in a
  new tab,
- the **Approvals** page: every waiting call with its full arguments, the link
  to gatekeeper's page for it, and the recent decisions with who made them.

Only the approvals of this machine's own sessions are listed. Approvals of
remote hosts' sessions (see [Remote mode](#remote-mode)) are left out.

AoE runs the Approvals page in a frame that may not open new tabs, so the page
cannot open gatekeeper's page itself. Its **Open on gatekeeper** button (and a
click on the link) asks the dashboard to open it in a new tab (the page bridge's
`openUrl`, AoE plugin API 39, the `browser_open` capability), in the same click.
The page only ever passes gatekeeper's page for that approval, the URL the
worker pushed for it (or `<origin>/p/<id>` for an id it no longer lists), never
the secret `/a/` link. When the browser blocks the tab, the dashboard shows a
notification that opens it when clicked. On an AoE without `openUrl`, or when
it fails, the page asks the worker instead, which looks the approval up by id
and asks AoE for that notification (`ui.open_url`); the worker opens only the
URL gatekeeper sent for that id, never one from the page, and ignores a repeat
for the same approval within 5 seconds. While a notification is on its way the
button stays disabled for 15 seconds. In a read-only dashboard without
`openUrl`, or when AoE refuses, **Copy link** copies it for a new tab. The
pane's button opens it directly.

A link to the Approvals page for one approval (`?link=<approval id>`, as older
gatekeeper notifications sent with a `notify_url_template` pointing here) opens
that approval's card with its gatekeeper link. When the approval is not listed
any more, or belongs to another machine, the page points to gatekeeper's page
for that id instead, once gatekeeper has sent any link that shows its web
origin. gatekeeper's default notification link goes to gatekeeper directly.

![Approvals page: an approval to open a pull request, with the PR description rendered as Markdown, details, the exact arguments and the link to decide it on gatekeeper](docs/screenshots/approval-pr.png)

The screenshot is made with placeholder data by `docs/screenshots/capture.mjs`,
which serves `pages/approvals.html` from a stub dashboard host; no AoE is involved.

The page shows each call as a card: a one-line plain summary ("Open PR feature
→ main (origin): title"), chips for tier, rule and flags, the time left, and sections.
A long PR description, a commit message or a body field of an MCP call's
arguments gets a section of its own, rendered as Markdown (headings, lists, task
lists, tables, quotes, code fences with line numbers, diffs coloured); the exact
arguments stay available as JSON. Every section has a **Raw** view with the
exact text, and any invisible or direction-changing character (zero-width
spaces, bidi overrides, control and tag characters) is shown as a visible
`⟦U+202E⟧` marker, in both views. Long parts start folded; folding is only
visual.

Agent text is never trusted as markup. It is split by the lexer of
[marked](https://github.com/markedjs/marked) (an exact-pinned npm dependency in
`pages/package.json`, only the lexer is used) and copied into a fixed set of elements with text nodes only:
raw HTML is shown as literal text, images are not loaded (only their alt text
and host are shown), and links are not followed (a plugin page is sandboxed
without popups): they show the host they really go to, flag a label that names
another site, and `javascript:`, `data:` and relative links are labelled blocked.
Text too long or too deeply nested to format safely is shown as exact text.
`pages/approvals.html` is generated and committed, so installing the plugin needs
no node. Edit `pages/src` and run `mage pages`: it runs
`npm ci --ignore-scripts` in `pages/` (marked is the only package, no lifecycle
scripts, no bundler) and then `go run ./pages/genpage`, which inlines
`node_modules/marked/lib/marked.umd.js` and marked's licence text into the page.
`go test ./pages` fails when the page is stale or its inlined marked differs from
the installed package, checks that `package.json` pins marked exactly and that
`package-lock.json` holds it with an integrity hash (and nothing else), and runs
the renderer tests with `node --test` (node is needed to run them).

To update marked: `npm install --prefix pages --save-exact --ignore-scripts
marked@X.Y.Z`, then `mage pages` and `go test ./pages`, and commit
`package.json`, `package-lock.json` and `approvals.html` together.

A call too long to show in full here is marked as cut; gatekeeper's page shows
all of it. A decision removes the entry here, and the recent decisions name who
made it (gatekeeper's page and its login, a notification link, the app).

It needs a gatekeeper that serves `GET /pending/events` on its admin socket (the
event stream) and the `notifications`, `session.read` and `browser_open`
capabilities, which an update of this plugin asks you to approve again. The
worker follows the stream, resumes it after a drop, and shows "approvals
offline" until it is back. Without a `url` in the entries (a gatekeeper without
a web origin) each card and pane says to decide on gatekeeper's web page or
from its notification, and links nowhere.

Who may decide: whoever gatekeeper lets decide on its page. Being logged into
the AoE dashboard grants nothing here: the worker's only plugin actions are
`approval.open` and `action.open`, which open gatekeeper's page, and it never
calls gatekeeper's decide routes.

### Human actions

gatekeeper also raises human actions: things only the user can do, such as a
browser login, a device code, plugging in the card, entering its PIN or signing
on the phone. gatekeeper notifies the user itself and closes each action when
it is done, canceled, replaced or expired; the plugin only shows them, read-only:

- a second header chip, "N actions needed", next to the approvals count, and
  the same status-bar chip (both left out while nothing is open or gatekeeper
  is offline),
- the same chip and a list on the **Approvals** page, each action with
  gatekeeper's fixed summary, the time left and, when gatekeeper has a web
  origin, an **Open on gatekeeper** link to `<web.origin>/act/<id>`.

The link opens the same way as an approval's: through the dashboard's
`openUrl` when it has one, else through the worker (`action.open`, by id only;
the worker opens only the URL gatekeeper sent for that action). There is no
button that does or closes an action. The worker learns the actions from the
same event stream (`snapshot` carries `actions`, then `action` and
`action_done` events) and shows no toast for them. Remote mode shows none yet.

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
- Hook order: picked as AoE's MCP gateway, this hook runs after every other
  hook, so no other hook can add an unproxied server after it. Not picked, it
  runs at `order` 1000, and a plugin with a higher `order` (or order 1000 and a
  plugin id sorting after `io.cwrau.gatekeeper`) runs after it and can add
  unproxied servers.
- The plugin sees MCP secrets: the `mcp.rewrite` grant delivers every server
  definition, env and header values included, to the worker, and as the MCP
  gateway it also gets the session's credential for each server AoE serves.
  Those credentials go only to gatekeeper's admin socket, like other secrets,
  and stop working once the AoE session is trashed, archived or deleted.
- Secrets are sent only to gatekeeper's admin socket. They are never logged and
  never returned to the host. Errors name keys and servers, never values, but
  AoE discards a failed hook's error text and only records a rejection, so the
  reason is in the worker's log: stderr, which AoE writes to a per-worker file
  under `<app_dir>/plugin-workers/` (AoE's app data directory).
- Sessions are rotated on every launch and renewed at 80% of the configured
  session expiry (default 720 h) while the worker runs.
- A host session's hook failure is not fail-open: it starts with no MCP
  servers. While the plugin is inactive, host sessions keep their servers as
  before the plugin existed.
- The sandbox never holds a gatekeeper token. The worker keeps each session's
  token in memory and in the plugin's host-backed storage (one key, capped at
  256 sessions, expired entries pruned), so a restarted worker keeps serving
  running sessions. The storage lives in AoE's app data directory, readable by
  the host user like gatekeeper's own state.
- The sandbox's credential opens one served server for one session on the AoE
  daemon and nothing else. The `serve` entries in the hook reply are resolved
  after the last hook, so no `mcp.rewrite` plugin sees their credentials.
  gatekeeper itself reaches the servers AoE serves over the daemon's host URL
  with the credential AoE handed the gateway hook.
- `mcp.serve` is a grant of its own. A worker holding it answers every tool call
  an agent makes through its servers, so it sees the arguments and results.
- Proxied calls have a 10 minute ceiling (gatekeeper approvals can wait that
  long) and results over 4 MiB are rejected. When the agent abandons a call,
  AoE sends `mcp.cancel` and the worker aborts the request to gatekeeper, which
  withdraws the pending approval. Errors a proxied call returns carry fixed
  text; nothing gatekeeper or the host answered is passed on.
- The worker answers no `mcp.session.servers`: it serves exactly what its hook
  reply names.

## Known limits

- The path map comes from the hook's `sandbox.mounts`, which AoE builds the same
  way as the container mounts (needs an AoE with plugin-registered MCP servers,
  `api_version` 26). A host path that contains gatekeeper's own state, socket,
  config or audit directory is refused by gatekeeper and fails the whole hook
  for a sandbox; the reason is in the worker log. A host session gets an empty
  folder instead (see [Host sessions](#host-sessions)).
- The sandbox reaches the AoE daemon, not gatekeeper, so gatekeeper's own
  listener only has to be reachable from the host. Sandboxes without the unix
  socket route (VM-backed runtimes, containers created before the mount) need the
  non-loopback bind described under "Install"; without a route they get no
  gatekeeper servers, with a notification from AoE.
- Structured-view (ACP) sessions only; AoE gives terminal-view sessions no
  plugin-served servers.
- A `prefix: false` entry replaces a same-name server like any added entry, so
  the core entry also replaces a user server named `gatekeeper`, which the
  reply drops as well.
- The approval UI keeps its recent-decisions list in memory (50 entries, lost
  when the worker restarts), shows session chips and panes only for gatekeeper
  sessions this plugin registered (`aoe:<id>` labels), and a changed
  `admin_socket` setting applies at the next reconnect. The TUI shows the panes
  as text; their links work in the web dashboard.
- gatekeeper answers MCP requests as `text/event-stream`; the worker sends
  `Accept: application/json, text/event-stream` and reads either form.
- The worker sends no `initialize` before `tools/list` and `tools/call`:
  gatekeeper's endpoint is stateless.
- An MCP server that needs an OAuth login needs a gatekeeper that logs in to
  upstreams itself; an older gatekeeper answers its calls with `upstream
  unavailable`.

## Development

```sh
go run -C magefiles mage.go -w .. check   # stale generated files, fmt, vet, lint, race tests, build
GATEKEEPER_SRC=/path/to/gatekeeper-mcp go run -C magefiles mage.go -w .. e2eReal
nix-shell --run 'go run -C magefiles mage.go -w .. e2eUI'
```

`e2eUI` runs the Playwright tests in `e2e/ui` against `pages/approvals.html`,
framed by a stub dashboard host with AoE's sandbox flags. It needs the
`playwright` CLI with its browsers on `PATH` and no npm install; `shell.nix`
provides it from the pinned nixpkgs revision CI uses.

`e2eReal` builds the worker and a gatekeeper binary (from `GATEKEEPER_SRC`,
default `../gatekeeper-mcp`) into a temp dir and runs `e2e/` (build tag
`realgk`): it plays the AoE host against the real worker and a real gatekeeper
on a scratch config, loopback ports and a stdio fixture upstream: the launch
hook, then `mcp.tools.list`, `mcp.tools.call` and `mcp.cancel` as AoE forwards
them, including approvals decided through gatekeeper's one-time approval page
link, rotation and a restarted worker. It needs no network
and never touches a running gatekeeper. It does not run a real AoE daemon.

## Testing against a real remote proxy

The tests tagged `Live` run only when `GK_REMOTE_ADMIN_SOCKET`,
`GK_REMOTE_MCP_URL` (gkclient) and `GK_REMOTE_WORKDIR` point at a scratch
`gatekeeper remote serve` that is enrolled with a scratch main gatekeeper whose
host has the catalog entry `fixture`; they are skipped otherwise.
