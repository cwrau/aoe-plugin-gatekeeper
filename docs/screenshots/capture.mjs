import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const { chromium } = await import(process.env.PLAYWRIGHT_PKG);
const pageHtml = readFileSync(join(here, "../../pages/approvals.html"), "utf8");

const now = Date.now();
const iso = (ms) => new Date(ms).toISOString();

const prBody = [
  "## Summary",
  "",
  "Retry the example upload when the server answers `503`.",
  "",
  "- backoff starts at 200 ms and doubles",
  "- gives up after 5 attempts",
  "",
  "## Test plan",
  "",
  "- [x] unit tests",
  "- [ ] manual run against staging",
].join("\n");

const prItem = {
  id: "a1", session: "example-session", label: "aoe:example-session",
  tool: "pr_create", server: "", name: "",
  summary: 'Open PR feature/retry-upload → main (origin): "Retry uploads on 503"',
  arguments: JSON.stringify({ repo_path: "/work/example-repo", head: "feature/retry-upload", base: "main", title: "Retry uploads on 503" }, null, 2),
  truncated: false,
  facts: [
    { key: "repo", value: "example-org/example-repo" },
    { key: "head", value: "feature/retry-upload" },
    { key: "base", value: "main" },
    { key: "remote", value: "origin" },
    { key: "title", value: "Retry uploads on 503" },
    { key: "description", value: prBody },
  ],
  rule: "pr_create", tier: 2,
  requestedAt: iso(now - 40000), expiresAt: iso(now + 560000),
};

const remoteItem = {
  id: "b2", session: "", label: "example-host · example-session",
  tool: "mcp:example-server/restart_service", server: "example-server", name: "restart_service",
  summary: "example-server · restart_service",
  arguments: JSON.stringify({ service: "example-api", graceful: true }, null, 2),
  truncated: false,
  facts: [
    { key: "server", value: "example-server" },
    { key: "tool", value: "restart_service" },
    { key: "arguments", value: JSON.stringify({ service: "example-api", graceful: true }) },
  ],
  rule: "mcp:example-server/*", tier: 2,
  requestedAt: iso(now - 25000), expiresAt: iso(now + 575000),
};

const host = (variant) => {
  const pending = variant === "remote" ? [remoteItem] : [prItem];
  const state = { version: 1, connected: true, now: iso(now), pending, more: 0, history: [] };
  return `<!doctype html><meta charset=utf-8><style>html,body{margin:0;height:100%;background:#16161e}iframe{border:0;width:100%;height:100%}</style>
<iframe id=f sandbox="allow-scripts" src="data:text/html;base64,${Buffer.from(pageHtml).toString("base64")}"></iframe>
<script>
const state = ${JSON.stringify(state)};
addEventListener("message", (e) => {
  if (!e.data || e.data.aoeBridge !== 1 || e.data.method !== "ready") return;
  const port = e.ports[0];
  port.onmessage = (m) => {
    const { id, method } = m.data;
    let result = {};
    if (method === "plugins.uiState") result = { entries: [{ plugin_id: "io.cwrau.gatekeeper", slot: "page", id: "approvals", payload: state }] };
    if (method === "sessions.list") result = { sessions: [{ id: "example-session", title: "Add upload retries" }] };
    port.postMessage({ aoeBridge: 1, id, result });
  };
  e.source.postMessage({ aoeBridge: 1, id: e.data.id, result: {} }, "*");
  port.postMessage({ aoeBridge: 1, event: "context", data: { readOnly: false, cityhall: false } });
});
</script>`;
};

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
const shots = [
  ["approval-pr", "local", { width: 960, height: 980 }],
  ["approval-remote", "remote", { width: 960, height: 760 }],
];
for (const [name, variant, viewport] of shots) {
  const ctx = await browser.newContext({ viewport, colorScheme: "dark", locale: "en-GB", timezoneId: "UTC", deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  await page.setContent(host(variant));
  const frame = page.frameLocator("#f");
  await frame.locator(".card").first().waitFor();
  await page.waitForTimeout(500);
  await page.screenshot({ path: join(here, name + ".png") });
  await ctx.close();
}
await browser.close();
