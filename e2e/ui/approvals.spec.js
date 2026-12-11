const fs = require("node:fs");
const path = require("node:path");
const { test, expect } = require("@playwright/test");

const pageHTML = fs.readFileSync(path.join(__dirname, "../../pages/approvals.html"), "utf8");
const ORIGIN = "https://gate.example.com";

const now = Date.now();
const iso = (ms) => new Date(ms).toISOString();

function approval(id, over = {}) {
  return {
    id, session: "example-session", label: "aoe:example-session",
    tool: "mcp:example-server/restart_service", server: "example-server", name: "restart_service",
    summary: "example-server · restart_service",
    arguments: JSON.stringify({ service: "example-api" }, null, 2),
    truncated: false, facts: [], rule: "mcp_default", tier: 2,
    requestedAt: iso(now - 30000), expiresAt: iso(now + 570000),
    url: ORIGIN + "/p/" + id,
    ...over,
  };
}

function pageState(over = {}) {
  return { version: 1, connected: true, now: iso(now), gatekeeper: ORIGIN, pending: [], more: 0, history: [], ...over };
}

const hostHTML = `<!doctype html><meta charset=utf-8>
<style>html,body{margin:0;height:100%}iframe{border:0;width:100%;height:100%}</style>
<iframe id=f sandbox="allow-scripts allow-downloads" src="http://aoe.test/frame#n0nce"></iframe>
<script>
window.calls = [];
window.ports = [];
addEventListener("message", (e) => {
  if (!e.data || e.data.aoeBridge !== 1 || e.data.method !== "ready") return;
  const port = e.ports[0];
  window.ports.push(port);
  port.onmessage = (m) => {
    const { id, method, params } = m.data;
    window.calls.push({ method, params });
    let result = null;
    if (method === "plugins.uiState") result = { entries: [{ plugin_id: "io.cwrau.gatekeeper", slot: "page", id: "approvals", payload: window.state }] };
    else if (method === "sessions.list") result = { sessions: [{ id: "example-session", title: "Add upload retries" }] };
    else if (method === "action") {
      if (window.readOnly) return port.postMessage({ aoeBridge: 1, id, error: { code: "read_only", message: "read-only" } });
      if (window.failActions) return port.postMessage({ aoeBridge: 1, id, error: { code: "failed", message: "no" } });
      result = { baselineRevision: 1 };
    }
    port.postMessage({ aoeBridge: 1, id, result });
  };
  port.postMessage({ aoeBridge: 1, id: e.data.id, result: null });
  port.postMessage({ aoeBridge: 1, event: "context", data: { readOnly: window.readOnly === true, cityhall: false, link: window.link || null } });
});
</script>`;

async function open(page, { state, link = null, readOnly = false }) {
  await page.route("http://aoe.test/**", (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/frame") {
      return route.fulfill({ contentType: "text/html", headers: { "content-security-policy": "sandbox allow-scripts allow-downloads" }, body: pageHTML });
    }
    return route.fulfill({ contentType: "text/html", body: hostHTML });
  });
  await page.addInitScript(([s, l, ro]) => {
    if (location.pathname === "/") {
      window.state = s;
      window.link = l;
      window.readOnly = ro;
    }
  }, [state, link, readOnly]);
  await page.goto("http://aoe.test/");
  const frame = page.frameLocator("#f");
  await expect(frame.locator("#status")).toHaveText("connected");
  return frame;
}

async function bridgeMethods(page) {
  return page.evaluate(() => window.calls.map((c) => c.method));
}

async function actionCalls(page) {
  return page.evaluate(() => window.calls.filter((c) => c.method === "action").map((c) => c.params));
}

test("Open on gatekeeper asks the worker to open the page, by id only", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }) });
  const card = frame.locator('.card[data-id="a1"]');
  let popups = 0;
  context.on("page", () => popups++);
  await card.getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(card.getByText("AoE shows a notification for it: click that to open gatekeeper's page.")).toBeVisible();
  expect(await actionCalls(page)).toEqual([{ method: "approval.open", params: { id: "a1" } }]);

  await card.locator("a.url").click();
  await expect.poll(() => actionCalls(page)).toHaveLength(2);
  expect((await actionCalls(page))[1]).toEqual({ method: "approval.open", params: { id: "a1" } });
  expect(popups).toBe(0);
  for (const gone of ["Approve…", "Approve", "Deny", "Confirm approve"]) {
    await expect(card.getByRole("button", { name: gone, exact: true })).toHaveCount(0);
  }
});

test("a refused open request says so and leaves the copy", async ({ page }) => {
  await page.addInitScript(() => { window.failActions = true; });
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }) });
  const card = frame.locator('.card[data-id="a1"]');
  await card.getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(card.getByText("AoE did not take the request. Copy the link instead.")).toBeVisible();
  await expect(card.getByRole("button", { name: "Copy link" })).toBeVisible();
});

test("an unlisted approval from a link can be opened on gatekeeper too", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), link: "c0ffee" });
  await frame.locator("#notice").getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect.poll(() => actionCalls(page)).toEqual([{ method: "approval.open", params: { id: "c0ffee" } }]);
});

test("a waiting call in a read-only dashboard links to gatekeeper's page and offers no decision here", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), readOnly: true });
  const card = frame.locator('.card[data-id="a1"]');
  await expect(card.locator(".summary")).toHaveText("example-server · restart_service");

  const link = card.locator("a.url");
  await expect(link).toHaveText(ORIGIN + "/p/a1");
  await expect(link).toHaveAttribute("href", ORIGIN + "/p/a1");
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  await expect(card.getByText("Decide on gatekeeper")).toBeVisible();

  for (const gone of ["Approve…", "Approve", "Deny", "Confirm approve"]) {
    await expect(card.getByRole("button", { name: gone, exact: true })).toHaveCount(0);
  }
  await expect(card.locator("input")).toHaveCount(0);
  await expect(card.getByRole("button", { name: "Open on gatekeeper" })).toHaveCount(0);

  let popups = 0;
  context.on("page", () => popups++);
  await link.click();
  await expect(card.getByRole("button", { name: /Copied|Copy failed/ })).toBeVisible();
  await card.getByRole("button", { name: /Copy link|Copied|Copy failed/ }).click();
  expect(popups).toBe(0);
  expect(page.url()).toBe("http://aoe.test/");

  const methods = await bridgeMethods(page);
  expect(methods).not.toContain("action");
  expect(new Set(methods)).toEqual(new Set(["plugins.uiState", "sessions.list"]));
});

test("a call without a gatekeeper link says where to decide it", async ({ page }) => {
  const frame = await open(page, { state: pageState({ gatekeeper: "", pending: [approval("a1", { url: "" })] }) });
  const card = frame.locator('.card[data-id="a1"]');
  await expect(card.getByText("Gatekeeper sent no link for this call. Decide it on gatekeeper's web page or from its notification.")).toBeVisible();
  await expect(card.locator("a")).toHaveCount(0);
});

test("a url that is not a plain web address is never made a link", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1", { url: "javascript:alert(1)" }), approval("b2", { url: " https://gate.example.com/p/b2" })] }) });
  await expect(frame.locator(".card")).toHaveCount(2);
  await expect(frame.locator("a")).toHaveCount(0);
  await expect(frame.getByText("Gatekeeper sent no link for this call.", { exact: false })).toHaveCount(2);
});

test("a call shown cut still links to gatekeeper, which shows all of it", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1", { truncated: true })] }) });
  const card = frame.locator('.card[data-id="a1"]');
  await expect(card.getByText("Part of this call is too long to show in full here. Gatekeeper's page shows all of it.")).toBeVisible();
  await expect(card.locator("a.url")).toHaveAttribute("href", ORIGIN + "/p/a1");
});

test("a notification link to a waiting call opens its card with the gatekeeper link", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1"), approval("b2")] }), link: "b2" });
  const card = frame.locator('.card[data-id="b2"]');
  await expect(card).toHaveClass(/focus/);
  await expect(card.getByText("opened from a link")).toBeVisible();
  await expect(card.locator("a.url")).toHaveAttribute("href", ORIGIN + "/p/b2");
  await expect(frame.locator(".banner.info")).toHaveCount(0);
});

test("a notification link to a call not listed here points to gatekeeper's page for it", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), link: "c0ffee" });
  const banner = frame.locator("#notice .banner.info");
  await expect(banner).toContainText("The approval this link points to is not listed here");
  await expect(banner.locator("a.url")).toHaveAttribute("href", ORIGIN + "/p/c0ffee");
  await expect(banner.getByText("Open it on gatekeeper")).toBeVisible();
});

test("a link value that is no approval id, or no known gatekeeper, gets no gatekeeper link", async ({ page }) => {
  const frame = await open(page, { state: pageState(), link: "not-an-id" });
  await expect(frame.locator("#notice .banner.info")).toBeVisible();
  await expect(frame.locator("#notice a")).toHaveCount(0);

  await page.evaluate(() => {
    window.state = { ...window.state, gatekeeper: "" };
    window.ports[0].postMessage({ aoeBridge: 1, event: "link", data: { link: "c0ffee" } });
  });
  await expect(frame.locator("#notice .banner.info")).toBeVisible();
  await expect(frame.locator("#notice a")).toHaveCount(0);
});

test("a decided call says who decided it", async ({ page }) => {
  const history = [
    { id: "a1", session: "example-session", tool: "git_push", outcome: "approved", channel: "web:yubikey", reason: "", at: iso(now - 5000) },
    { id: "b2", session: "", tool: "git_push", outcome: "denied", channel: "approval-page", reason: "", at: iso(now - 9000) },
    { id: "c3", session: "", tool: "git_push", outcome: "approved", channel: "device:phone", reason: "", at: iso(now - 12000) },
  ];
  const frame = await open(page, { state: pageState({ history }), link: "a1" });
  const rows = frame.locator("table.hist tr");
  await expect(rows.nth(1)).toContainText("gatekeeper page (yubikey)");
  await expect(rows.nth(2)).toContainText("notification link");
  await expect(rows.nth(3)).toContainText("app (phone)");
  await expect(frame.locator("#notice .banner.info")).toHaveCount(0);
});
