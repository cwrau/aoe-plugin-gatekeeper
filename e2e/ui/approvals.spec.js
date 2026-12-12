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
    } else if (method === "openUrl" && window.openUrl) {
      let href = null;
      try {
        const u = new URL(params && params.url);
        if ((u.protocol === "https:" || u.protocol === "http:") && u.origin !== location.origin) href = u.href;
      } catch (err) {}
      if (!href) return port.postMessage({ aoeBridge: 1, id, error: { code: "invalid_params", message: "Invalid params for openUrl." } });
      if (window.openUrl === "fail") return port.postMessage({ aoeBridge: 1, id, error: { code: "failed", message: "no" } });
      const tab = window.openUrl === "blocked" ? null : window.open(href, "_blank");
      if (tab) tab.opener = null;
      result = { opened: !!tab };
    } else if (!["plugins.uiState", "sessions.list", "action", "openSession"].includes(method)) {
      return port.postMessage({ aoeBridge: 1, id, error: { code: "unknown_method", message: "Unknown method " + method + "." } });
    }
    port.postMessage({ aoeBridge: 1, id, result });
  };
  port.postMessage({ aoeBridge: 1, id: e.data.id, result: null });
  port.postMessage({ aoeBridge: 1, event: "context", data: { readOnly: window.readOnly === true, cityhall: false, link: window.link || null } });
});
</script>`;

async function open(page, { state, link = null, readOnly = false, openUrl = null }) {
  await page.context().route(ORIGIN + "/**", (route) => route.fulfill({ contentType: "text/html", body: "<!doctype html><title>gatekeeper</title>" }));
  await page.route("http://aoe.test/**", (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/frame") {
      return route.fulfill({ contentType: "text/html", headers: { "content-security-policy": "sandbox allow-scripts allow-downloads" }, body: pageHTML });
    }
    return route.fulfill({ contentType: "text/html", body: hostHTML });
  });
  await page.addInitScript(([s, l, ro, ou]) => {
    if (location.pathname === "/") {
      window.state = s;
      window.link = l;
      window.readOnly = ro;
      window.openUrl = ou;
    }
  }, [state, link, readOnly, openUrl]);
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

async function openUrlCalls(page) {
  return page.evaluate(() => window.calls.filter((c) => c.method === "openUrl" && c.params.url !== "").map((c) => c.params));
}

const NOTIFY_TEXT = "A notification will appear in a moment; click it to open gatekeeper's page.";

test("Open on gatekeeper opens gatekeeper's page in one click through openUrl", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), openUrl: "open" });
  const card = frame.locator('.card[data-id="a1"]');
  await expect(card.getByText("Opens gatekeeper's page in a new tab.")).toBeVisible();

  const popup = context.waitForEvent("page");
  await card.getByRole("button", { name: "Open on gatekeeper" }).click();
  const tab = await popup;
  expect(tab.url()).toBe(ORIGIN + "/p/a1");
  await expect(card.getByText("Opened gatekeeper's page in a new tab.")).toBeVisible();
  expect(await openUrlCalls(page)).toEqual([{ url: ORIGIN + "/p/a1" }]);
  expect(await actionCalls(page)).toEqual([]);
  for (const gone of ["Approve…", "Approve", "Deny", "Confirm approve"]) {
    await expect(card.getByRole("button", { name: gone, exact: true })).toHaveCount(0);
  }

  await expect(card.getByRole("button", { name: "Open on gatekeeper" })).toBeEnabled();
  const second = context.waitForEvent("page");
  await card.locator("a.url").click();
  expect((await second).url()).toBe(ORIGIN + "/p/a1");
  expect(await openUrlCalls(page)).toHaveLength(2);
  expect(await actionCalls(page)).toEqual([]);
});

test("a dashboard without openUrl falls back to the worker's notification, by id only, and holds the button", async ({ page, context }) => {
  await page.clock.install();
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }) });
  const card = frame.locator('.card[data-id="a1"]');
  let popups = 0;
  context.on("page", () => popups++);
  const btn = card.getByRole("button", { name: "Open on gatekeeper" });
  await expect(card.getByText("Opening goes through an AoE notification, since this page may not open tabs itself.")).toBeVisible();
  await btn.click();
  await expect(card.getByText(NOTIFY_TEXT)).toBeVisible();
  expect(await actionCalls(page)).toEqual([{ method: "approval.open", params: { id: "a1" } }]);
  expect(await openUrlCalls(page)).toEqual([]);
  await expect(btn).toBeDisabled();

  await card.locator("a.url").click();
  await page.clock.runFor(14000);
  await expect(btn).toBeDisabled();
  expect(await actionCalls(page)).toHaveLength(1);

  await page.clock.runFor(1500);
  await expect(btn).toBeEnabled();
  await btn.click();
  await expect.poll(() => actionCalls(page)).toHaveLength(2);
  expect(popups).toBe(0);
});

test("a tab the browser blocks leaves the dashboard's own notification and no second one", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), openUrl: "blocked" });
  const card = frame.locator('.card[data-id="a1"]');
  let popups = 0;
  context.on("page", () => popups++);
  await card.getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(card.getByText(NOTIFY_TEXT)).toBeVisible();
  await expect(card.getByRole("button", { name: "Open on gatekeeper" })).toBeDisabled();
  expect(await openUrlCalls(page)).toEqual([{ url: ORIGIN + "/p/a1" }]);
  expect(await actionCalls(page)).toEqual([]);
  expect(popups).toBe(0);
});

test("an openUrl that fails falls back to the worker's notification", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), openUrl: "fail" });
  const card = frame.locator('.card[data-id="a1"]');
  await expect(card.getByText("Opens gatekeeper's page in a new tab.")).toBeVisible();
  await card.getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(card.getByText(NOTIFY_TEXT)).toBeVisible();
  expect(await openUrlCalls(page)).toEqual([{ url: ORIGIN + "/p/a1" }]);
  expect(await actionCalls(page)).toEqual([{ method: "approval.open", params: { id: "a1" } }]);
});

test("openUrl is never asked for a url that is not gatekeeper's page for that approval", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1", { url: ORIGIN + "/p/b2" })] }), openUrl: "open" });
  const card = frame.locator('.card[data-id="a1"]');
  await card.getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(card.getByText(NOTIFY_TEXT)).toBeVisible();
  expect(await openUrlCalls(page)).toEqual([]);
  expect(await actionCalls(page)).toEqual([{ method: "approval.open", params: { id: "a1" } }]);
});

test("a read-only dashboard with openUrl still opens gatekeeper's page in one click", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), readOnly: true, openUrl: "open" });
  const card = frame.locator('.card[data-id="a1"]');
  const popup = context.waitForEvent("page");
  await card.getByRole("button", { name: "Open on gatekeeper" }).click();
  expect((await popup).url()).toBe(ORIGIN + "/p/a1");
  expect(await actionCalls(page)).toEqual([]);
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

test("an unlisted approval from a link opens through openUrl at gatekeeper's page for its id", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ pending: [approval("a1")] }), link: "c0ffee", openUrl: "open" });
  const popup = context.waitForEvent("page");
  await frame.locator("#notice").getByRole("button", { name: "Open on gatekeeper" }).click();
  expect((await popup).url()).toBe(ORIGIN + "/p/c0ffee");
  expect(await actionCalls(page)).toEqual([]);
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
  expect(new Set(methods)).toEqual(new Set(["plugins.uiState", "sessions.list", "openUrl"]));
  expect(await openUrlCalls(page)).toEqual([]);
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

const ACT_A = "0123456789ab";
const ACT_B = "ba9876543210";

function humanAction(id, over = {}) {
  return {
    id, kind: "oauth_login", summary: "kubectl-oidc_login needs a browser login at login.example.com",
    createdAt: iso(now - 20000), expiresAt: iso(now + 580000),
    url: ORIGIN + "/act/" + id,
    ...over,
  };
}

async function pushState(page, change) {
  await page.evaluate((c) => { window.state = { ...window.state, ...c }; }, change);
}

test("open human actions show a chip next to the approvals count and a read-only list", async ({ page }) => {
  const frame = await open(page, { state: pageState({
    pending: [approval("a1")],
    actions: [humanAction(ACT_A), humanAction(ACT_B, { kind: "card_missing", summary: "Insert the OpenPGP card", url: "" })],
  }) });
  await expect(frame.locator("#count")).toHaveText("1");
  await expect(frame.locator("#actchip")).toHaveText("2 actions needed");
  await expect(frame.locator("#actchip")).toBeVisible();

  const a = frame.locator(`.card.action[data-action-id="${ACT_A}"]`);
  await expect(a.locator(".summary")).toHaveText("kubectl-oidc_login needs a browser login at login.example.com");
  await expect(a.getByText("login", { exact: true })).toBeVisible();
  await expect(a.locator(".expires")).toHaveText(/^expires in 9m \d\ds$/);
  const link = a.locator("a.url");
  await expect(link).toHaveAttribute("href", ORIGIN + "/act/" + ACT_A);
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  await expect(a.getByRole("button", { name: "Open on gatekeeper" })).toBeVisible();

  const b = frame.locator(`.card.action[data-action-id="${ACT_B}"]`);
  await expect(b.locator(".summary")).toHaveText("Insert the OpenPGP card");
  await expect(b.getByText("card missing", { exact: true })).toBeVisible();
  await expect(b.locator("a")).toHaveCount(0);
  await expect(b.getByRole("button", { name: "Open on gatekeeper" })).toHaveCount(0);

  for (const c of [a, b]) {
    for (const gone of ["Approve", "Deny", "Done", "Cancel", "Close", "Dismiss"]) {
      await expect(c.getByRole("button", { name: gone, exact: true })).toHaveCount(0);
    }
    await expect(c.locator("input, textarea, form")).toHaveCount(0);
  }
});

test("one action reads singular, and no actions means no chip and no list", async ({ page }) => {
  const frame = await open(page, { state: pageState({ actions: [humanAction(ACT_A)] }) });
  await expect(frame.locator("#actchip")).toHaveText("1 action needed");
  await pushState(page, { actions: [] });
  await expect(frame.locator("#actchip")).toBeHidden();
  await expect(frame.locator(".card.action")).toHaveCount(0);
  await expect(frame.locator("#actsec")).toBeHidden();
});

test("a state without an actions list, from an older worker, still renders", async ({ page }) => {
  const state = pageState({ pending: [approval("a1")] });
  delete state.actions;
  const frame = await open(page, { state });
  await expect(frame.locator('.card[data-id="a1"]')).toBeVisible();
  await expect(frame.locator("#actchip")).toBeHidden();
});

test("actions the worker adds, replaces and removes follow on the page", async ({ page }) => {
  const frame = await open(page, { state: pageState({ actions: [humanAction(ACT_A)] }) });
  await expect(frame.locator(".card.action")).toHaveCount(1);

  await pushState(page, { actions: [humanAction(ACT_A), humanAction(ACT_B, { kind: "pin_needed", summary: "Enter the card PIN", url: "" })] });
  await expect(frame.locator(".card.action")).toHaveCount(2);
  await expect(frame.locator("#actchip")).toHaveText("2 actions needed");

  await pushState(page, { actions: [humanAction(ACT_A, { summary: "kubectl-oidc_login needs a login again" }), humanAction(ACT_B, { kind: "pin_needed", summary: "Enter the card PIN", url: "" })] });
  await expect(frame.locator(`.card.action[data-action-id="${ACT_A}"] .summary`)).toHaveText("kubectl-oidc_login needs a login again");
  await expect(frame.locator(".card.action")).toHaveCount(2);

  await pushState(page, { actions: [humanAction(ACT_B, { kind: "pin_needed", summary: "Enter the card PIN", url: "" })] });
  await expect(frame.locator(".card.action")).toHaveCount(1);
  await expect(frame.locator(`.card.action[data-action-id="${ACT_A}"]`)).toHaveCount(0);
  await expect(frame.locator("#actchip")).toHaveText("1 action needed");
});

test("Open on gatekeeper opens the action's page in one click through openUrl", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ actions: [humanAction(ACT_A)] }), openUrl: "open" });
  const a = frame.locator(`.card.action[data-action-id="${ACT_A}"]`);
  await expect(a.getByText("Opens gatekeeper's page in a new tab.")).toBeVisible();
  const popup = context.waitForEvent("page");
  await a.getByRole("button", { name: "Open on gatekeeper" }).click();
  expect((await popup).url()).toBe(ORIGIN + "/act/" + ACT_A);
  await expect(a.getByText("Opened gatekeeper's page in a new tab.")).toBeVisible();
  expect(await openUrlCalls(page)).toEqual([{ url: ORIGIN + "/act/" + ACT_A }]);
  expect(await actionCalls(page)).toEqual([]);
});

test("an action's link without openUrl goes through the worker's notification, by id only", async ({ page, context }) => {
  const frame = await open(page, { state: pageState({ actions: [humanAction(ACT_A)] }) });
  const a = frame.locator(`.card.action[data-action-id="${ACT_A}"]`);
  let popups = 0;
  context.on("page", () => popups++);
  await a.getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(a.getByText(NOTIFY_TEXT)).toBeVisible();
  await expect(a.getByRole("button", { name: "Open on gatekeeper" })).toBeDisabled();
  expect(await actionCalls(page)).toEqual([{ method: "action.open", params: { id: ACT_A } }]);
  expect(await openUrlCalls(page)).toEqual([]);
  expect(popups).toBe(0);
});

test("an action and an approval with the same id do not share the open state", async ({ page }) => {
  const frame = await open(page, { state: pageState({ pending: [approval(ACT_A)], actions: [humanAction(ACT_A)] }) });
  await frame.locator(`.card.action[data-action-id="${ACT_A}"]`).getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(frame.locator(`.card[data-id="${ACT_A}"]`).getByRole("button", { name: "Open on gatekeeper" })).toBeEnabled();
  await frame.locator(`.card[data-id="${ACT_A}"]`).getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect.poll(() => actionCalls(page)).toEqual([
    { method: "action.open", params: { id: ACT_A } },
    { method: "approval.open", params: { id: ACT_A } },
  ]);
});

test("openUrl is never asked for a url that is not gatekeeper's page for that action", async ({ page }) => {
  const frame = await open(page, { state: pageState({ actions: [humanAction(ACT_A, { url: ORIGIN + "/p/" + ACT_A })] }), openUrl: "open" });
  const a = frame.locator(`.card.action[data-action-id="${ACT_A}"]`);
  await a.getByRole("button", { name: "Open on gatekeeper" }).click();
  await expect(a.getByText(NOTIFY_TEXT)).toBeVisible();
  expect(await openUrlCalls(page)).toEqual([]);
  expect(await actionCalls(page)).toEqual([{ method: "action.open", params: { id: ACT_A } }]);
});

test("an action url that is not a plain web address is never made a link, and its text stays text", async ({ page }) => {
  const frame = await open(page, { state: pageState({ actions: [
    humanAction(ACT_A, { url: "javascript:alert(1)", summary: "<img src=x onerror=alert(1)> **bold**" }),
    humanAction(ACT_B, { url: " " + ORIGIN + "/act/" + ACT_B, kind: "<b>x</b>" }),
  ] }) });
  await expect(frame.locator(".card.action")).toHaveCount(2);
  await expect(frame.locator(".card.action a")).toHaveCount(0);
  await expect(frame.locator(".card.action img, .card.action b, .card.action strong")).toHaveCount(0);
  await expect(frame.locator(`.card.action[data-action-id="${ACT_A}"] .summary`)).toHaveText("<img src=x onerror=alert(1)> **bold**");
  await expect(frame.locator(`.card.action[data-action-id="${ACT_B}"]`).getByText("<b>x</b>", { exact: true })).toBeVisible();
});

test("a read-only dashboard without openUrl offers the action's link to copy", async ({ page }) => {
  const frame = await open(page, { state: pageState({ actions: [humanAction(ACT_A)] }), readOnly: true });
  const a = frame.locator(`.card.action[data-action-id="${ACT_A}"]`);
  await expect(a.getByRole("button", { name: "Open on gatekeeper" })).toHaveCount(0);
  await expect(a.getByRole("button", { name: "Copy link" })).toBeVisible();
  await expect(a.getByText("Paste it into a new browser tab.", { exact: true })).toBeVisible();
  expect(await actionCalls(page)).toEqual([]);
});
