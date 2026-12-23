// Render real local assets, with no server, model, control socket or network traffic.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));

const origin = "http://127.0.0.1:8765";
const key = "a".repeat(32);
const start = Date.parse("2026-12-21T07:52:29Z") / 1000;
const initial = { version: 28, hash: "b".repeat(64) };
const expanded = { version: 29, hash: "c".repeat(64) };
const restored = { ...initial, version: 30 };
const setup = {
  type: "setup", ts: start, run: "20261221T075229Z-history-1234abcd", mode: "dashboard",
  sandbox: "oc-demo", uid: "ct-123456789abc",
  session: "agent:clawtrim:history-" + "d".repeat(32), ...initial,
};
const denial = { type: "read", status: 403, hits: 0, write: 403 };
const request = [
  setup,
  { type: "diagnosis", stage: "before", ts: start + 10, findings: 3 },
  { ...denial, stage: "before", ts: start + 20, ...initial },
  { type: "request", ts: start + 21, until: start + 201, ttl: 90 },
];
const active = [
  ...request,
  { type: "decision", ts: start + 30, decision: "approved" },
  { type: "active", ts: start + 31, until: start + 120, ...expanded },
];
const versions = [
  { version: 3, created: "2026-12-21T07:52:35Z", message: "Promote <b>release</b> to all regions" },
  { version: 2, created: "2026-12-21T07:52:34Z", message: "Start canary for release" },
];
const rollingBack = [
  ...active,
  { type: "read", stage: "during", ts: start + 55, status: 200, hits: 1, write: 403, versions, ...expanded },
  { type: "revoking", ts: start + 56, reason: "completed" },
];
const completed = [
  ...rollingBack,
  { type: "revoked", ts: start + 57, reason: "completed", rollbackMs: 1123, ...restored },
  { ...denial, stage: "after", ts: start + 70, ...restored },
  { type: "diagnosis", stage: "after", ts: start + 80, findings: 3 },
  { type: "closed", ts: start + 81, verified: true },
];
function withoutGrant(decision) {
  const ts = start + (decision === "timeout" ? 201 : 28);
  return [
    ...request,
    { type: "decision", ts, decision },
    { ...denial, stage: "after", ts: ts + 15, ...initial },
    { type: "diagnosis", ts: ts + 20, stage: "after", findings: 3 },
    { type: "closed", ts: ts + 22, verified: true },
  ];
}

const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ serviceWorkers: "block" });
  page.setDefaultTimeout(5000);
  const errors = [];
  const posts = [];
  let responseCode = 202;
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin === origin && req.method() === "GET") {
      const path = url.pathname === "/history" ? "/history.html" : url.pathname;
      if (/^\/(?:fonts\/)?[\w.-]+\.(?:html|js|css|svg|woff2)$/.test(path)) {
        return route.fulfill({ path: fileURLToPath(new URL("../ui" + path, import.meta.url)) });
      }
    }
    if (url.origin === origin && req.method() === "POST" &&
        /^\/api\/history\/(run|approve|decline|restore)$/.test(url.pathname)) {
      posts.push({ action: url.pathname.split("/").at(-1), headers: req.headers(), body: req.postData() });
      return route.fulfill({ status: responseCode, body: "" });
    }
    errors.push(req.method() + " " + req.url());
    return route.abort();
  });
  await page.addInitScript(() => {
    window.EventSource = class extends EventTarget {
      constructor(url) {
        super();
        this.url = new URL(url, location.href).pathname;
        window.stream = this;
        this.readyState = 0;
      }
      close() { this.readyState = 2; }
      emit(type, state) {
        this.readyState = type === "error" ? 0 : 1;
        const event = new MessageEvent(type, { data: JSON.stringify(state) });
        this.dispatchEvent(event);
        this["on" + type]?.(event);
      }
    };
  });
  await page.clock.install();

  const $ = (id) => page.locator("#" + id);
  const badge = () => $("badge").getAttribute("data-state");
  const unavailable = async () => {
    for (const id of ["approve", "decline"]) {
      assert.ok(!(await $(id).isVisible()) || await $(id).isDisabled(), id + " is still actionable");
    }
  };
  async function send(phase, events, overrides = {}) {
    const state = {
      phase, events, now: events.at(-1)?.ts ?? start, started: phase === "running" ? start : null,
      pending: null, saved: true, error: null, ...overrides,
    };
    await page.evaluate((state) => {
      if (!window.stream.readyState) window.stream.emit("open");
      window.stream.emit("message", state);
    }, state);
  }
  async function click(id, action = id, token = undefined) {
    const count = posts.length;
    await Promise.all([
      page.waitForResponse(origin + "/api/history/" + action),
      $(id).click(),
    ]);
    assert.equal(posts.length, count + 1);
    const post = posts.at(-1);
    assert.equal(post.action, action);
    assert.equal(post.headers["x-clawtrim"], "1");
    assert.equal(post.headers["x-clawtrim-request"], token);
    assert.ok(!post.body);
  }
  async function sizeChecks() {
    await page.evaluate(() => document.fonts.ready);
    for (const [width, height] of [[1440, 900], [1366, 768], [1280, 720], [1024, 640], [768, 1024], [390, 844]]) {
      await page.setViewportSize({ width, height });
      const layout = await page.evaluate(() => ({
        width: document.documentElement.scrollWidth,
        bottom: document.querySelector("#panel").getBoundingClientRect().bottom,
      }));
      assert.equal(layout.width, width);
      assert.ok(layout.bottom <= height + 1, JSON.stringify({ width, height, layout }));
    }
    await page.setViewportSize({ width: 1366, height: 768 });
  }
  async function seconds() {
    const text = await $("timer").innerText();
    const match = /(\d+):(\d\d)/.exec(text);
    assert.ok(match, text);
    return Number(match[1]) * 60 + Number(match[2]);
  }

  await page.goto(origin + "/history");
  assert.equal(await page.evaluate(() => window.stream.url), "/api/history/events");
  await send("idle", [], { saved: false });
  assert.equal(await page.getAttribute("html", "lang"), "tr");
  await unavailable();
  await click("run");

  // A stopped run must not leave a waiting dial or suggest a grant.
  for (const [count, reason] of [[1, "İlk Grafana görevi"], [2, "İlk erişim kontrolü"], [4, "Koşu doğrulanamadı"]]) {
    await send("failed", request.slice(0, count), { error: "task" });
    await unavailable();
    assert.ok((await $("info").innerText()).includes(reason));
    assert.equal(await $("timer").innerText(), "--:--");
    assert.equal(await $("requestState").innerText(), "Talep kapalı");
  }

  // An unsigned observation, an expired request, or a disconnected operator must never grant.
  await send("running", request.slice(0, 3));
  await unavailable();
  await send("running", request, { pending: key, now: start + 202 });
  await unavailable();
  await send("running", request.with(3, { ...request[3], reason: "Unexpected agent text on the timed request." }), { pending: key });
  await unavailable();
  await send("running", request, { pending: key });
  assert.equal(await page.innerText('[data-tr="permission"]'), "İzin talebi · ClawTrim hazırladı");
  assert.equal(await $("connection").getAttribute("data-online"), "true");
  assert.ok(await $("approve").isEnabled());
  const panel = await $("panel").innerText();
  assert.ok(panel.includes(setup.uid));
  assert.match(panel, /list_dashboard_versions/);
  assert.ok(!panel.includes(key));
  await sizeChecks();
  const tr = await $("approve").innerText();
  await $("lang").click();
  assert.equal(await page.getAttribute("html", "lang"), "en");
  assert.notEqual(await $("approve").innerText(), tr);
  assert.equal(await page.innerText('[data-tr="permission"]'), "Access request · prepared by ClawTrim");
  await sizeChecks();
  await page.evaluate(() => window.stream.emit("error"));
  assert.equal(await $("connection").getAttribute("data-online"), "false");
  await unavailable();

  // A second tab may have answered first. Do not infer approval from the button press.
  await send("running", request, { pending: key });
  responseCode = 409;
  await click("approve", "approve", key);
  await unavailable();
  responseCode = 202;
  await send("declined", withoutGrant("declined"));
  await unavailable();
  assert.notEqual(await badge(), "verified");
  const anotherKey = "e".repeat(32);
  await send("running", request, { pending: anotherKey });
  await click("decline", "decline", anotherKey);
  await send("declined", withoutGrant("declined"));
  const declined = await $("requestState").innerText();
  await send("timeout", withoutGrant("timeout"));
  await unavailable();
  assert.notEqual(await $("requestState").innerText(), declined);
  assert.notEqual(await badge(), "verified");
  assert.ok(!(await $("versions").innerText()).includes(versions[1].message));

  // Verify one explicit approval, a decreasing timer and restoration after refreshing mid-run.
  await send("running", request, { pending: key });
  await click("approve", "approve", key);
  await unavailable();
  await send("running", active);
  await unavailable();
  const first = await seconds();
  assert.ok(first > 85 && first <= 89, first);
  await page.clock.fastForward(4000);
  assert.ok(await seconds() <= first - 3);
  await page.reload();
  await send("running", active, { now: start + 115 });
  const left = await seconds();
  assert.ok(left > 0 && left <= 5, left);
  await page.clock.fastForward(7000);
  await unavailable();
  assert.notEqual(await badge(), "verified");
  const atDeadline = await $("revokeState").innerText();
  await send("failed", active, { now: start + 122 });
  assert.notEqual(await badge(), "verified");
  await unavailable();

  // Confirm independently measured results, including safe rendering of a literal HTML string.
  await send("running", rollingBack);
  const pendingRollback = await $("revokeState").innerText();
  const result = await $("versions").innerText();
  for (const { message } of versions) assert.ok(result.includes(message), result);
  assert.notEqual(await badge(), "verified");
  await send("running", completed.slice(0, -1));
  assert.notEqual(await badge(), "verified");
  await send("verified", completed);
  await unavailable();
  assert.equal(await badge(), "verified");
  assert.notEqual(await $("revokeState").innerText(), atDeadline);
  assert.notEqual(await $("revokeState").innerText(), pendingRollback);
  const proof = await $("evidence").innerText();
  assert.match(proof, /403/);
  assert.match(proof, /200/);
  await sizeChecks();

  // Even a replay paused exactly at the decision step cannot issue a grant.
  await send("failed", active);
  await click("replay", "restore");
  const recorded = [{ ...setup, mode: "scripted-test" }, ...completed.slice(1)];
  await send("recorded", recorded);
  assert.equal(await badge(), "recorded");
  await unavailable();
  await $("replay").click();
  for (let i = 0; i < 12; i++) {
    await page.clock.fastForward(500);
    await unavailable();
  }
  assert.deepEqual(posts.map((p) => p.action), ["run", "approve", "decline", "approve", "restore"]);
  assert.deepEqual(errors, []);
  console.log("PASS · offline history UI, layout, decisions, expiry, reload, revocation and replay");
} finally {
  await browser.close();
}
