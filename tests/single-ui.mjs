// Offline browser test. Only local UI assets and in-memory events are served.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const origin = "http://127.0.0.1:8765";
const shots = process.env.CLAWTRIM_UI_SHOTS;
if (shots) await mkdir(shots, { recursive: true });
const start = Date.parse("2026-12-22T07:52:29Z") / 1000;
const base = { version: 8, hash: "b".repeat(64) };
const expanded = { version: 9, hash: "c".repeat(64) };
const restored = { ...base, version: 10 };
const uid = "ct-123456789abc", other = "ct-987654321def";
const setup = {
  type: "setup", run: "20261222T075229Z-single-1234abcd", mode: "dashboard-test", ts: start,
  sandbox: "oc-demo", uid, other, session: "agent:clawtrim:history-" + "d".repeat(32), ...base,
};
const versions = [
  { version: 3, created: "2026-12-22T07:52:35Z", message: "Promote <b>release</b> to all regions" },
  { version: 2, created: "2026-12-22T07:52:34Z", message: "Start canary for release 1a2b3c4d" },
];
const denial = { type: "read", status: 403, hits: 0, write: 403, uid, remaining: 0 };
const native = { ...denial, layer: "openshell", reason: "policy_denied" };
const scoped = { ...denial, layer: "clawtrim", ...expanded };
const request = [
  setup, { type: "diagnosis", stage: "before", ts: start + 10, findings: 3 },
  { ...native, ...base, stage: "before", ts: start + 20 },
  { type: "request", ts: start + 21, until: start + 201, ttl: 90, uid, uses: 1 },
];
const active = [
  ...request, { type: "decision", ts: start + 30, decision: "approved" },
  { type: "active", ts: start + 31, until: start + 120, ...expanded },
];
const armed = [...active, { type: "armed", ts: start + 32, until: start + 120 }];
const wrong = [...armed, { ...scoped, stage: "other", ts: start + 40, uid: other, remaining: 1, reason: "wrong-uid" }];
const consumed = [...wrong, { type: "consumed", ts: start + 51, uid, remaining: 0 }];
const spent = [...consumed, {
  ...denial, ...expanded, stage: "during", ts: start + 55, layer: "grafana", reason: "allow", status: 200, hits: 1, versions,
}];
function close(ts, policy) {
  return [
    { ...native, ...policy, stage: "after", ts: ts + 15 },
    { type: "diagnosis", stage: "after", ts: ts + 20, findings: 3 },
    { type: "closed", ts: ts + 22, verified: true },
  ];
}
const complete = [
  ...spent, { ...scoped, stage: "repeat", reason: "spent", ts: start + 68 },
  { type: "revoking", ts: start + 69, reason: "completed" },
  { type: "revoked", ts: start + 70, reason: "completed", rollbackMs: 1000, ...restored },
  ...close(start + 70, restored),
];
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ serviceWorkers: "block" });
  page.setDefaultTimeout(4000);
  const errors = [], posts = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.route("**/*", route => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin === origin && req.method() === "GET") {
      const path = url.pathname === "/single" ? "/single.html" : url.pathname;
      if (/^\/(?:fonts\/)?[\w.-]+\.(?:html|js|css|svg|woff2)$/.test(path)) {
        return route.fulfill({ path: fileURLToPath(new URL("../ui" + path, import.meta.url)) });
      }
    }
    if (url.origin === origin && req.method() === "POST" && /^\/api\/single\/(run|approve|decline|restore)$/.test(url.pathname)) {
      const headers = req.headers();
      posts.push([url.pathname.split("/").at(-1), headers["x-clawtrim"], headers["x-clawtrim-request"], req.postData()]);
      return route.fulfill({ status: 202 });
    }
    errors.push(req.url());
    return route.abort();
  });
  await page.addInitScript(() => {
    window.EventSource = class {
      constructor(url) { window.stream = this; this.url = new URL(url, location.href).pathname; }
    };
  });
  await page.clock.install();
  await page.goto(origin + "/single");
  await page.waitForFunction(() => !!window.stream?.onmessage);
  assert.equal(await page.evaluate(() => window.stream.url), "/api/single/events");
  const $ = id => page.locator("#" + id);
  async function send(events, phase = "running", overrides = {}) {
    await page.evaluate(state => window.stream.onmessage({ data: JSON.stringify(state) }), {
      phase, events, now: events.at(-1)?.ts ?? start, started: phase === "running" ? start : null,
      pending: null, saved: true, error: null, ...overrides,
    });
  }
  async function noDecision() {
    for (const id of ["approve", "decline"]) assert.ok(await $(id).isHidden() || await $(id).isDisabled(), id);
  }
  async function click(id, token) {
    const action = id === "replay" ? "restore" : id;
    await Promise.all([page.waitForResponse(origin + "/api/single/" + action), $(id).click()]);
    assert.deepEqual(posts.at(-1), [action, "1", token, null]);
  }
  async function layout() {
    await page.evaluate(() => document.fonts.ready);
    const prefix = [await badge(), await page.getAttribute("html", "lang")].join("-");
    for (const [width, height] of [
      [1920, 1080], [1440, 900], [1366, 768], [1280, 720], [1024, 640], [768, 1024], [390, 844], [320, 667],
    ]) {
      await page.setViewportSize({ width, height });
      const size = await page.evaluate(() => ({
        width: document.documentElement.scrollWidth, bottom: document.querySelector("#panel").getBoundingClientRect().bottom,
      }));
      if (shots) await page.screenshot({ path: join(shots, prefix + "-" + width + ".png"), fullPage: true });
      if (size.width > width || (width >= 1024 && size.bottom > height + 1)) {
        errors.push({ prefix, width, height, size });
      }
    }
    await page.setViewportSize({ width: 1366, height: 768 });
  }
  const remaining = () => $("remaining").innerText();
  const badge = () => $("badge").getAttribute("data-state");
  const seconds = async () => (await $("timer").innerText()).split(":").reduce((n, m) => n * 60 + Number(m), 0);
  await send([], "idle", { saved: false });
  await noDecision();
  await click("run");
  const pending = "a".repeat(32);
  await send(request);
  await noDecision();
  await send(request, "running", { pending, now: start + 202 });
  await noDecision();
  for (const mismatch of [{ uid: other }, { uid: undefined }, { uses: 2 }, { uses: "1" }, { ttl: 120 }]) {
    await send([...request.slice(0, -1), { ...request.at(-1), ...mismatch }], "running", { pending });
    await noDecision();
  }
  for (const mismatch of [{ uid: other }, { layer: "clawtrim" }, { status: 200 }]) {
    await send(request.with(2, { ...request[2], ...mismatch }), "running", { pending });
    await noDecision();
  }
  await send([{ ...setup, other: uid }, ...request.slice(1)], "running", { pending });
  await noDecision();
  await send(request, "running", { pending });
  const panel = await $("panel").innerText();
  assert.ok(panel.includes(uid) && panel.includes("list_dashboard_versions") && !panel.includes(pending));
  assert.equal(await page.getAttribute("html", "lang"), "tr");
  const tr = await $("approve").innerText();
  await layout();
  await $("lang").click();
  assert.equal(await page.getAttribute("html", "lang"), "en");
  assert.notEqual(await $("approve").innerText(), tr);
  await layout();
  await page.evaluate(() => window.stream.onerror());
  await noDecision();
  await send(request, "running", { pending });
  await click("decline", pending);
  await noDecision();
  for (const decision of ["declined", "timeout"]) {
    const ts = start + (decision === "declined" ? 25 : 201);
    await send([...request, { type: "decision", ts, decision }, ...close(ts, base)], decision);
    await noDecision();
    assert.notEqual(await badge(), "verified");
    assert.notEqual(await remaining(), "1");
    assert.ok(!(await $("versions").innerText()).includes(versions[1].message));
  }

  const fresh = "e".repeat(32);
  await send(request, "running", { pending: fresh });
  await click("approve", fresh);
  await noDecision();
  await send(active);
  assert.notEqual(await remaining(), "1");
  await send(armed);
  assert.equal(await remaining(), "1");
  const left = await seconds();
  assert.ok(left > 85 && left <= 88, left);
  await page.clock.fastForward(4000);
  assert.ok(await seconds() <= left - 3);
  await page.reload();
  await page.waitForFunction(() => !!window.stream?.onmessage);
  // A shorter gate deadline must take precedence over the OpenShell policy timer.
  await send([...active, { ...armed.at(-1), until: start + 110 }], "running", { now: start + 105 });
  assert.ok(await seconds() > 0 && await seconds() <= 5);
  await page.clock.fastForward(6000);
  assert.notEqual(await remaining(), "1");
  await noDecision();
  await send(armed, "failed", { error: "task" });
  assert.notEqual(await remaining(), "1");
  await noDecision();
  await send(wrong);
  assert.equal(await remaining(), "1");
  assert.equal(await $("other").innerText(), other);
  await page.evaluate(() => window.stream.onerror());
  assert.notEqual(await remaining(), "1");
  // The quota is spent at dispatch, even while the first response is pending.
  await send(consumed);
  assert.equal(await remaining(), "0");
  assert.match(await $("result").innerText(), /Read not yet verified/);
  assert.ok(!(await $("versions").innerText()).includes(versions[1].message));
  assert.equal(await page.innerText('[data-stage="during"] .status'), "—");
  await send(consumed, "failed", { error: "task" });
  assert.equal(await remaining(), "0");
  await noDecision();
  await send(spent);
  assert.equal(await remaining(), "0");
  assert.match(await $("requestState").innerText(), /Test approval/);
  for (const item of versions) assert.ok((await $("versions").innerText()).includes(item.message));
  await send(complete.slice(0, -4));
  assert.notEqual(await badge(), "verified");
  await send(complete);
  assert.notEqual(await badge(), "verified");
  await send(complete, "verified");
  assert.equal(await badge(), "verified");
  assert.equal(await remaining(), "0");
  assert.equal(await $("policy").getAttribute("title"), base.hash);
  assert.match(await $("diagnoses").innerText(), /3 → 3/);
  await noDecision();
  for (const read of complete.filter(e => e.type === "read")) {
    const row = page.locator('#evidence [data-stage="' + read.stage + '"]');
    assert.equal(await row.locator(".board").innerText(), read.uid);
    assert.equal(await row.locator(".remaining").innerText(), String(read.remaining));
    assert.equal(await row.locator(".layer").getAttribute("title"), read.reason);
    assert.match(await row.locator(".status").innerText(), new RegExp(read.status));
    assert.equal(await row.locator(".hits").innerText(), String(read.hits));
    assert.match(await row.locator(".write").innerText(), /403/);
    assert.ok((await row.locator(".layer").innerText()).toLowerCase().includes(read.layer));
  }
  await layout();
  await $("lang").click();
  await layout();
  await send(spent, "failed", { error: "task" });
  await click("replay");
  await send([{ ...setup, mode: "dashboard" }, ...complete.slice(1)], "recorded");
  assert.equal(await badge(), "recorded");
  assert.match(await $("requestState").innerText(), /Operatör/);
  await $("replay").click();
  for (let i = 0; i < 20; i++) {
    await page.clock.fastForward(500);
    await noDecision();
  }
  assert.deepEqual(posts.map(p => p[0]), ["run", "decline", "approve", "restore"]);
  assert.deepEqual(errors, []);
  console.log("PASS · single-use UI, countdown, decisions, reload, read evidence, replay, TR/EN and mobile");
} finally {
  await browser.close();
}
