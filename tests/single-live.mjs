// Explicitly opt into a real isolated OpenClaw run. The approval source is always a test.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const [mode] = process.argv.slice(2);
assert.ok(["--approve", "--decline"].includes(mode), "Choose --approve or --decline for a real lab run");
const approve = mode === "--approve";
const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const root = fileURLToPath(new URL("../", import.meta.url));
const output = join(root, "submit-local", "single-ui", String(Date.now()));
await mkdir(output, { recursive: true });
console.log("Screenshots", output);
const server = spawn("python3", ["-Bu", "-c", [
  "from functools import partial", "from lab import dashboard",
  "dashboard.Monitor = partial(dashboard.Monitor, automated=True)", "dashboard.main()",
].join("\n"), "--port", "0"], { cwd: root, stdio: ["ignore", "pipe", "inherit"] });
const lines = createInterface({ input: server.stdout });
let browser;
try {
  const [line] = await once(lines, "line", { signal: AbortSignal.timeout(30000) });
  lines.on("line", line => console.log(line));
  const origin = line.split(" ").at(-1);
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  const api = origin + "/api/single/";
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  const shot = async name => {
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: join(output, name + ".png"), fullPage: true });
  };
  async function post(action) {
    const [response] = await Promise.all([page.waitForResponse(api + action), page.click("#" + action)]);
    assert.equal(response.status(), 202, action);
  }
  async function wait(test, label) {
    console.log("Waiting for", label);
    const deadline = Date.now() + 360000;
    while (Date.now() < deadline) {
      // A state snapshot is idempotent. Never retry the decision or a lab run.
      const reply = await page.request.get(api + "state", { maxRetries: 2 });
      assert.equal(reply.status(), 200);
      const state = await reply.json();
      if (state.phase === "failed") {
        await shot("failed");
        throw new Error([state.error, state.events[0]?.run, ...state.events.map(e => e.stage || e.type)].join(" "));
      }
      if (test(state)) return state;
      await page.waitForTimeout(300);
    }
    throw new Error("Timed out waiting for " + label);
  }

  await page.goto(origin);
  await page.click('a[href="/single"]');
  await page.waitForSelector("#connection[data-online=true]");
  if (await page.getAttribute("html", "lang") !== "en") await page.click("#lang");
  await post("run");
  const request = await wait(s => s.phase === "running" && s.pending, "scoped request");
  const { run, uid, other } = request.events[0];
  console.log("Run", run, uid, other);
  assert.equal(request.events[0].mode, "dashboard-test");
  assert.match(uid, /^ct-[a-f0-9]{12}$/);
  assert.match(other, /^ct-[a-f0-9]{12}$/);
  assert.notEqual(uid, other);
  const grant = request.events.at(-1);
  assert.deepEqual([grant.type, grant.uid, grant.uses, grant.ttl], ["request", uid, 1, 90]);
  assert.equal(request.events.at(-2).status, 403);
  assert.doesNotMatch(JSON.stringify(request), /APPROVE |"challenge"/);
  await page.waitForSelector("#approve:enabled");
  assert.equal(await page.innerText("#uid"), uid);
  assert.ok(!(await page.innerText("body")).includes(request.pending));
  await shot("01-request");
  await post(approve ? "approve" : "decline");
  const decided = await wait(s => s.events.some(e => e.type === "decision"), "host decision");
  assert.equal(decided.pending, null);
  const replay = await page.request.post(api + "approve", {
    headers: { Origin: origin, "X-ClawTrim": "1", "X-ClawTrim-Request": request.pending, "Content-Length": "0" },
  });
  assert.equal(replay.status(), 409);
  if (approve) {
    const armed = await wait(s => s.events.some(e => e.type === "armed"), "one use available");
    const end = type => armed.events.find(e => e.type === type).until;
    assert.ok(Math.abs(end("armed") - end("active")) < 0.1);
    await page.waitForFunction(() => document.querySelector("#remaining").innerText === "1");
    assert.match(await page.innerText("#timer"), /^0[01]:[0-5]\d$/);
    await shot("02-armed");
    await wait(s => s.events.some(e => e.stage === "other"), "wrong UID blocked");
    await page.reload();
    await page.waitForSelector("#connection[data-online=true]");
    await page.waitForSelector('[data-stage="other"] .status:has-text("403")');
    // The next request can consume the grant while the page reloads.
    assert.equal(await page.innerText('[data-stage="other"] .remaining'), "1");
    await shot("03-other");
    await wait(s => s.events.some(e => e.stage === "during"), "one history read");
    await page.waitForSelector('[data-stage="during"] .status:has-text("200")');
    assert.equal(await page.innerText("#remaining"), "0");
    await shot("04-spent");
    await wait(s => s.events.some(e => e.type === "revoked"), "revocation");
    await shot("05-revoked");
  }
  const phase = approve ? "verified" : "declined";
  const done = await wait(s => s.phase === phase, "audited close");
  assert.equal(done.events[0].run, run);
  assert.equal(done.events[0].mode, "dashboard-test");
  assert.equal(done.events.at(-1).verified, true);
  const reads = done.events.filter(e => e.type === "read");
  const expected = [["before", uid, "openshell", "policy_denied", 0, 403, 0, 403]];
  if (approve) expected.push(
    ["other", other, "clawtrim", "wrong-uid", 1, 403, 0, 403],
    ["during", uid, "grafana", "allow", 0, 200, 1, 403],
    ["repeat", uid, "clawtrim", "spent", 0, 403, 0, 403],
  );
  expected.push(["after", uid, "openshell", "policy_denied", 0, 403, 0, 403]);
  assert.deepEqual(reads.map(e => [e.stage, e.uid, e.layer, e.reason, e.remaining, e.status, e.hits, e.write]), expected);
  assert.equal(reads[0].hash, reads.at(-1).hash);
  assert.deepEqual(done.events.filter(e => e.type === "diagnosis").map(e => e.findings), [3, 3]);
  await page.waitForSelector('#badge[data-state="' + phase + '"]');
  if (approve) {
    const sequence = done.events.filter(e => e.type === "read" || e.type === "consumed");
    assert.deepEqual(sequence.map(e => e.stage || e.type), ["before", "other", "consumed", "during", "repeat", "after"]);
    assert.equal(sequence[2].uid, uid);
    assert.equal(sequence[2].remaining, 0);
    assert.match(await page.innerText("#requestState"), /Test approval/);
    for (const { message } of reads[2].versions) assert.ok((await page.innerText("#versions")).includes(message));
  } else {
    assert.ok(!done.events.some(e => ["active", "armed", "consumed", "revoked"].includes(e.type)));
  }
  await shot("06-final-en");
  await page.click("#lang");
  await shot("07-final-tr");
  assert.deepEqual(errors, []);
  console.log("PASS", phase, run, reads.map(e => e.status));
} finally {
  await browser?.close();
  server.kill("SIGTERM");
  lines.close();
}
