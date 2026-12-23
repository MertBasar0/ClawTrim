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
assert.ok(process.argv.length === 3 && ["--approve", "--decline", "--exit", "--expiry"].includes(mode),
  "Choose --approve, --decline, --exit or --expiry for a real lab run");
const scenario = mode === "--exit" || mode === "--expiry" ? mode.slice(2) : "normal";
const unused = scenario !== "normal";
const approve = mode !== "--decline";
const ttl = scenario === "expiry" ? 45 : 90;
const reason = scenario === "expiry" ? "expired" : "agent-exit";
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
  async function post(action, button = action) {
    const [response] = await Promise.all([page.waitForResponse(api + action), page.click("#" + button)]);
    assert.equal(response.request().method(), "POST");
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
      if (state.phase !== "failed" && test(state)) return state;
      if (state.phase !== "running") {
        await shot("failed");
        throw new Error([label, state.phase, state.error, state.events[0]?.run,
          ...state.events.map(e => e.stage || e.type)].join(" "));
      }
      await page.waitForTimeout(300);
    }
    throw new Error("Timed out waiting for " + label);
  }

  await page.goto(origin);
  await page.click('a[href="/single"]');
  await page.waitForSelector("#connection[data-online=true]");
  if (await page.getAttribute("html", "lang") !== "en") await page.click("#lang");
  await page.selectOption("#scenario", scenario);
  await post(unused ? "run-" + scenario : "run", "run");
  const request = await wait(s => s.phase === "running" && s.pending, "scoped request");
  const { run, uid, other } = request.events[0];
  console.log("Run", run, uid, other);
  assert.equal(request.events[0].mode, "dashboard-test");
  assert.equal(request.events[0].scenario ?? "normal", scenario);
  assert.match(uid, /^ct-[a-f0-9]{12}$/);
  assert.match(other, /^ct-[a-f0-9]{12}$/);
  assert.notEqual(uid, other);
  const grant = request.events.at(-1);
  assert.deepEqual([grant.type, grant.uid, grant.uses, grant.ttl], ["request", uid, 1, ttl]);
  assert.equal(request.events.at(-2).status, 403);
  // Keep the request token out of diagnostics even if the channel is malformed.
  assert.ok(!/APPROVE |"challenge"/.test(JSON.stringify(request)));
  await page.waitForSelector("#approve:enabled");
  assert.ok(await page.isDisabled("#scenario"));
  assert.equal(await page.inputValue("#scenario"), scenario);
  assert.equal(await page.innerText("#uid"), uid);
  assert.ok(!(await page.innerText("body")).includes(request.pending));
  const author = await page.innerText('[data-tr="permission"]');
  if (unused) {
    assert.equal(author, "Access request · prepared by ClawTrim");
    assert.ok(!("reason" in grant) && await page.isHidden("#requestNote"));
  } else {
    assert.equal(author, "Access request · written by OpenClaw");
    assert.ok(typeof grant.reason === "string" && /^[ -~]{20,240}$/.test(grant.reason) && grant.reason.trim() === grant.reason);
    assert.ok(await page.isVisible("#requestNote"));
    assert.equal(await page.textContent("#requestReason"), grant.reason);
    assert.equal(await page.innerText("#reasonNotice"), "Agent's reason. Not verified.");
    assert.equal(await page.locator("#requestReason *").count(), 0);
    await page.evaluate(() => document.fonts.ready);
    // Keep the sandbox name, session and run footer out of this detail view.
    await page.locator(".triptych").screenshot({ path: join(output, "01-agent-request.png") });
  }
  await shot("01-request");
  await post(approve ? "approve" : "decline");
  const decided = await wait(s => s.events.some(e => e.type === "decision"), "host decision");
  assert.ok(decided.pending === null);
  const replay = await page.request.post(api + (approve ? "approve" : "decline"), {
    headers: { Origin: origin, "X-ClawTrim": "1", "X-ClawTrim-Request": request.pending, "Content-Length": "0" },
  }).catch(() => { throw new Error("Could not check rejection of the previous approval token"); });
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
    assert.equal(await page.inputValue("#scenario"), scenario);
    assert.ok(await page.isDisabled("#scenario"));
    // The next request can consume the grant while the page reloads.
    assert.equal(await page.innerText('[data-stage="other"] .remaining'), "1");
    await shot("03-other");
    if (unused) {
      await wait(s => s.events.some(e => e.type === "waiting"), "OpenClaw wait command");
      await shot("04-waiting");
    } else {
      await wait(s => s.events.some(e => e.stage === "during"), "one history read");
      await page.waitForSelector('[data-stage="during"] .status:has-text("200")');
      assert.equal(await page.innerText("#remaining"), "0");
      await shot("04-spent");
    }
    const restored = await wait(s => s.events.some(e => e.type === "revoked"), "revocation");
    const revoked = restored.events.find(e => e.type === "revoked");
    assert.equal(revoked.reason, unused ? reason : "completed");
    assert.equal(revoked.hash, request.events[0].hash);
    assert.ok(revoked.rollbackMs >= 0);
    if (unused) {
      assert.equal(revoked.uid, uid);
      assert.equal(revoked.spent, false);
      assert.ok(revoked.closedMs >= revoked.revokeAtMs && revoked.revokeAtMs > 0);
    }
    await page.waitForFunction(hash => document.querySelector("#policy").title === hash, revoked.hash);
    assert.equal(await page.innerText("#remaining"), "0");
    await shot("05-revoked");
  }
  const phase = unused ? "unused" : approve ? "verified" : "declined";
  const done = await wait(s => s.phase === phase, "audited close");
  assert.equal(done.events[0].run, run);
  if (!unused) assert.equal(done.events.find(e => e.type === "request").reason, grant.reason);
  assert.equal(done.events[0].mode, "dashboard-test");
  assert.equal(done.events.at(-1).verified, true);
  const reads = done.events.filter(e => e.type === "read");
  const expected = [["before", uid, "openshell", "policy_denied", 0, 403, 0, 403]];
  if (approve) expected.push(["other", other, "clawtrim", "wrong-uid", 1, 403, 0, 403]);
  if (mode === "--approve") expected.push(
    ["during", uid, "grafana", "allow", 0, 200, 1, 403],
    ["repeat", uid, "clawtrim", "spent", 0, 403, 0, 403],
  );
  expected.push(["after", uid, "openshell", "policy_denied", 0, 403, 0, 403]);
  assert.deepEqual(reads.map(e => [e.stage, e.uid, e.layer, e.reason, e.remaining, e.status, e.hits, e.write]), expected);
  assert.equal(reads[0].hash, reads.at(-1).hash);
  assert.deepEqual(done.events.filter(e => e.type === "diagnosis").map(e => e.findings), [3, 3]);
  await page.waitForSelector('#badge[data-state="' + phase + '"]');
  if (approve) assert.match(await page.innerText("#requestState"), /Test approval/);
  if (unused) {
    assert.deepEqual(done.events.map(e => e.type === "read" ? e.stage : e.type), [
      "setup", "diagnosis", "before", "request", "decision", "active", "armed", "other", "waiting",
      "revoking", "revoked", "unused", "after", "diagnosis", "closed",
    ]);
    const event = type => done.events.find(e => e.type === type);
    const proof = event("unused");
    assert.equal(event("revoking").reason, reason);
    for (const key of ["uid", "spent", "revokeAtMs", "closedMs"]) {
      assert.equal(event("revoked")[key], proof[key]);
    }
    assert.deepEqual([proof.uid, proof.reason, proof.spent, proof.remaining, proof.hits, proof.status, proof.layer],
      [uid, reason, false, 0, 0, 403, "clawtrim"]);
    assert.ok(proof.revokeAtMs > 0 && proof.closedMs >= proof.revokeAtMs);
    assert.equal(proof.revokeAtMs >= ttl * 1000, scenario === "expiry");
    // Each public timestamp is rounded independently to 0.1 ms.
    assert.ok(proof.closedMs <= proof.revokeAtMs + event("revoked").rollbackMs + 0.11);
    assert.ok(!reads.some(e => "versions" in e));
    assert.equal(await page.locator("#versions .revision").count(), 0);
    assert.match(await page.innerText("#versions [data-proof=usage]"), /0\s*\/\s*1/);
    for (const layer of ["gate", "native"]) {
      assert.match(await page.innerText("#versions [data-proof=" + layer + "]"), /403/);
    }
    assert.match(await page.innerText("#result"), /0 GET/);
    assert.match(await page.innerText("#revokeState"), /Revoked unused/);
    assert.match(await page.innerText("#leaseNote"), /Policy restored/);
    assert.match(await page.innerText("#info"), scenario === "expiry" ? /grant expired/i : /OpenClaw exited/i);
    for (const stage of ["during", "repeat"]) {
      assert.equal(await page.getAttribute('[data-stage="' + stage + '"]', "data-state"), "skipped");
    }
    assert.equal(await page.innerText("#remaining"), "0");
    assert.equal(await page.innerText("#timer"), "00:00");
    console.log("Unused", reason, "revoke", proof.revokeAtMs, "close", proof.closedMs,
      "restore", event("revoked").rollbackMs, "ms");
  } else if (approve) {
    const sequence = done.events.filter(e => e.type === "read" || e.type === "consumed");
    assert.deepEqual(sequence.map(e => e.stage || e.type), ["before", "other", "consumed", "during", "repeat", "after"]);
    assert.equal(sequence[2].uid, uid);
    assert.equal(sequence[2].remaining, 0);
    for (const { message } of reads[2].versions) assert.ok((await page.innerText("#versions")).includes(message));
  } else {
    assert.ok(!done.events.some(e => ["active", "armed", "consumed", "revoked"].includes(e.type)));
  }
  await shot("06-final-en");
  await page.click("#lang");
  await shot("07-final-tr");
  if (unused) {
    // Only accelerate playback after all real agent activity and final verification.
    await page.clock.install();
    await page.reload();
    await page.waitForSelector('#badge[data-state="unused"]');
    const actions = [];
    page.on("request", req => { if (req.method() === "POST") actions.push(req.url()); });
    await page.click("#replay");
    await page.waitForSelector('#badge[data-state="recorded"]');
    await page.clock.runFor(60000);
    await page.waitForSelector('#badge[data-state="unused"]');
    assert.deepEqual(actions, []);
    assert.equal(await page.innerText("#remaining"), "0");
    assert.match(await page.innerText("#versions [data-proof=gate]"), /403/);
    assert.match(await page.innerText("#versions [data-proof=native]"), /403/);
  }
  assert.deepEqual(errors, []);
  console.log("PASS", phase, run, reads.map(e => e.status));
} finally {
  await browser?.close();
  server.kill("SIGTERM");
  lines.close();
}
