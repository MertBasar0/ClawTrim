// Test a detached copy of the replay. No project assets or running lab are available to this page.
import assert from "node:assert/strict";
import { copyFile, mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const read = async name => JSON.parse(await readFile(new URL("../docs/" + name, import.meta.url), "utf8"));
const operator = await read("single-use.json");
const checks = await readFile(new URL("../docs/single-use-checks.csv", import.meta.url), "utf8");
const decisions = checks.trim().split(/\r?\n/).filter(line => line.startsWith(operator.run + ",operator,single-use,"))
  .map(line => {
    const [,,,stage,,,,tool,gate,http,gets,write] = line.split(",");
    assert.equal(write, "403");
    return [stage, {allow:"Allow", deny:"Deny"}[tool],
      {"":"Not reached", "wrong-uid":"Deny Wrong ID", allow:"Allow", spent:"Deny Grant used"}[gate], gets, http];
  });
assert.deepEqual(decisions.map(row => row[0]), ["before", "other", "during", "repeat", "after"]);
const controls = await read("history-failures.json");
const comparison = await read("scope-comparison.json");
const unused = await read("unused-grants.json");
const operatorUnused = await read("operator-unused.json");
const network = await read("network-audit.json");
assert.equal(operatorUnused.mode, "dashboard");
assert.deepEqual(operatorUnused.cases.map(c => [c.id, c.run, c.request.ttl, c.receipt.reason]), [
  ["operator-exit", "d0d72b64", 90, "agent-exit"],
  ["operator-expired", "3ae0d207", 45, "expired"],
]);
const unspent = new Map();
for (const data of [operatorUnused, unused]) {
  for (const item of data.cases) {
    // The scripted controls share a sandbox, while each operator run has its own.
    const manual = data === operatorUnused;
    const { run, uid, other } = manual ? item : data;
    unspent.set(item.id, { ...item, manual, run, uid, other, model: data.model });
  }
}
const cases = new Map([["operator", operator.probes]]);
for (const [id, item] of unspent) cases.set(id, item.probes);
for (const { id, active, closed } of controls.cases) {
  cases.set(id, active ? [{ ...active, stage: "active" }, { ...closed, stage: "closed" }] :
    [{ ...closed, stage: "closed" }]);
}
assert.deepEqual([...cases.keys()], [
  "operator", "operator-exit", "operator-expired", "unused-exit", "unused-expired",
  "declined", "timeout", "task-error", "expired", "owner-lost",
]);
const shots = process.env.CLAWTRIM_UI_SHOTS;
if (shots) await mkdir(shots, { recursive: true });
const dir = await mkdtemp(join(tmpdir(), "ClawTrim offline "));
const file = join(dir, "Access replay.html");
const url = pathToFileURL(file).href;
let browser;
try {
  await copyFile(new URL("../demo/single.html", import.meta.url), file);
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ offline: true, serviceWorkers: "block" });
  const errors = [];
  context.on("request", request => {
    if (request.method() !== "GET" || request.url().split("#")[0] !== url) errors.push(request.url());
  });
  const page = await context.newPage();
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", msg => { if (msg.type() === "error") errors.push(msg.text()); });
  page.setDefaultTimeout(5000);
  await page.clock.install();
  await page.goto(url);
  await page.evaluate(() => document.fonts.ready);
  assert.equal(await page.getAttribute("html", "lang"), "en");
  const csp = await page.getAttribute('meta[http-equiv="Content-Security-Policy"]', "content");
  assert.match(csp, /connect-src 'none'/);
  assert.match(csp, /script-src 'sha256-/);
  assert.equal(await page.locator("a[data-case]").count(), 13);
  assert.deepEqual(JSON.parse(await page.textContent("#networkData")), network);
  assert.deepEqual(JSON.parse(await page.textContent("#unusedData")), unused);
  assert.deepEqual(JSON.parse(await page.textContent("#operatorUnusedData")), operatorUnused);
  assert.equal(await page.locator("form,button#run,button#approve,button#decline").count(), 0);
  const choice = id => page.locator('a[data-case="' + id + '"]');
  async function openView(id) {
    const menu = page.locator("#recordings");
    if (await menu.isVisible()) {
      assert.equal(await menu.getAttribute("aria-expanded"), "false");
      await menu.click();
      assert.equal(await menu.getAttribute("aria-expanded"), "true");
    }
    await choice(id).click();
    await page.locator('a[data-case="' + id + '"][aria-current=page]').waitFor({state:"attached"});
    assert.equal(await menu.getAttribute("aria-expanded"), "false");
    assert.equal(await page.textContent("#selection"), await choice(id).textContent());
  }
  const current = () => page.locator('button[aria-current=step]').getAttribute("data-step");
  const button = async () => (await page.innerText("#play")).trim();
  const widthCheck = async label => {
    const width = await page.evaluate(() => document.documentElement.scrollWidth);
    assert.equal(width, page.viewportSize().width, "Page overflows at " + label);
  };
  const checkDecisions = async (count = decisions.length) => {
    const rows = await page.locator("#probes tr").evaluateAll(items => items.map(row => [
      row.dataset.stage, ...["native", "gate", "hits", "status"].map(key => row.querySelector("." + key).textContent),
    ]));
    assert.deepEqual(rows, decisions.map((row, i) => i < count ? row : [row[0], "—", "—", "—", "—"]));
    assert.ok((await page.innerText("#footnote")).includes("blocked " + count + "/" + count + " separate create_folder"));
  };
  const firstScreen = async () => {
    assert.equal(await page.evaluate(() => window.scrollY), 0);
    const clipped = await page.locator("#columns th, #probes th, #probes td").evaluateAll(cells => {
      const panel = document.querySelector("#checks").getBoundingClientRect();
      return cells.filter(cell => {
        const box = cell.getBoundingClientRect();
        if (!box.width && cell.classList.contains("uid")) return false;
        return !box.width || !box.height || box.y < 0 || box.bottom > innerHeight ||
          box.left < panel.left || box.right > panel.right || cell.scrollWidth > cell.clientWidth + 1;
      }).map(cell => cell.textContent);
    });
    assert.deepEqual(clipped, [], "Decision cells clipped at " + page.viewportSize().width + ": " + clipped);
  };
  const final = async id => {
    await page.locator('a[data-case="' + id + '"][aria-current=page]').waitFor({state:"attached"});
    assert.equal(await page.locator("#comparison").isVisible(), false);
    assert.equal(await page.locator("#unused").isVisible(), unspent.has(id));
    assert.equal(await page.locator("#checks").isVisible(), true);
    assert.equal(await page.locator("a[data-case][aria-current=page]").count(), 1);
    assert.equal(await current(), "check");
    assert.equal(await button(), "Replay");
    const source = (await page.textContent("#source")).toLowerCase();
    const item = unspent.get(id);
    assert.match(source, id === "operator" || item?.manual ? /operator/ : /scripted/);
    const run = id === "operator" ? "622ad2b8" : item?.run ?? "8b17a9e4";
    assert.ok(source.includes(run), source);
    if (id === "operator") {
      assert.equal(await page.textContent("#checksTitle"), "Permission decisions");
      assert.deepEqual(await page.locator("#columns th[scope=col]").allTextContents(), [
        "Attempt", "Dashboard", "NVIDIA OpenShell", "ClawTrim", "Grafana GETs", "HTTP",
      ]);
      await checkDecisions();
      assert.deepEqual(await page.locator("#flow p").allTextContents(), ["5 attempts","2 blocked","2 blocked","1 read"]);
      assert.deepEqual(await page.locator("#probes td.uid").allTextContents(),
        operator.events.filter(e => e.type === "read").map(e => e.uid));
      const body = (await page.innerText("body")).toLowerCase();
      assert.match(body, /one dashboard/);
      assert.ok(body.includes("1.17 s"));
      if (page.viewportSize().width > 380) {
        for (const value of ["ct-99e558a36aff", "ct-aaadb6c17a25"]) assert.ok(body.includes(value), value);
      }
      await widthCheck(id);
      return;
    }
    const rows = await page.locator("#probes tr").evaluateAll(items => items.map(row => [
      row.dataset.stage, ...["status", "hits", "write"].map(field =>
        Number(row.querySelector("td." + field).innerText.match(/\d+/)?.[0])),
    ]));
    const expected = cases.get(id).map(p => [p.stage, p.read.status, p.after - p.before, 403]);
    assert.deepEqual(rows, expected, id);
    if (item) {
      const { receipt, gate, uid, other } = item;
      if (item.manual) {
        assert.equal(source, "openclaw · operator approval · " + run);
        assert.equal(await page.textContent("#checksTitle"), "Access checks");
        assert.equal(await page.textContent("#closeTime"), (gate.closedMs / 1000).toFixed(4) + " s");
        assert.doesNotMatch(await page.textContent("#footnote"), /scripted/i);
      } else {
        assert.match(source, /openclaw.*scripted approval/);
      }
      assert.equal(await page.textContent("#limit"), item.request.ttl + " s limit");
      assert.equal(await page.locator("#flow").isVisible(), false);
      assert.equal(await page.textContent("#usedCount"), "0 / 1");
      assert.equal(await page.textContent("#grantState"), "No access left");
      assert.match(await page.textContent("#outcome"), /Gate closed · HTTP 403/);
      if (item.manual) {
        assert.equal(await page.textContent("#stats small:first-child"), "At rollback");
        assert.match(await page.textContent("#outcome"), /Findings 3 → 3/);
      }
      assert.deepEqual(await page.locator("#stats strong").allTextContents(), [
        item.manual && receipt.reason === "expired" ? "Waiting" : "Exited",
        "v" + receipt.restored_version, (receipt.rollback_ms / 1000).toFixed(4) + " s", "0 GETs",
      ]);
      assert.equal(await page.textContent("#armTime"), (gate.armedMs / 1000).toFixed(4) + " s");
      assert.equal(await page.textContent("#revokeTime"), (receipt.revoke_at_ms / 1000).toFixed(4) + " s");
      const elapsed = Number(await page.getAttribute("#grantClock rect.elapsed", "width"));
      assert.ok(Math.abs(elapsed - Math.min(1000, 1000 * receipt.revoke_at_ms / gate.deadlineMs)) < 1e-6);
      assert.equal(elapsed < 1000, receipt.reason === "agent-exit");
      assert.deepEqual(rows, [["before", 403, 0, 403], ["other", 403, 0, 403], ["after", 403, 0, 403]]);
      assert.deepEqual(await page.locator("#probes td.uid").allTextContents(), [uid, other, uid]);
      assert.deepEqual(await page.locator("#probes .native").allTextContents(), ["Deny", "Allow", "Deny"]);
      assert.deepEqual(await page.locator("#probes .gate").allTextContents(), ["—", "Wrong ID", "—"]);
      assert.ok(await page.locator("#track").evaluate(el => el.scrollWidth <= el.clientWidth + 1));
    } else {
      assert.doesNotMatch(await page.innerText("body"), /ct-99e558a36aff|ct-aaadb6c17a25/i);
      assert.deepEqual(rows.at(-1), ["closed", 403, 0, 403]);
      assert.equal(rows.length, ["declined", "timeout"].includes(id) ? 1 : 2);
    }
    await widthCheck(id);
  };
  async function select(id) {
    await openView(id);
    await final(id);
    assert.equal(new URL(page.url()).hash, "#" + id);
  }
  async function inspect(id) {
    await page.click("#inspect");
    const trace = page.locator("dialog#trace[open]");
    await trace.waitFor();
    const detail = await trace.textContent();
    assert.match(detail, /UTC/);
    for (const probe of cases.get(id)) assert.ok(detail.includes(probe.hash), id + " policy " + probe.version);
    if (id === "operator") {
      for (const { write } of operator.probes) {
        assert.ok(detail.includes("create_folder" + write.at.slice(11,23) + " · deny · HTTP 403"));
      }
      for (const receipt of operator.gate) assert.ok(detail.includes(receipt.uid + " · " + receipt.result));
    }
    if (unspent.has(id)) {
      const { receipt, probes, gate, agent, uid, other, model, manual, execs } = unspent.get(id);
      if (manual) {
        assert.equal(execs, 8);
        assert.ok(detail.includes(execs + " sandbox commands"));
        assert.match(detail, /diagnos/i);
        assert.ok(detail.includes("+" + agent.readyMs + " ms"));
      }
      for (const value of [uid, other, model, receipt.reason, "wrong-uid",
        "ClawTrim · closed · HTTP 403", "+" + gate.closedMs + " ms", "+" + agent.exitMs + " ms",
        probes[0].before + " → " + probes.at(-1).after]) {
        assert.ok(detail.includes(value), id + " missing " + value);
      }
      assert.ok(await trace.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
    }
    await widthCheck(id + " trace");
    await page.keyboard.press("Escape");
    await trace.waitFor({ state: "hidden" });
  }
  async function auditNetwork(i, inspectTrace = false) {
    const run = network.runs[i];
    await page.locator('a[data-case="network"][aria-current=page]').waitFor({state:"attached"});
    assert.equal(await page.textContent("#source"), "OpenClaw · Scripted approval · " + run.run.slice(-8));
    assert.equal(await page.locator("#runChoice [aria-pressed=true]").textContent(), "Run " + (i+1));
    assert.equal(await page.locator("#networkPanel").isVisible(), true);
    assert.equal(await page.locator("#networkNotes").isVisible(), true);
    for (const id of ["flow","checks","comparison","comparisonNotes","unused","networkJump"]) {
      assert.equal(await page.locator("#"+id).isVisible(), false, id);
    }
    assert.equal(await current(), "check");
    assert.equal(await button(), "Replay");
    assert.equal(await page.textContent("#directTotal"), "4/4");
    assert.equal(await page.textContent("#relayTotal"), "1");
    assert.match(await page.textContent("#story"), /8\/8 direct connections across both runs/);
    assert.match(await page.textContent("#footnote"), /test harness.*sandbox.*OpenClaw/);
    const seconds = n => (n / 1000).toFixed(3).replace("-", "−") + " s";
    const rows = async id => page.locator("#"+id+" .network-row").evaluateAll(nodes => nodes.map(row =>
      [row.dataset.stage, row.querySelector("small").textContent, row.querySelector(".http").textContent]));
    assert.deepEqual(await rows("routeRows"), run.routes.map(r =>
      [r.stage, "Policy v" + r.version + " · " + seconds(r.atMs), "Blocked"]));
    assert.deepEqual(await rows("turnRows"), run.turns.map(t =>
      [t.stage, {openshell:"OpenShell", clawtrim:"ClawTrim", grafana:"Grafana"}[t.layer] + " · " + seconds(t.atMs),
       "HTTP " + t.http]));
    assert.deepEqual(await page.locator("#turnRows code").allTextContents(), run.turns.map(t => t.target));
    assert.deepEqual(await page.locator("#networkTimes code").allTextContents(),
      [run.routes[1].atMs, run.spentMs, run.routes[2].atMs, run.revokingMs].map(seconds));
    assert.equal(await page.textContent("#networkFinding strong"), i === 0 ? "11.74 s" : "12.70 s");
    assert.match(await page.textContent("#networkFinding"), /Host checks 8\/8/);
    assert.deepEqual(await page.locator(".network-row, #networkTimes, #track, #networkPanel, #networkNotes")
      .evaluateAll(nodes => nodes.filter(n => n.scrollWidth > n.clientWidth+1).map(n => n.id || n.className)), []);
    await widthCheck("network run " + i);
    if (inspectTrace) {
      await page.click("#networkTrace");
      const trace = page.locator("dialog#trace[open]");
      await trace.waitFor();
      const detail = await trace.textContent();
      for (const value of [run.run,run.startedUtc,network.model,network.openshell,"wrong-uid","list_dashboard_versions",
        ...run.routes.flatMap(r => [r.hash,r.utc,r.reason])]) assert.ok(detail.includes(value), value);
      assert.equal(detail.split("HTTP responseNone").length - 1,4);
      assert.ok(await trace.evaluate(d => d.scrollWidth <= d.clientWidth + 1));
      await page.keyboard.press("Escape");
      await trace.waitFor({state:"hidden"});
    }
  }
  async function compare(id, runIndex, inspectTrace = false) {
    const run = comparison.runs[runIndex], paired = id === "concurrent";
    await page.locator('a[data-case="' + id + '"][aria-current=page]').waitFor({state:"attached"});
    assert.equal(await page.locator("#checks").isVisible(), false);
    assert.equal(await page.locator("#flow").isVisible(), false);
    assert.equal(await page.locator("#unused").isVisible(), false);
    assert.equal(await page.locator("#comparison").isVisible(), true);
    assert.equal(await page.locator("#runChoice [aria-pressed=true]").textContent(), "Run " + (runIndex+1));
    assert.equal(await page.textContent("#source"), "Scripted MCP · " + run.run);
    assert.equal(await current(), paired ? "results" : "repeat");
    assert.equal(await button(), "Replay");
    const limit = Math.ceil(Math.max(...[run.native,run.scoped].flatMap(a => a.pair.calls.map(c => c.endNs))) / 2e6)*2e6;
    for (const [name,arm] of [["native",run.native],["scoped",run.scoped]]) {
      const panel = page.locator("#" + name + "Arm");
      const probes = paired ? [arm.pair] : [arm.other,arm.first,arm.repeat];
      const first = probes[0].before, last = probes.at(-1).after;
      assert.deepEqual(await panel.locator(".http").allTextContents(),
        probes.flatMap(p => p.calls.map(c => "HTTP " + c.status)));
      assert.equal(await panel.locator(".counter code").textContent(), first+" → "+last);
      assert.equal(await panel.locator(".counter strong").textContent(), name === "scoped" ? "1 GET" : paired ? "2 GETs" : "3 GETs");
      if (paired) {
        const calls = arm.pair.calls;
        const start = Math.max(...calls.map(c => c.startNs)), end = Math.min(...calls.map(c => c.endNs));
        assert.ok(end > start);
        assert.equal(await panel.locator(".axis strong").textContent(), ((end-start)/1e6).toFixed(3)+" ms overlap");
        const bars = await panel.locator(".timeline rect:not(.gridmark)").evaluateAll(nodes =>
          nodes.map(n => [n.getAttribute("class"), Number(n.getAttribute("x")), Number(n.getAttribute("width"))]));
        assert.deepEqual(bars, [["common", start*1000/limit, (end-start)*1000/limit],
          ...calls.map(c => [c.status === 200 ? "forwarded" : "refused", c.startNs*1000/limit, (c.endNs-c.startNs)*1000/limit])]);
        const clear = await panel.evaluate(el => {
          const bars = el.querySelectorAll("rect.forwarded,rect.refused");
          return [...el.querySelectorAll(".clients b")].every((b,i) =>
            bars[i].getBoundingClientRect().bottom <= b.getBoundingClientRect().top);
        });
        assert.ok(clear, "Chart labels overlap measured bars at " + page.viewportSize().width);
      } else {
        assert.deepEqual(await panel.locator(".call code").allTextContents(), ["B","A","A"]);
        if (name === "scoped") assert.deepEqual(await panel.locator(".call small").allTextContents(),
          ["Wrong ID","Forwarded","Use spent"]);
      }
    }
    assert.ok(await page.locator("#track").evaluate(el => el.scrollWidth <= el.clientWidth+1));
    await widthCheck(id);
    if (inspectTrace) {
      await page.click("#compareTrace");
      const trace = page.locator("dialog#trace[open]");
      const detail = await trace.textContent();
      for (const value of [run.A,run.B,run.run,"UTC","create_folder","list_dashboard_versions"]) assert.ok(detail.includes(value));
      for (const arm of [run.native,run.scoped]) {
        for (const probe of Object.values(arm)) assert.ok(detail.includes(probe.hash));
        if (paired) assert.ok(detail.includes((arm.pair.overlapNs/1e6).toFixed(6)+" ms"));
      }
      assert.ok(await trace.evaluate(d => d.scrollWidth <= d.clientWidth + 1));
      await page.keyboard.press("Escape");
      await trace.waitFor({state:"hidden"});
    }
  }
  await final("operator");
  await firstScreen();
  await inspect("operator");
  const titles = new Set();
  for (const id of cases.keys()) {
    if (id !== "operator") {
      await select(id);
      await inspect(id);
    }
    titles.add(await page.innerText("#title"));
  }
  assert.equal(titles.size, cases.size);
  await page.goBack();
  await final("expired");
  await page.goForward();
  await page.reload();
  await final("owner-lost");
  await choice("operator").press("Enter");
  await final("operator");

  // Drive the replay with virtual time, including a paused interval longer than the entire replay.
  await page.clock.pauseAt(new Date(Date.now() + 2000));
  await page.click("#play");
  assert.equal(await button(), "Pause");
  await page.clock.runFor(600);
  await page.click("#play");
  assert.equal(await button(), "Resume");
  const paused = await current();
  await page.clock.fastForward(35000);
  assert.equal(await current(), paused);
  assert.equal(await button(), "Resume");
  await page.click("#play");
  assert.equal(await button(), "Pause");
  for (const [step, attempts, uses, reads] of [
    ["request", 1, 0, 0], ["approval", 1, 1, 0], ["other", 2, 1, 0],
    ["read", 3, 0, 1], ["repeat", 4, 0, 1], ["revoke", 4, 0, 1],
  ]) {
    await page.click('button[data-step="' + step + '"]');
    assert.equal(await current(), step);
    if (step === "request") assert.match(await page.innerText("#story"), /ClawTrim prepared a request/);
    assert.equal(await button(), "Resume");
    assert.equal(await page.locator("#probes .status:not(.pending)").count(), attempts);
    await checkDecisions(attempts);
    assert.equal(await page.innerText("#stats div:nth-child(3) strong"), String(uses));
    assert.equal(await page.innerText("#grafana p"), reads ? "1 read" : "0 reads");
    if (["other","read","repeat"].includes(step)) {
      const at = operator.gate[attempts - 2].atMs;
      const limit = operator.events.find(e => e.type === "request").ttl;
      assert.equal(await page.innerText("#stats div:nth-child(2) strong"), (limit - at / 1000).toFixed(1) + " s");
    }
  }
  await page.click("#restart");
  assert.equal(await current(), "request");
  assert.equal(await button(), "Pause");
  await page.clock.runFor(31000);
  await final("operator");
  await page.click("#play");
  await select("expired");
  await page.clock.fastForward(35000);
  await final("expired");
  await page.click("#play");
  assert.equal(await button(), "Pause");
  await page.clock.runFor(31000);
  await final("expired");
  for (const [id, item] of unspent) {
    await page.goto(url + "#" + id);
    await page.reload();
    await final(id);
    const exits = item.receipt.reason === "agent-exit";
    const stages = [["approval", 1], ["other", 2]];
    if (item.manual) stages.push(["wait", 2]);
    stages.push(["trigger", 2], ["revoke", 2]);
    assert.deepEqual(await page.locator("#track button").evaluateAll(nodes => nodes.map(n => n.dataset.step)),
      ["request", ...stages.map(([key]) => key), "check"]);
    await page.click("#play");
    assert.equal(await current(), "request");
    assert.equal(await page.textContent("#grantState"), "No access yet");
    assert.equal(await page.locator("#stats strong").first().textContent(), "—");
    if (item.manual) assert.equal(await page.textContent("#closeTime"), "—");
    for (const [step, probes] of stages) {
      await page.click('button[data-step="' + step + '"]');
      assert.equal(await current(), step);
      assert.equal(await button(), "Resume");
      assert.equal(await page.locator("#probes .status:not(.pending)").count(), probes);
      assert.equal(await page.textContent("#usedCount"), "0 / " + item.request.uses);
      const active = step !== "trigger" && step !== "revoke";
      assert.equal(await page.textContent("#grantState"), active ? "1 read available" :
        step === "trigger" ? "Revoking" : "No access left");
      const running = item.manual && (step === "approval" || step === "other");
      const agentState = running ? "Running" : !active && exits ? "Exited" : "Waiting";
      assert.equal(await page.locator("#stats strong").first().textContent(), agentState);
      if (item.manual) {
        assert.equal(await page.textContent("#closeTime"), active ? "—" : (item.gate.closedMs / 1000).toFixed(4) + " s");
        assert.doesNotMatch(await page.textContent("#story"), /scripted/i);
        assert.doesNotMatch(await page.textContent("#outcome"), /Gate closed · HTTP 403/);
        if (step === "wait") {
          const elapsed = Number(await page.getAttribute("#grantClock rect.elapsed", "width"));
          assert.ok(Math.abs(elapsed - 1000 * item.agent.readyMs / item.gate.deadlineMs) < 1e-6);
        }
      }
    }
    await page.click("#restart");
    await page.clock.runFor(31000);
    await final(id);
    await page.click("#switchUnused");
    await final((item.manual ? "operator-" : "unused-") + (exits ? "expired" : "exit"));
  }
  await select("operator");
  await page.click("#networkJump");
  await auditNetwork(0, true);
  for (const i of [0,1]) {
    await page.locator("#runChoice button").nth(i).click();
    await auditNetwork(i,true);
    await page.click("#play");
    for (const [key, probes, calls, gets] of [
      ["before",1,1,0],["armed",2,1,0],["other",2,2,0],["read",2,3,1],
      ["spent",3,3,1],["repeat",3,4,1],["check",4,5,1],
    ]) {
      assert.equal(await current(), key);
      assert.equal(await page.textContent("#directTotal"), probes + "/" + probes);
      assert.equal(await page.textContent("#relayTotal"), String(gets));
      assert.equal(await page.locator("#turnRows .network-row:not(.pending)").count(), calls);
      assert.equal(await page.locator("#routeRows .network-row:not(.pending)").count(), probes);
      if (key === "spent") {
        assert.match(await page.textContent("#story"), /same temporary policy/);
        await page.click("#play");
        await page.clock.fastForward(10000);
        assert.equal(await current(), key);
        await page.click("#play");
      }
      if (key !== "check") await page.clock.runFor(2600);
    }
    await page.click('button[data-step="armed"]');
    assert.equal(await page.textContent("#relayTotal"), "0");
    await page.click('button[data-step="spent"]');
    assert.equal(await page.textContent("#relayTotal"), "1");
    await page.click("#restart");
  }
  await choice("compare").press("Enter");
  await page.clock.fastForward(30000);
  assert.equal(await page.locator("#networkNotes").isVisible(),false);
  await compare("compare",0,true);
  await page.click("#play");
  assert.equal(await current(), "other");
  assert.equal(await page.textContent("#scopedArm .counter strong"),"0 GETs");
  await page.clock.runFor(2800);
  assert.equal(await current(),"first");
  assert.equal(await page.textContent("#nativeArm .counter strong"),"2 GETs");
  await page.click("#switchView");
  await page.clock.fastForward(30000);
  await compare("concurrent",0,true);
  await page.click("#play");
  assert.equal(await current(),"sent");
  assert.equal(await page.locator(".timeline .common").count(),0);
  await page.clock.runFor(2800);
  assert.equal(await current(),"overlap");
  assert.equal(await page.locator(".timeline .common").count(),2);
  await page.click("#play");
  await page.clock.fastForward(12000);
  assert.equal(await current(),"overlap");
  await page.click("#play");
  await page.clock.runFor(3000);
  await compare("concurrent",0);
  await page.click("#runChoice button:last-child");
  await compare("concurrent",1,true);
  await page.click("#switchView");
  await compare("compare",1);
  await page.goBack();
  await compare("concurrent",1);
  await page.reload();
  await compare("concurrent",0);
  await page.click("#play");
  await select("operator");
  await page.clock.fastForward(30000);
  await final("operator");
  await page.clock.resume();

  for (const [width, height] of [[1440, 900], [1280, 720], [768, 1024], [390, 844], [320, 568]]) {
    await page.setViewportSize({ width, height });
    for (const id of cases.keys()) {
      await select(id);
      if (id === "operator") await firstScreen();
      if (shots && (unspent.has(id) || ["operator", "expired"].includes(id))) {
        await page.screenshot({ path: join(shots, id + "-" + width + ".png"), fullPage: true });
      }
      if (width === 320 && unspent.has(id)) await inspect(id);
    }
    if (width === 320) await inspect("owner-lost");
    for (const id of ["compare","concurrent"]) {
      await openView(id);
      for (const k of [0,1]) {
        await page.locator("#runChoice button").nth(k).click();
        await compare(id,k,width === 320);
        if (shots) {
          await page.evaluate(() => window.scrollTo(0,0));
          await page.screenshot({ path: join(shots,id+"-run"+(k+1)+"-"+width+".png"), fullPage:true });
        }
      }
    }
    await openView("network");
    for (const k of [0,1]) {
      await page.locator("#runChoice button").nth(k).click();
      await auditNetwork(k,width === 320);
      if (shots) {
        await page.evaluate(() => window.scrollTo(0,0));
        await page.screenshot({ path:join(shots, "network-run"+(k+1)+"-"+width+".png"), fullPage:true });
      }
    }
    await page.click("#verify");
    await page.locator("dialog#verification[open] #integrity[data-state=verified]").waitFor();
    assert.match(await page.innerText("#integrity"), /All 6 digests match.*9 recorded runs/);
    assert.ok((await page.innerText("#verification")).includes("python3 -B -m lab.export_single --check"));
    await widthCheck("verification");
    await page.keyboard.press("Escape");
    await page.locator("dialog#verification").waitFor({ state: "hidden" });
  }
  // Predict, inspect the actual instant in the source recording, and come back.
  const game = page.locator("#gameBoard");
  const answer = key => page.locator('[data-answer="' + key + '"]');
  const round = key => page.locator('[data-case-id="' + key + '"]');
  async function proof(n, view, key) {
    const a = page.locator("#proofLinks a").nth(n);
    assert.equal(await a.getAttribute("href"), "#" + view);
    await a.click();
    await page.locator("#player").waitFor();
    assert.equal(await current(), key);
    await widthCheck(view);
  }
  async function resume() {
    await page.click("#challengeJump");
    await game.waitFor();
    assert.equal(await page.locator("#reveal").isVisible(),true);
    assert.equal(await page.locator("#predictions button:disabled").count(),3);
  }
  await page.click("#play");
  await page.locator("#challengeJump").press("Enter");
  await game.waitFor();
  assert.equal(await page.locator("#player").isVisible(),false);
  assert.equal(await page.locator("#rounds button").count(),4);
  assert.equal(await page.textContent("#seconds"), "53.7");
  assert.match(await page.textContent("#caseSource"),new RegExp(operator.run));
  await answer("openshell").press("Enter");
  assert.equal(await page.textContent("#score"),"0 correct · 1/4 played");
  assert.match(await page.textContent("#result"),/Missed.*ClawTrim/);
  await proof(0,"operator/repeat","repeat");
  assert.equal(await page.innerText("#stats div:nth-child(2) strong"),"53.7 s");
  await resume();
  await round("other").click();
  await answer("keep").click();
  assert.match(await page.textContent("#explanation"),/HTTP 200/);
  await proof(0,"operator/other","other");
  assert.equal(await page.innerText("#stats div:nth-child(3) strong"),"1");
  await resume();
  await proof(1,"operator/read","read");
  assert.equal(await page.innerText("#grafana p"),"1 read");
  await resume();
  await page.click("#advance");
  await answer("tcp").click();
  assert.match(await page.textContent("#facts"),/8\/8 TCP.*16 successful.*0 direct/);
  for (const [i,run] of network.runs.entries()) {
    const spent = run.routes.find(r => r.stage === "spent");
    assert.ok((await page.textContent("#explanation")).includes(((run.revokingMs - spent.atMs)/1000).toFixed(2)));
    await proof(i,"network/spent/"+(i+1),"spent");
    assert.ok((await page.textContent("#source")).includes(run.run.slice(-8)));
    if (i === 0) {
      await page.click("#runChoice button:last-child");
      await page.waitForURL("**#network/spent/2");
      assert.equal(await current(),"spent");
    }
    await resume();
  }
  await round("expiry").click();
  assert.match(await page.textContent("#caseSource"),/Operator approval.*3ae0d207/);
  await answer("restore").click();
  assert.equal(await page.textContent("#score"),"Final score · 3/4");
  assert.match(await page.textContent("#facts"),/Tool · HTTP 403.*Relay · HTTP 403/);
  await proof(0,"operator-expired/trigger","trigger");
  assert.equal(await page.textContent("#usedCount"),"0 / 1");
  await resume();
  await proof(1,"operator-expired/check","check");
  await page.goBack();
  await game.waitFor();
  assert.equal(await page.textContent("#score"),"Final score · 3/4");
  await round("retry").click();
  assert.equal(await answer("clawtrim").isDisabled(),true);
  await page.click("#advance");
  assert.equal(await page.textContent("#score"),"0 correct · 0/4 played");
  for (const [width,height] of [[1440,900],[1280,720],[768,1024],[390,844],[320,568]]) {
    await page.setViewportSize({width,height});
    await page.reload();
    await game.waitFor();
    for (const key of ["clawtrim","keep","tcp","restore"]) {
      assert.equal(await page.locator("#reveal").isVisible(),false);
      if (key === "clawtrim") {
        const bottom = await page.locator("#predictions").evaluate(el => el.lastElementChild.getBoundingClientRect().bottom);
        assert.ok(bottom <= height, "Opening answers below the fold at " + width);
      }
      await answer(key).click();
      assert.match(await page.textContent("#result"),/^Correct/);
      await widthCheck("challenge " + key);
      const overflow = await game.locator("button, #facts, #caseSource, #proofLinks").evaluateAll(
        items => items.filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.textContent));
      assert.deepEqual(overflow,[]);
      if (key !== "restore") await page.click("#advance");
    }
    assert.equal(await page.textContent("#score"),"Final score · 4/4");
  }
  await openView("operator");
  await final("operator");
  // Alter only the detached page in memory. Each recording must be checked independently.
  for (const id of ["operatorData", "failureData", "comparisonData", "unusedData", "operatorUnusedData", "networkData"]) {
    await page.evaluate(id => { document.getElementById(id).textContent += " "; }, id);
    await page.click("#verify");
    await page.locator("dialog#verification[open] #integrity[data-state=failed]").waitFor();
    await page.keyboard.press("Escape");
    if (id === "networkData") {
      await page.click("#challengeJump");
      await page.locator("#gameStatus").filter({hasText:"Evidence mismatch"}).waitFor();
      assert.equal(await game.isVisible(),false);
      await openView("operator");
    }
    await page.evaluate(id => {
      const script = document.getElementById(id);
      script.textContent = script.textContent.slice(0, -1);
    }, id);
  }
  assert.deepEqual(errors, []);
  console.log("PASS · isolated HTML, four predictions and evidence jumps, first-screen decisions vs CSV, thirteen replay views, two network audits, both comparisons, overlap geometry, operator and scripted unused grants, playback, evidence, integrity and mobile");
} finally {
  await browser?.close();
  await rm(dir, { recursive: true, force: true });
}
