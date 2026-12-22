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
const controls = await read("history-failures.json");
const cases = new Map([["operator", operator.probes]]);
for (const { id, active, closed } of controls.cases) {
  cases.set(id, active ? [{ ...active, stage: "active" }, { ...closed, stage: "closed" }] :
    [{ ...closed, stage: "closed" }]);
}
assert.deepEqual([...cases.keys()], ["operator", "declined", "timeout", "task-error", "expired", "owner-lost"]);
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
  assert.equal(await page.locator("a[data-case]").count(), 6);
  assert.equal(await page.locator("form,button#run,button#approve,button#decline").count(), 0);
  const choice = id => page.locator('a[data-case="' + id + '"]');
  const current = () => page.locator('button[aria-current=step]').getAttribute("data-step");
  const button = async () => (await page.innerText("#play")).trim();
  const widthCheck = async label => {
    const width = await page.evaluate(() => document.documentElement.scrollWidth);
    assert.equal(width, page.viewportSize().width, "Page overflows at " + label);
  };
  const final = async id => {
    await page.locator('a[data-case="' + id + '"][aria-current=page]').waitFor();
    assert.equal(await page.locator("a[data-case][aria-current=page]").count(), 1);
    assert.equal(await current(), "check");
    assert.equal(await button(), "Replay");
    const source = (await page.innerText("#source")).toLowerCase();
    assert.match(source, id === "operator" ? /operator/ : /scripted/);
    assert.ok(source.includes(id === "operator" ? "622ad2b8" : "8b17a9e4"), source);
    const rows = await page.locator("#probes tr").evaluateAll(items => items.map(row => [
      row.dataset.stage, ...["status", "hits", "write"].map(field =>
        Number(row.querySelector("td." + field).innerText.match(/\d+/)?.[0])),
    ]));
    const expected = cases.get(id).map(p => [p.stage, p.read.status, p.after - p.before, 403]);
    assert.deepEqual(rows, expected, id);
    if (id === "operator") {
      assert.deepEqual(rows, [
        ["before", 403, 0, 403], ["other", 403, 0, 403], ["during", 200, 1, 403],
        ["repeat", 403, 0, 403], ["after", 403, 0, 403],
      ]);
      const body = (await page.innerText("body")).toLowerCase();
      assert.match(body, /one dashboard/);
      for (const value of ["ct-99e558a36aff", "ct-aaadb6c17a25", "1.17 s"]) assert.ok(body.includes(value), value);
    } else {
      assert.doesNotMatch(await page.innerText("body"), /ct-99e558a36aff|ct-aaadb6c17a25/i);
      assert.deepEqual(rows.at(-1), ["closed", 403, 0, 403]);
      assert.equal(rows.length, ["declined", "timeout"].includes(id) ? 1 : 2);
    }
    await widthCheck(id);
  };
  async function select(id) {
    await choice(id).click();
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
    await widthCheck(id + " trace");
    await page.keyboard.press("Escape");
    await trace.waitFor({ state: "hidden" });
  }
  await final("operator");
  await inspect("operator");
  const titles = new Set();
  for (const id of cases.keys()) {
    if (id !== "operator") {
      await select(id);
      await inspect(id);
    }
    titles.add(await page.innerText("#title"));
  }
  assert.equal(titles.size, 6);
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
    assert.equal(await button(), "Resume");
    assert.equal(await page.locator("#probes .status:not(.pending)").count(), attempts);
    assert.equal(await page.innerText("#stats div:nth-child(3) strong"), String(uses));
    assert.equal(await page.innerText("#grafana p"), reads ? "1 read" : "0 reads");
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
  await page.clock.resume();

  for (const [width, height] of [[1440, 900], [1280, 720], [768, 1024], [390, 844], [320, 667]]) {
    await page.setViewportSize({ width, height });
    for (const id of cases.keys()) {
      await select(id);
      if (shots && ["operator", "expired"].includes(id)) {
        await page.screenshot({ path: join(shots, id + "-" + width + ".png"), fullPage: true });
      }
    }
    if (width === 320) await inspect("owner-lost");
    await page.click("#verify");
    await page.locator("dialog#verification[open] #integrity[data-state=verified]").waitFor();
    assert.ok((await page.innerText("#verification")).includes("python3 -B -m lab.export_single --check"));
    await widthCheck("verification");
    await page.keyboard.press("Escape");
    await page.locator("dialog#verification").waitFor({ state: "hidden" });
  }
  // Alter only the detached page in memory. Each recording must be checked independently.
  for (const id of ["operatorData", "failureData"]) {
    await page.evaluate(id => { document.getElementById(id).textContent += " "; }, id);
    await page.click("#verify");
    await page.locator("dialog#verification[open] #integrity[data-state=failed]").waitFor();
    await page.keyboard.press("Escape");
    await page.evaluate(id => {
      const script = document.getElementById(id);
      script.textContent = script.textContent.slice(0, -1);
    }, id);
  }
  assert.deepEqual(errors, []);
  console.log("PASS · isolated HTML, six recorded cases, playback, selection, probe evidence, integrity and mobile");
} finally {
  await browser?.close();
  await rm(dir, { recursive: true, force: true });
}
