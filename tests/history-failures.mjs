// The standalone player must show the recorded control results without a live lab.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const source = new URL("../demo/history.html", import.meta.url);
const recorded = JSON.parse(await readFile(new URL("../docs/history-failures.json", import.meta.url), "utf8"));

// Run 8b17a9e4. Keep expectations independent of the UI's embedded data.
// Times are seconds to rollback start and seconds from there to confirmation.
const controls = {
  declined: { closed: 16 },
  timeout: { closed: 16 },
  "task-error": { active: 17, closed: 18, start: "2.305", restore: "1.165" },
  expired: { active: 19, closed: 20, start: "8.003", restore: "1.164" },
  "owner-lost": { active: 21, closed: 22, start: "2.336", restore: "1.173" },
};

const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ offline: true, serviceWorkers: "block" });
  page.setDefaultTimeout(4000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", item => { if (item.type() === "error") errors.push(item.text()); });
  page.on("request", request => {
    if (request.method() !== "GET" || request.url().split("#")[0] !== source.href) {
      errors.push(request.url());
    }
  });

  const approval = page.locator("#panel");
  const failures = page.locator("#failures");
  const choice = id => failures.locator('[data-case="' + id + '"]');
  async function check(id) {
    const { active, closed, start, restore } = controls[id];
    await failures.locator('[data-case="' + id + '"][aria-current="true"]').waitFor();
    assert.equal(await failures.locator('[data-case][aria-current="true"]').count(), 1);
    assert.ok(await approval.isHidden());
    const visible = await failures.innerText();
    assert.match(visible, /8b17a9e4/);
    assert.doesNotMatch(visible, /5b2db206/);
    if (await page.getAttribute("html", "lang") === "en") assert.match(visible, /script/i);
    const proof = await failures.locator("#failureProof").innerText();
    assert.match(proof, /\b403\b/);
    assert.match(proof, /af1464/i);
    assert.ok(proof.includes("v" + closed), id);
    const cells = row => failures.locator("#probeBody tr").nth(row).locator("td").allInnerTexts();
    assert.deepEqual(await cells(2), active ? ["1", "0"] : ["0"]);
    for (const text of await cells(3)) assert.match(text, /403/);
    if (active) {
      assert.match(proof, /\b200\b/);
      assert.match(proof, /525140/);
      assert.ok(proof.includes("v" + active), id);
      for (const time of [start, restore]) {
        assert.ok(proof.replaceAll(",", ".").includes(time), id + " missing " + time);
      }
    } else {
      assert.doesNotMatch(proof, /\b200\b|525140/);
    }
    const width = page.viewportSize().width;
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, id);
  }

  await page.goto(source.href);
  await page.evaluate(() => document.fonts.ready);
  assert.ok(await approval.isVisible());
  assert.ok(await failures.isHidden());
  assert.equal(await page.locator("#approve,#decline,#run").count(), 0);
  await page.click("#showFailures");
  await check("declined");
  assert.equal(new URL(page.url()).hash, "#failures");
  assert.equal(await failures.locator("[data-case]").count(), 5);
  await choice("timeout").press("Enter");
  await check("timeout");
  await choice("expired").click();
  await check("expired");
  await page.goBack();
  await check("timeout");
  await page.goForward();
  await check("expired");
  await page.reload();
  await check("expired");
  await page.click("#traceTitle");
  for (const item of recorded.cases) {
    await choice(item.id).click();
    await check(item.id);
    const trace = await page.innerText("#caseTrace");
    for (const probe of [item.active, item.closed].filter(Boolean)) {
      assert.ok(trace.includes(probe.hash));
      assert.ok(trace.includes(probe.loaded.slice(11, 23)));
      assert.ok(trace.includes(probe.before + " → " + probe.after));
      for (const call of [probe.read, probe.write]) {
        assert.ok(trace.includes(call.tool));
        assert.ok(trace.includes(call.at.slice(11, 23) + " · " + call.decision + " · HTTP " + call.status));
      }
    }
  }
  await page.click("#traceTitle");

  for (const [width, height] of [
    [1440, 900], [1366, 768], [1280, 720], [1024, 640], [768, 1024], [390, 844], [320, 667],
  ]) {
    await page.setViewportSize({ width, height });
    for (const language of ["en", "tr"]) {
      assert.equal(await page.getAttribute("html", "lang"), language);
      for (const id of Object.keys(controls)) {
        await choice(id).click();
        await check(id);
        assert.equal(new URL(page.url()).hash, "#" + id);
      }
      const label = await choice("owner-lost").innerText();
      await page.click("#lang");
      assert.notEqual(await choice("owner-lost").innerText(), label);
      await check("owner-lost");
    }
    assert.equal(await page.getAttribute("html", "lang"), "en");
    await page.click("#showApproval");
    await approval.waitFor();
    assert.ok(await failures.isHidden());
    assert.match(await approval.innerText(), /5b2db206/);
    await page.click("#showFailures");
    await check("declined");
  }
  await page.goto(source.href + "#request");
  await approval.waitFor();
  assert.match(await page.innerText("#read"), /403/);
  assert.doesNotMatch(await page.innerText("#read"), /200/);
  assert.deepEqual(errors, []);
  console.log("PASS · five scripted controls, recorded decisions, rollback times, EN/TR and offline navigation");
} finally {
  await browser.close();
}
