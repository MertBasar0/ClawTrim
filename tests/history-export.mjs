// Exercise the actual standalone export in an offline Chromium context.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const source = new URL("../demo/history.html", import.meta.url);
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ offline: true, serviceWorkers: "block" });
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", item => { if (item.type() === "error") errors.push(item.text()); });
  page.on("request", req => {
    if (req.url().split("#")[0] !== source.href || req.method() !== "GET") errors.push(req.url());
  });
  page.setDefaultTimeout(4000);
  await page.clock.install();
  await page.clock.pauseAt(new Date(Date.now() + 2000));
  await page.goto(source.href);
  await page.evaluate(() => document.fonts.ready);
  const text = id => page.locator("#" + id).innerText();
  const click = selector => page.locator(selector).click();
  const step = name => click("[data-step=" + name + "]");
  const confirmFinal = async () => {
    assert.equal(await text("badge"), "Verified replay");
    assert.match(await text("read"), /403.*200.*403/s);
    assert.match(await text("hits"), /0.*1.*0/s);
    assert.match(await text("write"), /403.*403.*403/s);
    assert.match(await text("runtime"), /16\.71 s/);
    assert.match(await text("leaseNote"), /1\.16 s/);
    assert.match(await text("policy"), /v24/);
    assert.match(await text("source"), /5b2db206/);
    assert.equal(await page.locator("#approve,#decline,#run").count(), 0);
  };
  await confirmFinal();
  assert.equal(await text("replay"), "Play recording");
  for (const [width, height] of [
    [1440, 900], [1366, 768], [1280, 720], [1024, 640], [768, 1024], [390, 844], [320, 667],
  ]) {
    await page.setViewportSize({width, height});
    const [w, bottom] = await page.evaluate(() => [
      document.documentElement.scrollWidth, document.getElementById("panel").getBoundingClientRect().bottom,
    ]);
    assert.equal(w, width);
    if (width >= 390) assert.ok(bottom <= height + 1, JSON.stringify({width, height, bottom}));
  }
  await page.setViewportSize({ width: 1366, height: 768 });
  await step("request");
  assert.equal(await text("timer"), "03:00");
  assert.match(await text("read"), /403/);
  assert.doesNotMatch(await text("read"), /200/);
  await step("approval");
  assert.equal(await text("timer"), "01:29");
  assert.equal(await text("requestState"), "Operator approval · 90 s");
  assert.match(await text("policy"), /v23/);
  await click("#replay");
  await page.clock.fastForward(1100);
  await click("#replay");
  const left = await text("timer");
  assert.notEqual(left, "01:29");
  await page.clock.fastForward(5000);
  assert.equal(await text("timer"), left);
  assert.equal(await text("replay"), "Resume");
  await step("read");
  assert.match(await text("result"), /2\/2/);
  assert.match(await text("versions"), /Promote release.*Start canary/s);
  await step("revoke");
  assert.equal(await text("revokeState"), "Access revoked");
  assert.equal(await text("timer"), "00:00");
  await click("#restart");
  for (let i = 0; i < 12; i++) await page.clock.fastForward(4000);
  await confirmFinal();
  await click("#lang");
  assert.equal(await page.getAttribute("html", "lang"), "tr");
  await page.goto(source.href + "#approval");
  await page.reload();
  assert.match(await text("policy"), /v23/);
  assert.equal(await text("replay"), "Resume");
  assert.deepEqual(errors, []);
  console.log("PASS · offline approval replay, stage links, timer, EN/TR, restart and mobile layouts");
} finally {
  await browser.close();
}
