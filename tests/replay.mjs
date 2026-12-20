// Open the standalone HTML with the browser offline and no dashboard server.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ offline: true });
  const file = new URL("../demo/replay.html", import.meta.url);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (req) => {
    if (req.url() !== file.href && !req.url().startsWith("data:")) errors.push(req.url());
  });
  page.setDefaultTimeout(6000);
  await page.goto(file.href);
  await page.waitForSelector("#badge.good");
  assert.equal(await page.locator("html").getAttribute("lang"), "en");
  assert.match(await page.locator("#connection").innerText(), /Offline recording/);
  assert.ok(await page.locator("#run").isHidden());
  assert.ok(await page.locator("#run").isDisabled());
  assert.ok(await page.evaluate(async () => {
    await document.fonts.ready;
    return [...document.images].every((img) => img.naturalWidth) &&
      [...document.fonts].some((font) => font.status === "loaded");
  }));
  await page.click('[data-detail="permissions"]');
  assert.equal(await page.locator(".matrix .cell").count(), 64);
  await page.keyboard.press("Escape");
  await page.click("#access");
  assert.match(await page.locator("#detailTitle").innerText(), /Compare access/);
  assert.deepEqual(await page.locator(".access-table thead small").allTextContents(),
    ["6 grants", "3 grants", "6 grants", "3 grants"]);
  assert.deepEqual(await page.locator(".access-table tbody tr").first().locator(".tag").allTextContents(),
    ["HTTP 200", "HTTP 403", "HTTP 200", "HTTP 403"]);
  await page.keyboard.press("Escape");
  await page.click("#replay");
  await page.click("#replay");
  assert.match(await page.locator("#badge").innerText(), /Paused/);
  assert.ok(await page.locator("#download").isHidden());
  assert.match(await page.locator("#run").innerText(), /End replay/);
  await page.click("#run");
  assert.ok(await page.locator("#run").isHidden());
  assert.match(await page.locator("#write").innerText(), /HTTP 403/);
  await page.click("#lang");
  assert.equal(await page.locator("html").getAttribute("lang"), "tr");
  await page.click("#access");
  assert.match(await page.locator("#detailTitle").innerText(), /Erişimi karşılaştır/);
  assert.deepEqual(await page.locator(".access-table tbody tr").first().locator("small").allTextContents(),
    ["1 istek", "0 istek", "1 istek", "0 istek"]);
  await page.keyboard.press("Escape");
  const download = page.waitForEvent("download");
  await page.click("#download");
  const policy = await download;
  assert.equal(policy.suggestedFilename(), "clawtrim-verified.yaml");
  const run = await page.evaluate(() => JSON.parse(document.querySelector("#clawtrim-recording").textContent).events.at(-1).run);
  assert.deepEqual(await readFile(await policy.path()),
    await readFile(new URL("../evidence/" + run + "/verified-policy.yaml", import.meta.url)));
  assert.deepEqual(errors, []);
  console.log("PASS · standalone offline recording, replay, language and verified policy download");
} finally {
  await browser.close();
}
