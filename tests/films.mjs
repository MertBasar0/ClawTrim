// node tests/films.mjs [https://host/ClawTrim/?version=...]
// The default run is entirely offline and opens the checked-out files.
import assert from "node:assert/strict";
import { access } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const base = new URL(process.argv[2] || pathToFileURL(join(import.meta.dirname, "../demo/index.html")));
const offline = base.protocol === "file:";
const files = {
  access: ["ClawTrim-OpenShell-Temporary-Access-EN.mp4", 73],
  v5: ["ClawTrim-V5-OpenShell-EN.mp4", 100],
};
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ offline });
  context.setDefaultTimeout(offline ? 10000 : 30000);
  const errors = [];
  const links = new Set();

  async function checkFilm(page, film, at = null) {
    const [file, duration] = files[film];
    const video = page.locator("video:visible");
    await video.waitFor();
    await page.waitForFunction(({ file, at }) => {
      const active = [...document.querySelectorAll("video")].find(v => v.getClientRects().length);
      return active?.readyState >= 1 && new URL(active.currentSrc).pathname.endsWith("/" + file) &&
        (at === null || (!active.seeking && Math.abs(active.currentTime - at) < 0.05));
    }, { file, at });
    const meta = await video.evaluate(v => [v.videoWidth, v.videoHeight, v.duration]);
    assert.deepEqual(meta.slice(0, 2), [1920, 1080], file);
    assert.ok(Math.abs(meta[2] - duration) < 0.05, file + " duration " + meta[2]);
    const chapterTimes = await page.locator("button[data-at]:visible").evaluateAll(
      buttons => buttons.map(button => Number(button.dataset.at)));
    assert.equal(chapterTimes.length, film === "access" ? 8 : 7);
    assert.equal(chapterTimes[0], 0);
    assert.ok(chapterTimes.every((time, i) => time < duration && (!i || time > chapterTimes[i - 1])));
    assert.equal(await page.locator('a[aria-current="page"]:visible').getAttribute("href"), "#" + film);
    if (at !== null) {
      const current = await page.locator('button[aria-current="true"]:visible').getAttribute("data-at");
      assert.ok(Math.abs(Number(current) - at) < 0.05, "Incorrect chapter on " + page.url());
    }
    return video;
  }

  async function checkLayout(page) {
    for (const [width, height] of [[1440, 900], [1024, 768], [390, 844], [320, 640]]) {
      await page.setViewportSize({ width, height });
      const contentWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      assert.equal(contentWidth, width, "Horizontal overflow at " + width + "px on " + page.url());
      const bounds = await page.locator("video:visible").boundingBox();
      assert.ok(bounds.width > 0 && bounds.x >= -1 && bounds.x + bounds.width <= width + 1);
    }
    for (const href of await page.locator("a[href]:visible").evaluateAll(nodes => nodes.map(a => a.href))) {
      if (new URL(href).origin === base.origin) links.add(new URL(href).pathname);
    }
  }

  // Start each route in a new document to exercise initial deep links separately
  // from the hashchange handler. Setting the hash preserves a caller's query.
  for (const [hash, film, at] of [
    ["", "access", 0], ["access", "access", 0], ["v5", "v5", 0],
    ["approval", "access", 20.31], ["revocation", "access", 45.6],
    ["recheck", "access", 53.087], ["openshell", "v5", 53.59],
  ]) {
    const page = await context.newPage();
    page.on("pageerror", error => errors.push(error.message));
    const url = new URL(base);
    url.hash = hash;
    await page.goto(url.href, { waitUntil: "domcontentloaded" });
    const video = await checkFilm(page, film, at);
    if (at === 0 && hash !== "access") {
      await checkLayout(page);
      const target = film === "access" ? 20.31 : 53.59;
      const chapters = page.locator("button[data-at]:visible");
      const index = await chapters.evaluateAll((buttons, target) =>
        buttons.findIndex(button => Math.abs(Number(button.dataset.at) - target) < 0.05), target);
      assert.ok(index >= 0, "Missing chapter at " + target);
      const previous = await video.elementHandle();
      await chapters.nth(index).click();
      await page.waitForFunction(
        ({ v, target }) => !v.paused && !v.seeking && v.currentTime > target + 0.08 && v.currentTime < target + 3,
        { v: previous, target });
      const other = film === "access" ? "v5" : "access";
      await page.locator('a[href="#' + other + '"]:visible').first().click();
      await checkFilm(page, other);
      assert.equal(await previous.evaluate(v => v.paused), true, "Previous film is still playing");
    }
    await page.close();
  }

  for (const file of ["history.html", "policy-review.html", "ClawTrim-V5-Demo.html"]) {
    const url = new URL(file, base);
    assert.ok(links.has(url.pathname), "Missing link to " + file);
    if (offline) await access(url);
    else {
      url.search = base.search;
      const response = await context.request.get(url.href);
      assert.equal(response.status(), 200, file);
      assert.match(response.headers()["content-type"], /text\/html/);
    }
  }
  assert.deepEqual(errors, []);
  console.log("PASS · both films, direct chapters, playback, switching, layouts and demo links");
} finally {
  await browser.close();
}
