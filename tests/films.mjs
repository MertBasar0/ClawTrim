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
  short: ["ClawTrim-NVIDIA-OpenShell-EN.mp4", 19.5, 6],
  single: ["ClawTrim-OpenShell-Single-Use-EN.mp4", 101, 17],
  access: ["ClawTrim-OpenShell-Temporary-Access-EN.mp4", 73, 8],
  v5: ["ClawTrim-V5-OpenShell-EN.mp4", 100, 7],
};
const singleChapters = [
  ["first-call", 7.372], ["allow-once", 16.282], ["wrong-dashboard", 25.577],
  ["one-read", 31.622], ["retry", 40.672], ["restore", 47.558], ["five-attempts", 55.851],
  ["failures", 59.934], ["declined", 66.146], ["timeout", 69.468], ["task-error", 72.734],
  ["expired", 76.149], ["owner-lost", 79.661], ["denials", 84.772], ["verify", 89.348],
  ["closing", 93.922],
];
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ offline });
  context.setDefaultTimeout(offline ? 10000 : 30000);
  const errors = [];
  const links = new Set();

  async function checkFilm(page, film, at = null) {
    const [file, duration, count] = files[film];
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
    assert.equal(chapterTimes.length, count);
    assert.equal(chapterTimes[0], 0);
    assert.ok(chapterTimes.every((time, i) => time < duration && (!i || time > chapterTimes[i - 1])));
    assert.equal(await page.locator('a[aria-current="page"]:visible').getAttribute("href"), "#" + film);
    const youtube = page.getByRole("link", { name: "Watch on YouTube", exact: true });
    assert.equal(await youtube.count(), film === "single" ? 1 : 0, page.url());
    if (film === "single") {
      assert.ok(await youtube.isVisible());
      assert.match(await youtube.getAttribute("href"), /^https:\/\/www\.youtube\.com\/watch\?v=[A-Za-z0-9_-]{11}$/);
    }
    if (at !== null) {
      const current = await page.locator('button[aria-current="true"]:visible').getAttribute("data-at");
      assert.ok(Math.abs(Number(current) - at) < 0.05, "Incorrect chapter on " + page.url());
    }
    return video;
  }

  async function checkLayout(page) {
    for (const [width, height] of [[1440, 900], [1280, 720], [1024, 768], [768, 1024], [390, 844], [320, 640]]) {
      await page.setViewportSize({ width, height });
      const contentWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      assert.equal(contentWidth, width, "Horizontal overflow at " + width + "px on " + page.url());
      const bounds = await page.locator("video:visible").boundingBox();
      assert.ok(bounds.width > 0 && bounds.x >= -1 && bounds.x + bounds.width <= width + 1);
      const overflow = await page.locator(".list:visible").evaluate(list => list.scrollWidth - list.clientWidth);
      assert.equal(overflow, 0, "Chapter list overflows at " + width + "px");
    }
    for (const href of await page.locator("a[href]:visible").evaluateAll(nodes => nodes.map(a => a.href))) {
      if (new URL(href).origin === base.origin) links.add(new URL(href).pathname);
    }
  }

  // Start each route in a new document to exercise initial deep links separately
  // from the hashchange handler. Setting the hash preserves a caller's query.
  for (const [hash, film, at] of [
    ["", "short", 0], ["short", "short", 0], ["single", "single", 0], ["access", "access", 0], ["v5", "v5", 0],
    ["predict", "short", 3.6], ["tcp", "short", 6.733], ["audit-1", "short", 9.6],
    ["audit-2", "short", 12.65], ["results", "short", 15],
    ["allow-once", "single", 16.282], ["retry", "single", 40.672],
    ["failures", "single", 59.934], ["verify", "single", 89.348],
    ["approval", "access", 20.31], ["revocation", "access", 45.6],
    ["recheck", "access", 53.087], ["openshell", "v5", 53.59],
  ]) {
    const page = await context.newPage();
    page.on("pageerror", error => errors.push(error.message));
    const url = new URL(base);
    url.hash = hash;
    await page.goto(url.href, { waitUntil: "domcontentloaded" });
    const video = await checkFilm(page, film, at);
    if (hash === "access") assert.match(await page.innerText('[data-film="access"] > p'), /OpenClaw needs one more Grafana read/);
    if (!hash) {
      assert.deepEqual(await page.locator(".picker a").evaluateAll(list => list.map(a => a.hash)),
        ["#short", "#single", "#access", "#v5"]);
      assert.equal(await page.locator("header a.primary").getAttribute("href"), "single.html#challenge");
      assert.equal(await video.getAttribute("poster"), "ClawTrim-NVIDIA-OpenShell-EN-Poster.png");
      for (const run of [1, 2]) {
        assert.ok(await page.locator('a[href="single.html#network/spent/' + run + '"]').isVisible());
      }
      for (const part of ["declined", "network", "compare", "concurrent", "operator-exit", "operator-expired",
                          "unused-exit", "unused-expired"]) {
        assert.equal(await page.locator('a[href="single.html#' + part + '"]').count(), 1);
      }
      for (const [id, time] of singleChapters) {
        await page.evaluate(id => { location.hash = id; }, id);
        await checkFilm(page, "single", time);
        const visible = await page.locator('button[aria-current]:visible').evaluate(btn => {
          const bounds = btn.closest(".list").getBoundingClientRect();
          const row = btn.getBoundingClientRect();
          return row.top >= bounds.top && row.bottom <= bounds.bottom;
        });
        assert.ok(visible, "Current chapter out of view on #" + id);
      }
    }
    if (at === 0 && hash) {
      await checkLayout(page);
      const target = { short: 9.6, single: 40.672, access: 20.31, v5: 53.59 }[film];
      const chapters = page.locator("button[data-at]:visible");
      const index = await chapters.evaluateAll((buttons, target) =>
        buttons.findIndex(button => Math.abs(Number(button.dataset.at) - target) < 0.05), target);
      assert.ok(index >= 0, "Missing chapter at " + target);
      const previous = await video.elementHandle();
      await chapters.nth(index).click();
      await page.waitForFunction(
        ({ v, target }) => !v.paused && !v.seeking && v.currentTime > target + 0.08 && v.currentTime < target + 3,
        { v: previous, target });
      const other = { short: "single", single: "access", access: "v5", v5: "short" }[film];
      await page.locator('a[href="#' + other + '"]:visible').first().click();
      await checkFilm(page, other);
      assert.equal(await previous.evaluate(v => v.paused), true, "Previous film is still playing");
    }
    await page.close();
  }

  for (const file of ["history.html", "single.html", "policy-review.html", "ClawTrim-V5-Demo.html", "replay.html"]) {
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
  console.log("PASS · all four films, six short chapters, 17 single-use chapters, legacy links, playback, switching, layouts and demos");
} finally {
  await browser.close();
}
