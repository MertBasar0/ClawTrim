// Offline UI regression test. The ephemeral monitor only plays existing verified evidence.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const requireLab = createRequire(
  join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw/package.json"),
);
const { chromium } = requireLab("playwright-core");
const server = spawn("python3", ["-Bu", "-m", "lab.dashboard", "--port", "0"], {
  cwd: new URL("../", import.meta.url),
  stdio: ["ignore", "pipe", "inherit"],
});
let browser;
try {
  const lines = createInterface({ input: server.stdout });
  const [line] = await once(lines, "line", { signal: AbortSignal.timeout(20000) });
  const url = line.split(" ").at(-1);
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.setDefaultTimeout(6000);
  await page.goto(url);
  await page.waitForSelector("#badge.good");
  await page.evaluate(() => document.fonts.ready);
  const initial = await page.locator("#panels").innerText();
  assert.match(initial, /64 \/ 64/);
  assert.match(initial, /HTTP 403/);
  for (const [width, height] of [
    [1440, 900],
    [1366, 768],
    [1280, 720],
    [1024, 640],
    [768, 1024],
    [390, 844],
  ]) {
    await page.setViewportSize({ width, height });
    const layout = await page.evaluate(() => ({
      width: document.documentElement.scrollWidth,
      bottom: document
        .querySelector(innerWidth < 761 ? "#panels" : "footer")
        .getBoundingClientRect().bottom,
    }));
    assert.equal(layout.width, width);
    assert.ok(layout.bottom <= height, JSON.stringify(layout));
  }
  await page.setViewportSize({ width: 1366, height: 768 });
  for (const panel of ["permissions", "grafana", "security", "events", "proof"]) {
    await page.click('[data-detail="' + panel + '"]');
    if (panel === "permissions") {
      assert.equal(await page.locator(".matrix .cell").count(), 64);
      await page.click(".cell:nth-child(2)");
      assert.match(await page.locator("#detailBody").innerText(), /search_dashboards/);
    }
    if (panel === "events") {
      await page.fill("#filter", "create_folder");
      assert.match(await page.locator("#entries").innerText(), /HTTP 403/);
    }
    await page.keyboard.press("Escape");
    await page.waitForSelector("dialog", { state: "hidden" });
  }
  await page.click("#lang");
  assert.equal(await page.locator("html").getAttribute("lang"), "en");
  await page.click("#replay");
  await page.waitForSelector("#badge.neutral");
  assert.ok(await page.locator("#download").isHidden());
  await page.click("#replay");
  assert.match(await page.locator("#badge").innerText(), /Paused/);
  await page.click("#replay");
  await page.waitForSelector("#badge.good", { timeout: 45000 });
  await page.click("#lang");
  assert.equal(await page.locator("#panels").innerText(), initial);
  const download = page.waitForEvent("download");
  await page.click("#download");
  const policy = await readFile(await (await download).path(), "utf8");
  assert.equal(policy, (await (await page.request.get(url + "/api/policy")).body()).toString());
  assert.match(policy, /deny_rules:[\s\S]*create_folder/);

  // Drop the last task, guard and audit confirmation, keeping the provisional denial.
  // Reproduce a model that failed to report its result despite reaching OpenShell.
  const interrupted = await (await page.request.get(url + "/api/state")).json();
  interrupted.events.splice(-3);
  assert.equal(interrupted.events.at(-1).decision, "deny");
  interrupted.phase = "failed";
  await page.addInitScript((snapshot) => {
    window.EventSource = class {
      constructor() {
        queueMicrotask(() => this.onmessage({ data: JSON.stringify(snapshot) }));
      }
    };
  }, interrupted);
  await page.reload();
  await page.waitForSelector("#badge.bad");
  assert.match(await page.locator("#write").innerText(), /Sonuç eksik/);
  assert.ok(await page.locator("#download").isHidden());
  assert.match(await page.locator("#replay").innerText(), /Son kayda dön/);
  assert.deepEqual(errors, []);
  console.log(
    "PASS · layout, details, filters, language, replay, verified YAML and incomplete demo",
  );
} finally {
  server.kill("SIGTERM");
  await browser?.close();
}
