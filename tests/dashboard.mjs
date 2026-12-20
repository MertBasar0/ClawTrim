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
  const snapshot = await (await page.request.get(url + "/api/state")).json();
  const probes = snapshot.events.filter((e) => e.type === "access");
  assert.equal(await page.locator("#access").isVisible(), probes.length > 0);
  if (probes.length) {
    assert.deepEqual(probes.map((e) => e.stage), ["baseline", "minimum", "restored", "retrimmed"]);
    await page.click("#access");
    await page.waitForSelector("#detailBody .tag.good");
    const rows = page.locator(".access-table tbody tr");
    assert.equal(await rows.count(), 5);
    for (const tool of ["get_dashboard_summary", "list_dashboard_versions", "search_folders"]) {
      const row = rows.filter({ hasText: tool });
      assert.deepEqual(await row.locator(".tag").allTextContents(),
        ["HTTP 200", "HTTP 403", "HTTP 200", "HTTP 403"]);
      assert.deepEqual(await row.locator("small").allTextContents(),
        ["1 hit", "0 hits", "1 hit", "0 hits"]);
    }
    const guard = rows.filter({ hasText: "create_folder" });
    assert.deepEqual(await guard.locator(".tag").allTextContents(), Array(4).fill("HTTP 403"));
    const tasks = rows.filter({ hasText: "OpenClaw" });
    assert.deepEqual(await tasks.locator("td").allTextContents(), probes.map(({ stage }) => {
      const task = snapshot.events.find((e) => e.type === "task" && e.stage === stage + "-A");
      return task.reported + " / " + task.findings.length;
    }));
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.locator("#detailBody").evaluate((el) =>
      el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight));
    await page.keyboard.press("Escape");
    await page.setViewportSize({ width: 1366, height: 768 });
  }
  await page.click("#replay");
  await page.waitForSelector("#badge.neutral");
  assert.ok(await page.locator("#download").isHidden());
  assert.ok(await page.locator("#access").isHidden());
  await page.click("#replay");
  assert.match(await page.locator("#badge").innerText(), /Paused/);
  await page.click("#replay");
  if (probes.length) {
    // An open comparison must update as evidence arrives. Empty cells are unknown.
    await page.click("#access");
    const cells = page.locator(".access-table tbody tr").first().locator("td");
    assert.match(await cells.nth(0).innerText(), /HTTP 200/);
    assert.equal(await cells.nth(1).innerText(), "—");
    await cells.nth(1).locator(".tag").waitFor({ timeout: 25000 });
    assert.match(await cells.nth(1).innerText(), /HTTP 403/);
    assert.equal(await cells.nth(2).innerText(), "—");
    await page.keyboard.press("Escape");
  }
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
  const interrupted = snapshot;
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
  if (probes.length) {
    await page.click("#access");
    assert.match(await page.locator("#detailBody .inline").innerText(), /Sonuç eksik/);
    await page.keyboard.press("Escape");
  }
  assert.deepEqual(errors, []);
  console.log(
    "PASS · layout, details, filters, language, replay, verified YAML and incomplete demo",
  );
} finally {
  server.kill("SIGTERM");
  await browser?.close();
}
