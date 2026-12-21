// Opt-in browser integration. Only exercises the local isolated Grafana fixture.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const [mode] = process.argv.slice(2);
assert.ok(["--approve", "--decline"].includes(mode), "Choose --approve or --decline for a real lab run");
const approve = mode === "--approve";
const requireLab = createRequire(join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw/package.json"));
const { chromium } = requireLab("playwright-core");
const root = new URL("../", import.meta.url);
const output = join(root.pathname, "submit-local", "history-ui", String(Date.now()));
await mkdir(output, { recursive: true });
console.log("Screenshots", output);
// Mark the source on the server. The browser still has to submit a fresh decision.
const server = spawn("python3", ["-Bu", "-c", [
  "from functools import partial", "from lab import dashboard",
  "dashboard.Monitor = partial(dashboard.Monitor, automated=True)", "dashboard.main()",
].join("\n"), "--port", "0"], { cwd: root, stdio: ["ignore", "pipe", "inherit"] });
let browser;
const lines = createInterface({ input: server.stdout });
try {
  const [line] = await once(lines, "line", {signal:AbortSignal.timeout(30000)});
  lines.on("line", line => console.log(line));
  const url = line.split(" ").at(-1);
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
  browser = await chromium.launch({ headless:true });
  const page = await browser.newPage({ viewport:{width:1440,height:900} });
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  const snapshot = async () => (await page.request.get(url + "/api/history/state")).json();
  const shot = async name => {
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({path:join(output,name+".png"), fullPage:true});
  };
  async function expect(test, message, timeout = 300000) {
    console.log("Waiting for", message);
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
      const state = await snapshot();
      if (state.phase === "failed") {
        await shot("failed");
        throw new Error("Lab failed at " + state.error + " after " +
          state.events.map(e => e.type).join(" ") + " " + (state.events[0]?.run || ""));
      }
      if (test(state)) return state;
      await page.waitForTimeout(350);
    }
    throw new Error("Deadline exceeded waiting for " + message);
  }
  await page.goto(url);
  await page.locator('a[href="/history"]').click();
  await page.waitForSelector("#connection[data-online=true]");
  await page.locator("#run").click();
  const pending = await expect(s => s.phase === "running" && s.pending, "browser decision");
  const setup = pending.events[0];
  console.log("Run", setup.run);
  assert.equal(pending.events.at(-1).type, "request");
  assert.equal(pending.events.at(-2).status, 403);
  assert.ok(!JSON.stringify(pending).includes("APPROVE "));
  await page.waitForSelector("#approve:enabled");
  await shot("01-request");
  const post = async (action) => {
    const response = page.waitForResponse(r => r.url() === url+"/api/history/"+action);
    await page.locator("#"+action).click();
    assert.equal((await response).status(),202);
  };
  await post(approve ? "approve" : "decline");
  const settled = await expect(s => s.events.some(e => e.type === "decision"), "host decision");
  assert.equal(settled.pending,null);
  const replay = await page.request.post(url+"/api/history/approve",{
    headers:{ Origin:url, "X-ClawTrim":"1","X-ClawTrim-Request":pending.pending,"Content-Length":"0" },
  });
  assert.equal(replay.status(),409);
  if (approve) {
    await expect(s => s.events.some(e => e.type === "active"), "effective temporary policy");
    await page.waitForFunction(() => document.querySelector("#timerCaption").textContent === "Kalan süre");
    const time = async () => (await page.innerText("#timer")).split(":").reduce((a,b)=>a*60+Number(b),0);
    const first = await time();
    assert.ok(first > 0 && first <= 90);
    await shot("02-active");
    await page.waitForTimeout(2100);
    await page.reload();
    await page.waitForSelector("#connection[data-online=true]");
    assert.ok(await time() < first && await time() > 0);
    assert.ok(!await page.isVisible("#approve"));
    await expect(s => s.events.some(e => e.type === "revoked"),"watchdog receipt");
    await shot("03-revoked");
  }
  const complete = await expect(s => s.phase === (approve ? "verified" : "declined"), "audited close");
  assert.equal(complete.events[0].run, setup.run);
  assert.equal(complete.events[0].mode, "dashboard-test");
  const reads = complete.events.filter(e => e.type === "read");
  assert.deepEqual(reads.map(e => [e.status, e.hits, e.write]), approve ?
    [[403,0,403],[200,1,403],[403,0,403]] : [[403,0,403],[403,0,403]]);
  assert.equal(reads[0].hash,reads.at(-1).hash);
  assert.equal(complete.events.at(-1).verified,true);
  await page.waitForSelector('#badge[data-state="'+complete.phase+'"]');
  await shot("04-final");
  if (approve) for (const item of reads[1].versions) assert.ok((await page.innerText("#versions")).includes(item.message));
  await page.click("#lang");
  await shot("05-en");
  assert.deepEqual(errors,[]);
  console.log("PASS", complete.phase, setup.run, reads.map(e=>e.status));
} finally {
  await browser?.close();
  server.kill("SIGTERM");
  lines.close();
}
