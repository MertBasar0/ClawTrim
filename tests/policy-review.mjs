// Exercise the standalone policy editor against the original recorded probes.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require(require.resolve("playwright-core", {
  paths: [import.meta.dirname, join(homedir(), ".local/share/clawtrim-lab/node_modules/openclaw")],
}));
const file = new URL("../demo/policy-review.html", import.meta.url);
const source = new URL("../evidence/20261219T043735Z-agent-105f51/", import.meta.url);
const { candidates, minimum, trials } = JSON.parse(await readFile(new URL("search.json", source), "utf8"));
const wide = await readFile(new URL("baseline.yaml", source), "utf8");
const approved = await readFile(new URL("verified-policy.yaml", source), "utf8");
const probes = trials.filter(({ stage }) => stage === "baseline" || stage === "search");
const byTools = new Map(probes.map((row) => [row.grants.join(), row]));
assert.equal(byTools.size, 64);

function verdict(row) {
  if (row.status === "FAIL") return "BLOCK";
  return row.grants.length === minimum.length ? "APPROVE" : "REVIEW";
}

const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ offline: true });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (request) => {
    const address = request.url();
    if (address.split("#")[0] !== file.href && !/^(data|blob):/.test(address)) errors.push(address);
  });
  await page.goto(file.href);
  await page.waitForSelector("#verdict");
  await page.evaluate(() => document.fonts.ready);
  const toggle = (tool) => page.locator('input[type=checkbox][data-tool="' + tool + '"]');
  const preset = (n) => page.locator('button[data-trial="' + n + '"]').click();
  const check = async (row) => {
    const label = "Trial #" + row.trial;
    const selected = await page.locator("input[data-tool]:checked").evaluateAll(
      (inputs) => inputs.map((el) => el.dataset.tool).sort());
    assert.deepEqual(selected, row.grants, label);
    assert.match(await page.innerText("#trial"), new RegExp("\\b0*" + row.trial + "\\b"), label);
    assert.match(await page.innerText("#verdict"), new RegExp("\\b" + verdict(row) + "\\b"), label);
    const trace = await page.locator("#trace [data-decision]").evaluateAll(
      (rows) => rows.map((el) => [el.innerText, el.dataset.decision]));
    const calls = row.evidence.client.calls;
    assert.equal(trace.length, calls.length, label);
    calls.forEach(({ tool, decision }, i) => {
      assert.ok(trace[i][0].includes(tool), label + " expected " + tool);
      assert.equal(trace[i][1], decision, label);
    });
  };

  assert.equal(await page.getAttribute("html", "lang"), "en");
  assert.equal(await page.locator("input[type=checkbox][data-tool]").count(), 6);
  await check(probes[0]);
  assert.match(await page.innerText("#cohort"), /37\/40.*2 failed.*1 inconclusive/);
  await page.click("#optimize");
  assert.match(await page.innerText("#transition"), /6 → 3 reads.*PASS → PASS/);
  assert.match(await page.innerText("#cohort"), /40\/40/);
  assert.equal(await page.locator('[data-change="optimized"]').count(), 3);
  await check(probes[30]);
  await page.click("#undo");
  await check(probes[0]);

  // Flip one real switch at a time. Gray code visits each subset exactly once.
  for (let i = 0; i < 64; i++) {
    if (i) await toggle(candidates[Math.log2(i & -i)]).click();
    const excluded = i ^ (i >> 1);
    const grants = candidates.filter((_, bit) => !(excluded & (1 << bit)));
    await check(byTools.get(grants.join()));
  }
  await preset(31);
  await toggle("list_datasources").press("Space");
  await check(probes[11]);
  assert.match(await page.innerText("#cohort"), /16\/16.*403/);
  await page.click("#optimize");
  assert.match(await page.innerText("#transition"), /2 → 3 reads.*FAIL → PASS/);
  await check(probes[30]);
  await page.click("#undo");
  await check(probes[11]);

  async function download(id) {
    const pending = page.waitForEvent("download");
    await page.click(id);
    const item = await pending;
    const path = await item.path();
    return { name: item.suggestedFilename(), text: await readFile(path, "utf8"), path };
  }
  for (const n of [29, 50, 31]) {
    await preset(n);
    const row = probes[n - 1];
    await check(row);
    const json = JSON.parse((await download("#export-json")).text);
    const additions = row.grants.filter((tool) => !minimum.includes(tool));
    const removals = minimum.filter((tool) => !row.grants.includes(tool));
    assert.equal(json.trial, n);
    assert.equal(json.task, row.status);
    assert.equal(json.verdict, verdict(row));
    assert.equal(json.blocked, row.evidence.client.blocked ?? null);
    assert.deepEqual(json.candidate, row.grants);
    assert.deepEqual(json.added, additions);
    assert.deepEqual(json.removed, removals);
    assert.deepEqual(json.excess, additions);
    assert.deepEqual(json.missing, removals);
    assert.deepEqual(json.calls.map(({ tool, decision }) => [tool, decision]),
      row.evidence.client.calls.map(({ tool, decision }) => [tool, decision]));
    const yaml = await download("#export-yaml");
    assert.equal(/draft/i.test(yaml.name), n !== 31);
    const expected = wide.split("\n").filter((line) => {
      const match = line.match(/allow: \{method: tools\/call, tool: (\w+)\}/);
      return !match || row.grants.includes(match[1]);
    }).join("\n");
    assert.equal(yaml.text, expected);
    if (n === 31) assert.equal(yaml.text, approved);

    // Round-trip the browser's actual download through the same CLI used in Actions.
    const work = await mkdtemp(join(tmpdir(), "clawtrim-roundtrip-"));
    try {
      const report = join(work, "review.json");
      const cli = spawnSync("python3", ["-B", "-m", "lab.policy_review",
        "--candidate", yaml.path, "--json", report], {
        cwd: new URL("../", import.meta.url), encoding: "utf8", timeout: 30000,
      });
      assert.equal(cli.status, { APPROVE: 0, BLOCK: 1, REVIEW: 3 }[json.verdict], cli.stderr);
      assert.deepEqual(JSON.parse(await readFile(report, "utf8")), json);
    } finally {
      await rm(work, { recursive: true });
    }
  }

  async function loadPolicy(text, expected) {
    await page.setInputFiles("#import", {
      name: "review.yaml", mimeType: "application/yaml", buffer: Buffer.from(text),
    });
    await page.waitForFunction((value) => document.querySelector("#verdict").innerText.includes(value), expected);
  }
  await preset(1);
  const rows = approved.trimEnd().split("\n");
  const grantLines = rows.filter(line => line.includes("- allow: {method: tools/call,"));
  await loadPolicy(rows.map(line => line.includes("- allow: {method: tools/call,") ? grantLines.pop() : line).join("\n"), "APPROVE");
  await check(probes[30]);
  await loadPolicy(wide.replaceAll("\n", "\r\n"), "REVIEW");
  await check(probes[0]);
  for (const invalid of [
    "a".repeat(4097), "\ufeff" + approved, approved.replace("172.19.0.3", "127.0.0.1"),
    approved.replace("create_folder", "search_folders"),
    approved.replace("enforcement: enforce", "enforcement: audit"),
    approved.replace("list_datasources", "<b id=untrusted-input>unknown</b>"),
    approved + "---\nversion: 1\n",
  ]) {
    await loadPolicy(invalid, "INVALID");
    assert.ok(await page.isDisabled("#export-yaml"));
    assert.equal(await page.locator("#untrusted-input").count(), 0);
    await loadPolicy(approved, "APPROVE");
    await check(probes[30]);
    assert.ok(await page.isEnabled("#export-yaml"));
  }
  await loadPolicy("", "INVALID");
  await preset(1);
  await check(probes[0]);

  await page.locator("#grid button").first().press("ArrowRight");
  await check(probes[1]);
  await page.keyboard.press("End");
  await check(probes[63]);
  await page.keyboard.press("Home");
  await check(probes[0]);

  for (const lang of ["en", "tr"]) {
    assert.equal(await page.getAttribute("html", "lang"), lang);
    for (const [width, height] of [[1440, 900], [1024, 640], [768, 1024], [390, 844], [320, 640]]) {
      await page.setViewportSize({ width, height });
      for (const n of [29, 31, 50, 1]) {
        await preset(n);
        await check(probes[n - 1]);
        const fits = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
        assert.ok(fits, lang + " overflow at " + width + "px, trial " + n);
      }
    }
    await page.click("#language");
  }
  assert.equal(await page.getAttribute("html", "lang"), "en");
  assert.deepEqual(errors, []);
  console.log("PASS · 64 recorded policies, optimization, keyboard, JSON/YAML CLI round trips, import checks, offline EN/TR layouts");
} finally {
  await browser.close();
}
