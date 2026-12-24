// Read-only recordings with independent grants and clocks.
const $ = id => document.getElementById(id);
const shapes = {
  game:"M8 5h8q4 0 5 6l1 6q0 5-6-1H8q-6 6-6 1l1-6q1-6 5-6ZM6 10h4m-2-2v4m7-1h.2m2-2h.2",
  offline:"M3 4l18 16M4 12a11 11 0 0 1 3-2M2 8l2-1m5-2a17 17 0 0 1 13 3m-8 2a11 11 0 0 1 5 2M8 16q4-3 7 0m-3 4h.01",
  shield:"M12 2 21 5v6c0 5-4 9-9 11-5-2-9-6-9-11V5Z M8 12l3 3 5-6",
  terminal:"M4 5h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V7q0-2 2-2ZM6 9l3 3-3 3m6 0h5",
  exit:"M10 3H5q-2 0-2 2v14q0 2 2 2h5M9 12h12m-5-5 5 5-5 5",
  key:"M14 13a6 6 0 1 0-3-3L3 18v3h4l1-3h3v-2ZM16 7h.01",
  compare:"M4 8h16l-4-4m4 12H4l4 4M4 8v2m16 6v-2",
  parallel:"M3 6h11v4H3zM9 14h12v4H9zM12 3v2m0 14v2",
  clock:"M21 12a9 9 0 1 0-18 0 9 9 0 0 0 18 0M12 7v5l3 2",
  deny:"M21 12a9 9 0 1 0-18 0 9 9 0 0 0 18 0M6 6l12 12",
  pulse:"M2 12h5l3-9 4 18 3-9h5",
  warn:"M12 3 2 20h20ZM12 9v4m0 3v.1",
  hourglass:"M5 3h14M5 21h14M6 3v2q0 4 6 7-6 3-6 7v2M18 3v2q0 4-6 7 6 3 6 7v2",
  lock:"M5 10h14v11H5ZM8 10V7a4 4 0 0 1 8 0v3M12 15v2",
  open:"M5 10h14v11H5ZM8 10V7a4 4 0 0 1 8 0M12 15v2",
  play:"M6 4v16l13-8Z", pause:"M8 5v14m8-14v14",
  restart:"M3 11a9 9 0 1 1 2 7M3 5v6h6",
  ok:"M21 12a9 9 0 1 0-18 0 9 9 0 0 0 18 0M8 12l3 3 5-6",
  arrow:"M5 12h14m-6-6 6 6-6 6", close:"M6 6l12 12M6 18 18 6", down:"M5 9l7 7 7-7",
};
function icon(key) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const path = document.createElementNS(el.namespaceURI, "path");
  el.setAttribute("viewBox", "0 0 24 24");
  el.setAttribute("aria-hidden", "true");
  path.setAttribute("d", shapes[key]);
  el.append(path);
  return el;
}
document.querySelectorAll("[data-icon]").forEach(el => el.replaceWith(icon(el.dataset.icon)));
function node(tag, ...parts) {
  const el = document.createElement(tag);
  el.append(...parts);
  return el;
}
const stamp = n => new Date(n).toISOString().slice(11,23);
const sec = (ms, precision=2) => (ms / 1000).toFixed(precision) + " s";
const op = JSON.parse($("operatorData").textContent);
const controls = JSON.parse($("failureData").textContent);
const comparison = JSON.parse($("comparisonData").textContent);
const unused = JSON.parse($("unusedData").textContent);
const operatorUnused = JSON.parse($("operatorUnusedData").textContent);
const network = JSON.parse($("networkData").textContent);
const normalFootnote = $("footnote").textContent;
const event = type => op.events.find(e => e.type === type);
const setup = event("setup"), request = event("request"), restored = event("revoked");
const history = op.events.filter(e => e.type === "read");
const revisions = history.find(e => e.stage === "during").versions;
const budgetStart = (event("active").until - request.ttl) * 1000;
// The read event timestamp includes the follow-up write probe. Use the relay's
// monotonic offset for the decision clock, including the challenge and replay.
const gateAt = read => op.gate.find(g => g.result === read.reason && g.uid === read.uid).atMs;
const decisionTime = read => (budgetStart + gateAt(read)) / 1000;
const stories = {
  declined: ["Request declined", "The test responder declined. OpenShell kept the original policy and blocked the read."],
  timeout: ["Late approval", "Approval arrived after the one-second deadline. ClawTrim ignored it and the policy stayed unchanged."],
  "task-error": ["Task error", "The test raised a reporting error after a read. ClawTrim restored the policy before the deadline."],
  expired: ["Grant expired", "The task was still waiting at eight seconds. The independent watchdog began rollback."],
  "owner-lost": ["Owner process lost", "The test stopped the process holding the grant. The watchdog detected the disconnect and restored the policy."],
};
const names = {
  before:"Before approval", other:"Other dashboard", during:"Approved read", repeat:"Repeat read",
  after:"After rollback", active:"Grant active", closed:"Final check",
};

// Group related events into selectable chapters. Each point is an observation,
// not an interpolation between two different authorization states.
function step(key, label, count, verdict, story, time) {
  return {key, label, count, verdict, story, time};
}
function operatorCase() {
  const grant = event("armed");
  const allowed = op.probes.filter(p => p.read.decision === "allow").length;
  const steps = [
    step("request", "Request", 1, "Awaiting approval",
      "OpenShell blocked the first read. ClawTrim prepared a request for one history read on " + setup.uid + ".", request.ts),
    step("approval", "Approval", 1, "Grant active",
      "The operator granted one read for up to " + request.ttl + " seconds. OpenShell blocked a direct connection to the MCP server.", grant.ts),
    step("other", "Other ID", 2, "Grant active",
      "OpenShell allowed the tool. ClawTrim rejected the other dashboard ID and preserved the one read.", decisionTime(history[1])),
    step("read", "Read", 3, "Grant used",
      "ClawTrim spent the grant before forwarding the call. Both reported revisions matched Grafana.", decisionTime(history[2])),
    step("repeat", "Retry", 4, "Grant used",
      "The tool was still available. ClawTrim blocked a second read of the approved dashboard.", decisionTime(history[3])),
    step("revoke", "Revoke", 4, "Access revoked",
      "The watchdog restored the original OpenShell policy. The agent must try a fresh read to test it.", restored.ts),
    step("check", "Recheck", 5, "Access revoked",
      "NVIDIA OpenShell allowed " + allowed + " of " + op.probes.length +
      " history calls. ClawTrim blocked the wrong dashboard and a second read.", op.events.at(-1).ts),
  ];
  return {
    id:"operator", run:op.run, title:"One dashboard. One read.", steps,
    probes:op.probes, baseline:setup.hash, version:setup.version,
    date:new Date(setup.ts * 1000),
  };
}

function failureCase(item) {
  const {id, request:r, active, closed, receipt} = item;
  const declined = id === "declined";
  const [title, summary] = stories[id];
  const steps = [step("request", "Request", 0, "Awaiting reply",
    "A scripted client requested temporary access to dashboard history in a separate sandbox.", Date.parse(r.requested))];
  if (active) {
    steps.push(
      step("approval", "Grant", 0, "Grant active", "A scripted approval added the history tool for up to " +
           receipt.ttl + " seconds. The timer includes policy activation.", Date.parse(receipt.granted)),
      step("read", "Read", 1, "Grant active",
           "OpenShell allowed the history read. One GET reached Grafana while the write probe stayed blocked.", Date.parse(active.write.at)),
      step("trigger", "Trigger", 1, "Revoking", {
        "task-error":"The report failed. ClawTrim started rollback without waiting for expiry.",
        expired:"The grant expired while the task was waiting. The independent watchdog started rollback.",
        "owner-lost":"The owner process stopped. Its control connection closed and the watchdog started rollback.",
      }[id], Date.parse(receipt.started) + receipt.revoke_at_ms),
      step("revoke", "Revoke", 1, "Access revoked",
           "The original OpenShell policy hash was confirmed after " + sec(receipt.rollback_ms,3) + " of rollback.", Date.parse(receipt.revoked)));
  } else {
    steps.push(step("decision", declined ? "Decline" : "Time out", 0, "No grant issued", summary, Date.parse(r.decided)));
  }
  steps.push(step("check", "Recheck", active ? 2 : 1, active ? "Access revoked" : "No grant issued", summary, Date.parse(closed.write.at)));
  const probes = active ? [{stage:"active", ...active}] : [];
  probes.push({stage:"closed", ...closed});
  return {id, title, item, steps, probes, baseline:r.policy_hash, version:r.version,
          run:controls.run, date:new Date(r.requested)};
}

const cases = [
  ...operatorUnused.cases.map(item => unusedCase(item, operatorUnused)),
  ...unused.cases.map(item => unusedCase(item, unused)),
  ...controls.cases.map(failureCase)];
const links = [...document.querySelectorAll("[data-case]")];
const recordings = $("recordings");
$("viewCount").textContent = "Browse " + links.length + " views";
recordings.onclick = () => recordings.ariaExpanded = String(recordings.ariaExpanded !== "true");
let current, index, timer;
const singleRead = () => current.id === "operator";
const scoped = () => singleRead() || current.unused;

function flow(probes) {
  const sent = probes.length;
  const passed = probes.filter(p => p.read.decision === "allow").length;
  const hits = probes.reduce((n,p) => n + p.after - p.before, 0);
  const count = (n, name) => n + " " + name + (n === 1 ? "" : "s");
  function metric(id, text, value) {
    const block = $(id);
    block.querySelector("p").textContent = text;
    block.classList.toggle("idle", !value);
  }
  $("flow").classList.toggle("scripted", !singleRead());
  $("agent").querySelector("h3").textContent = singleRead() ? "OpenClaw" : "MCP client";
  metric("agent", count(sent, "attempt"), sent);
  metric("shell", (sent - passed) + " blocked", sent);
  const rejected = singleRead() ? history.slice(0, sent).filter(e => e.layer === "clawtrim").length : 0;
  metric("gate", rejected + " blocked", passed);
  metric("grafana", count(hits, "read"), hits);
  const wires = document.querySelectorAll(".wire");
  [sent, passed, hits].forEach((n, i) => {
    wires[i].classList.toggle("lit", !!n);
    wires[i].replaceChildren(node("span", String(n)));
  });
}

function stats(s) {
  const tiles = [];
  const show = (label, value) => tiles.push(node("div", node("small", label), node("strong", value)));
  if (current.unused) {
    renderUnused(current, s, show);
  } else if (singleRead()) {
    const active = ["approval","other","read","repeat"].includes(s.key);
    const used = s.count >= 3;
    const done = ["revoke","check"].includes(s.key);
    const latest = history[s.count - 1];
    const left = active ? (s.key === "approval" ? request.uses : latest.remaining) : 0;
    show("Policy", "v" + (done ? restored : active ? event("active") : setup).version);
    show(active ? "Time left" : "Grant limit", active ? sec(budgetStart + request.ttl * 1000 - s.time * 1000,1) : request.ttl + " s");
    show("Reads left", String(left));
    show(done ? "Restored in" : "Use consumed", done ? sec(restored.rollbackMs) : used ? sec(op.gate[1].atMs) : "—");
  } else {
    const {request:r, receipt} = current.item;
    const grant = receipt && index > 0;
    const done = s.key === "revoke" || s.key === "check";
    show("Policy", "v" + (grant ? done ? receipt.restored_version : receipt.version : r.version));
    if (receipt) {
      show("Grant limit", receipt.ttl + " s");
      show("Rollback at", done || s.key === "trigger" ? sec(receipt.revoke_at_ms,3) : "—");
      show("Restored in", done ? sec(receipt.rollback_ms,3) : "—");
    } else {
      show("Deadline", "1 s");
      show("Reply time", index ? sec(Date.parse(r.decided) - Date.parse(r.requested),3) : "—");
      show("Tools added", "0");
    }
  }
  $("stats").replaceChildren(...tiles);
}

function probeColumns() {
  const headers = [node("th", "Attempt"), node("th", scoped() ? "Dashboard" : "Policy")];
  if (scoped()) headers[1].className = "uid";
  if (singleRead()) {
    for (const [id, label] of [["shell","NVIDIA OpenShell"], ["gate","ClawTrim"], ["grafana","Grafana GETs"]]) {
      const mark = $(id).querySelector(".art").firstElementChild.cloneNode(true);
      const th = node("th", node("span", mark, label));
      th.className = id;
      headers.push(th);
    }
    headers.push(node("th", "HTTP"));
  } else {
    headers.push(node("th", "OpenShell"));
    if (scoped()) headers.push(node("th", "ClawTrim"));
    headers.push(node("th", "HTTP"), node("th", "GETs"), node("th", "Write test"));
  }
  for (const th of headers) th.scope = "col";
  $("columns").replaceChildren(...headers);
}

// The same HTTP 403 can come from either layer. Use the recorded decisions
// independently of the response status and the Grafana counter.
function decision(allow, reason) {
  const badge = node("strong", icon(allow ? "ok" : "deny"), allow ? "Allow" : "Deny");
  if (reason) badge.append(" ", node("small", reason));
  return badge;
}

function displayProbeRows(s) {
  const rows = current.probes.map((p, i) => {
    const measured = i < s.count;
    const row = node("tr");
    row.dataset.stage = p.stage;
    row.classList.toggle("focus", i === s.count - 1 && s.key !== "check");
    const read = singleRead() ? history[i] : p;
    const name = node("th", names[p.stage]);
    name.scope = "row";
    if (scoped()) name.append(node("code", read.uid));
    row.append(name);
    function cell(key, text, style = "") {
      const td = node("td", measured ? node("span", text) : "—");
      td.className = key + " " + (measured ? style : "pending");
      row.append(td);
    }
    if (scoped()) {
      const id = node("td", node("code", read.uid));
      id.className = "uid";
      row.append(id);
    } else cell("policy", "v" + p.version);
    const native = p.read.decision === "allow";
    if (singleRead()) {
      cell("native", decision(native), native ? "success" : "denied");
      if (native) {
        const allowed = read.reason === "allow";
        const reason = {"wrong-uid":"Wrong ID", spent:"Grant used"}[read.reason];
        cell("gate", decision(allowed, reason), allowed ? "success" : "denied");
      } else cell("gate", "Not reached", "skipped");
      cell("hits", String(p.after - p.before), p.after > p.before ? "success" : "");
      cell("status", String(p.read.status), p.read.status === 200 ? "success" : "denied");
    } else {
      cell("native", native ? "Allow" : "Deny", native ? "success" : "denied");
      if (scoped()) {
        const gate = {"wrong-uid":"Wrong ID", spent:"Spent", allow:"Allow"};
        cell("gate", gate[read.reason] || "—", native ? p.read.status === 200 ? "success" : "denied" : "pending");
      }
      cell("status", String(p.read.status), p.read.status === 200 ? "success" : "denied");
      cell("hits", String(p.after - p.before), p.after > p.before ? "success" : "");
      cell("write", String(p.write.status), "denied");
    }
    return row;
  });
  $("probes").replaceChildren(...rows);

  const outcome = $("outcome");
  const final = s.key === "check";
  if (singleRead()) {
    const blocked = op.probes.slice(0,s.count).filter(p => p.write.decision === "deny").length;
    $("footnote").textContent = "Recorded in an isolated Grafana lab. Replay timing is compressed. " +
      "OpenShell blocked " + blocked + "/" + s.count + " separate " + op.probes[0].write.tool +
      (s.count === 1 ? " call." : " calls.");
    const diagnosis = op.events.filter(e => e.type === "diagnosis");
    const summary = final ? "Diagnosis unchanged · " + diagnosis.map(e => e.findings).join(" → ") + " findings" :
      "ClawTrim request · " + setup.uid;
    outcome.replaceChildren(icon("ok"), node("span", summary));
    if (s.count >= 3) {
      const result = node("button", revisions.length + " revisions verified", icon("arrow"));
      result.onclick = () => inspect(true);
      outcome.append(result);
    }
  } else if (current.unused) {
    unusedOutcome(current, s, outcome);
  } else {
    outcome.replaceChildren(icon("shield"), node("span",
      "Separate test of a tool-level grant. These probes used a sandboxed MCP client without the single-use gate."));
  }
}

function render() {
  const s = current.steps[index];
  const limited = ["approval","read","repeat","other","wait","armed","spent"].includes(s.key);
  const final = index === current.steps.length - 1;
  $("verdict").className = final || s.key === "revoke" ? "done" : limited ? "active" : "waiting";
  $("verdict").replaceChildren(icon(final || s.key === "revoke" ? "lock" : limited ? "open" : "clock"), s.verdict);
  $("story").textContent = s.story;
  $("play").replaceChildren(icon(timer ? "pause" : "play"), timer ? "Pause" : final ? "Replay" : "Resume");
  $("flow").classList.toggle("playing", !!timer);
  [...$("track").children].forEach((el, i) => {
    el.setAttribute("aria-current", i === index ? "step" : "false");
    el.classList.toggle("reached", i <= index);
  });
  if (current.network) {
    renderNetwork(current, s);
  } else if (current.comparison) {
    renderComparison(current, s);
  } else {
    if (!current.unused) flow(current.probes.slice(0,s.count));
    stats(s);
    displayProbeRows(s);
  }
}

function seek(i, play = false) {
  clearTimeout(timer);
  index = i;
  const next = current.steps[i+1];
  timer = play && next ? setTimeout(() => seek(i+1,true), 2600) : null;
  render();
}
$("restart").onclick = () => seek(0,true);
$("play").onclick = () => seek(index === current.steps.length - 1 ? 0 : index, !timer);
let selectedRun = 0, selectedAudit = 0;
function runButtons(runs, selected) {
  if ($("runChoice").childElementCount !== runs.length) {
    $("runChoice").replaceChildren(...runs.map((run,i) => node("button", "Run " + (i+1))));
  }
  [...$("runChoice").children].forEach((button, i) => {
    button.setAttribute("aria-pressed", i === selected);
    button.title = (current.network ? "OpenShell network audit " : "Scripted MCP run ") + runs[i].run;
    button.onclick = () => {
      if (current.network && location.hash.startsWith("#network/spent/")) {
        location.hash = "network/spent/" + (i + 1);
        return;
      }
      if (current.network) selectedAudit = i;
      else selectedRun = i;
      navigate();
    };
  });
}
function navigate() {
  const [id, chapter, run] = location.hash.slice(1).split("/");
  const comparing = id === "compare" || id === "concurrent";
  const auditing = id === "network";
  const playing = id === "challenge";
  clearTimeout(timer);
  timer = null;
  document.querySelectorAll("dialog[open]").forEach(d => d.close());
  if (recordings.offsetWidth && $("recordingLinks").contains(document.activeElement)) {
    recordings.focus({preventScroll:true});
  }
  recordings.ariaExpanded = "false";
  $("player").hidden = playing;
  $("game").hidden = !playing;
  $("challengeJump").hidden = playing;
  $("challengeJump").querySelector("span").textContent = guesses.size ? "Resume challenge" : "Play challenge";
  if (playing) {
    links.forEach(a => a.removeAttribute("aria-current"));
    $("selection").textContent = "Permission challenge";
    $("scope").textContent = "Dashboard ID and use limit";
    document.title = "ClawTrim · Permission challenge";
    openChallenge();
    return;
  }
  if (auditing && chapter === "spent" && (run === "1" || run === "2")) selectedAudit = Number(run) - 1;
  current = auditing ? networkCase(network.runs[selectedAudit]) : comparing ? comparisonCase(id, comparison.runs[selectedRun]) :
    cases.find(c => c.id === id) || operatorCase();
  $("flow").hidden = comparing || auditing || !!current.unused;
  $("networkJump").hidden = !singleRead();
  $("networkPanel").hidden = $("networkNotes").hidden = !auditing;
  $("replay").setAttribute("aria-label", auditing ? "Direct connections and relayed calls" : "Recorded history calls");
  $("unused").hidden = !current.unused;
  $("checks").classList.toggle("decisions", singleRead());
  if (singleRead()) $("replay").before($("checks"));
  else $("comparisonNotes").after($("checks"));
  $("checksTitle").textContent = singleRead() ? "Permission decisions" :
    current.unused && !current.operator ? "MCP probes" : "Access checks";
  for (const name of ["stats","checks"]) $(name).hidden = comparing || auditing;
  for (const name of ["comparison","comparisonNotes"]) $(name).hidden = !comparing;
  $("runChoice").hidden = !comparing && !auditing;
  if (auditing) runButtons(network.runs, selectedAudit);
  else if (comparing) runButtons(comparison.runs, selectedRun);
  $("footnote").textContent = current.note || normalFootnote;
  links.forEach(a => {
    if (a.dataset.case === current.id) {
      a.setAttribute("aria-current", "page");
      $("selection").textContent = a.textContent;
    } else a.removeAttribute("aria-current");
  });
  const source = auditing ? "OpenClaw · Scripted approval" : comparing ? "Scripted MCP" : current.operator ? "OpenClaw · Operator approval" :
    current.unused ? "OpenClaw · Scripted approval" : singleRead() ? "Operator approval" : "Scripted test";
  $("source").textContent = source + " · " + current.run;
  $("date").textContent = current.date.toLocaleDateString("en-GB", {year:"numeric", month:"short", day:"numeric", timeZone:"UTC"});
  $("title").textContent = current.title;
  $("scope").textContent = scoped() || comparing || auditing ? "Dashboard ID and use limit" : "Approval and rollback";
  if (!comparing && !auditing) {
    $("tool").textContent = current.probes[0].read.tool;
    probeColumns();
  }
  $("track").replaceChildren(...current.steps.map(({key,label,time}, i) => {
    const button = node("button", node("span",label));
    button.dataset.step = key;
    if (!comparing) button.title = label + " · " + stamp(singleRead() ? time * 1000 : time) + " UTC";
    button.onclick = () => seek(i);
    return button;
  }));
  document.title = "ClawTrim · " + current.title;
  $("details").replaceChildren();
  const position = id === current.id ? current.steps.findIndex(s => s.key === chapter) : -1;
  seek(position < 0 ? current.steps.length - 1 : position);
  if (position >= 0) window.scrollTo(0,0);
  else if ((comparing || auditing || current.unused) && $("source").getBoundingClientRect().top < 0) {
    document.querySelector("main").scrollIntoView({ block:"start" });
  }
}
links.forEach(a => a.onclick = () => { if (a.hash === location.hash) navigate(); });
addEventListener("hashchange", navigate);
navigate();

function show(dialog) {
  if (timer) seek(index);
  dialog.showModal();
  dialog.scrollTop = 0;
}
document.querySelectorAll("dialog").forEach(dialog => {
  dialog.querySelector("button").onclick = () => dialog.close();
  dialog.addEventListener("click", e => {
    if (e.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    if (e.clientX < rect.left || e.clientX > rect.right || e.clientY < rect.top || e.clientY > rect.bottom) dialog.close();
  });
});

function inspect(jump = false) {
  const target = $("details");
  const line = (label, text) => node("div",node("span", label),node("code", String(text)));
  const part = (...parts) => target.append(...parts);
  const utc = seconds => stamp(seconds * 1000);
  target.replaceChildren();
  if (current.network) {
    inspectNetwork(current, part, line);
    show($("trace"));
    return;
  }
  if (current.comparison) {
    inspectComparison(current, part, line);
    show($("trace"));
    return;
  }
  part(node("p", $("source").textContent + " · " + $("date").textContent + " UTC · Full recording"));
  let changes;
  if (current.unused) {
    inspectUnused(current, part, line);
  } else if (singleRead()) {
    part(node("h3", "Operator approval"),
      line("OpenClaw", op.model + " · " + op.execs + " sandbox commands"),
      line("Dashboard", setup.uid), line("Scope", request.uses + " read · up to " + request.ttl + " s"),
      line("Request → approval", utc(request.ts) + " → " + utc(event("decision").ts)),
      line("Decision time",sec((event("decision").ts-request.ts)*1000,3)),
      node("h3","NVIDIA OpenShell · " + op.openshell.split(" ").at(-1)),
      line("Timer started",stamp(budgetStart)), line("Tool enabled",utc(event("active").ts)),
      line("Direct MCP connection",stamp(op.route.at) + " · " + op.route.decision),
      line("Single-use gate armed",utc(event("armed").ts)));
    changes = node("h3","Grafana · Verified revisions");
    part(changes);
    for (const v of revisions) part(line("v"+v.version+" · "+stamp(v.created), v.message));
    part(node("h3","Time since the 90-second budget started"));
    for (const g of op.gate) part(line(g.uid + " · " + g.result, sec(g.atMs,3)));
    part(line("Gate closed", sec(op.closeAtMs,3)), line("Rollback began", sec(op.revokeAtMs,3)),
      line("Time to restore", sec(restored.rollbackMs,3)), line("Restored at", utc(restored.ts) + " UTC"),
      line("Sandbox cleanup", "v" + op.cleanup.version + " · " + op.cleanup.grants + " tool grants"));
  } else {
    const {request:r, receipt} = current.item;
    part(node("h3", current.title), node("p", stories[current.id][1]),
      line("Request → response",stamp(r.requested)+" → "+stamp(r.decided)),
      line("Recorded decision", r.decision));
    if (receipt) {
      part(line("Budget", receipt.ttl+" s"),line("Timer started",stamp(receipt.started)),
        line("Tool enabled",stamp(receipt.granted)),line("Rollback trigger",receipt.reason),
        line("Rollback began", sec(receipt.revoke_at_ms,3)), line("Time to restore",sec(receipt.rollback_ms,3)),
        line("Restored at",stamp(receipt.revoked)));
    } else part(line("Decision deadline", "1 s"), line("Tools added","0"));
  }
  part(node("h3","Baseline policy · v" + current.version),node("code",current.baseline),
       node("p","GET counters are sampled around each history call. Reference checks run outside those intervals."));
  current.probes.forEach((p,i) => {
    part(node("h3",names[p.stage]+" · v"+p.version), node("code",p.hash),line("CONFIG:LOADED",stamp(p.loaded)));
    const read = singleRead() ? history[i] : p;
    if (scoped()) part(line("Dashboard",read.uid));
    part(line(p.read.tool, stamp(p.read.at) + " · OpenShell " + p.read.decision));
    if (scoped() && p.read.decision === "allow") part(line("ClawTrim", read.reason));
    part(line("History result", "HTTP " + p.read.status),line("Grafana GET counter", p.before+" → "+p.after),
         line(p.write.tool, stamp(p.write.at)+" · "+p.write.decision+" · HTTP "+p.write.status));
  });
  show($("trace"));
  if (jump && changes) changes.scrollIntoView({block:"center"});
}
$("inspect").onclick = () => inspect();
$("compareTrace").onclick = () => inspect();
$("networkTrace").onclick = () => inspect();

async function matches(id, expected) {
  const bytes = new TextEncoder().encode($(id).textContent);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
  return Array.from(hash, byte => byte.toString(16).padStart(2,"0")).join("") === expected;
}
async function verifyRecordings() {
  return await matches("operatorData","__OPERATOR_SHA__") &&
         await matches("failureData","__CONTROLS_SHA__") &&
         await matches("comparisonData","__COMPARISON_SHA__") &&
         await matches("unusedData","__UNUSED_SHA__") &&
         await matches("operatorUnusedData","__OPERATOR_UNUSED_SHA__") &&
         await matches("networkData","__NETWORK_SHA__");
}
$("verify").onclick = async () => {
  show($("verification"));
  const status = $("integrity");
  status.dataset.state = "checking";
  status.textContent = "Checking embedded data…";
  try {
    const valid = await verifyRecordings();
    status.dataset.state = valid ? "verified" : "failed";
    status.textContent = valid ? "All 6 digests match · 9 recorded runs" :
      "Digest mismatch. Check the original files before relying on these results.";
  } catch {
    status.dataset.state = "unavailable";
    status.textContent = "Browser hashing unavailable. Run the command below to verify all recordings.";
  }
};
