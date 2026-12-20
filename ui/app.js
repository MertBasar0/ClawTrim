import { t, english, toggleLanguage, embedded } from "./lang.js";
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];
const icons = {
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  globe:
    '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',
  full: '<path d="M3 9V4h5m8 0h5v5M3 15v5h5m8 0h5v-5"/>',
  shrink: '<path d="M8 3v5H3m18 0h-5V3m0 18v-5h5M3 16h5v5"/>',
  arrow: '<path d="M4 12h16m-6-6 6 6-6 6"/>',
  right: '<path d="m9 6 6 6-6 6"/>',
  down: '<path d="M12 3v17m-6-6 6 6 6-6"/>',
  x: '<path d="m6 6 12 12M18 6 6 18"/>',
  ok: '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
  check: '<path d="m5 12 4 4 10-10"/>',
  sliders:
    '<path d="M3 6h3m5 0h10M3 12h10m5 0h3M3 18h4m5 0h9"/><circle cx="8.5" cy="6" r="2.25"/><circle cx="15.5" cy="12" r="2.25"/><circle cx="9.5" cy="18" r="2.25"/>',
  chart: '<rect x="3" y="3" width="18" height="18" rx="4"/><path d="M8 16v-4m4 4V8m4 8v-6"/>',
  shield: '<path d="M12 2q4 3 8 3v6q0 7-8 11-8-4-8-11V5q4 0 8-3Z"/><path d="m9 9 6 6m0-6-6 6"/>',
  expand: '<path d="M6 18 18 6M7 6h11v11"/>',
  pulse: '<path d="M2 12h5l3-9 4 18 3-9h5"/>',
  download: '<path d="M12 3v12m-5-5 5 5 5-5M4 15v4q0 2 2 2h12q2 0 2-2v-4"/>',
  play: '<path fill="currentColor" d="m6.5 4 13 8-13 8Z"/>',
  replay: '<path d="M3 11a9 9 0 1 1 2 7M3 5v6h6"/>',
  pause: '<path stroke-width="4" d="M8 5v14M16 5v14"/>',
  stop: '<rect fill="currentColor" x="5" y="5" width="14" height="14" rx="2"/>',
  folder:
    '<path d="M3 7V5q0-1 2-1h5l2 3h7q2 0 2 2v9q0 2-2 2H5q-2 0-2-2V7Z"/><path d="M12 11v5m-2.5-2.5h5"/>',
  hash: '<path d="M10 3 6 21M18 3l-4 18M4 9h17M3 15h17"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/>',
  search: '<circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/>',
  warn: '<circle cx="12" cy="12" r="9"/><path d="M12 7v6m0 3v.1"/>',
};
const icon = (key) =>
  '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">' + icons[key] + "</svg>";
const esc = (value) =>
  String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
const html = (selector, value) => {
  const el = $(selector);
  if (el.innerHTML !== value) el.innerHTML = value;
};
const text = (selector, value) => {
  $(selector).textContent = value;
};
const button = (id, name, key) => html(id, icon(name) + esc(t(key)));
const clock = (ts) => new Date(ts * 1000).toLocaleTimeString("en-GB", { hour12: false });
const date = (ts) =>
  new Date(ts * 1000).toLocaleDateString(english ? "en-GB" : "tr-TR", {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
const tag = (value, cls = "good") => '<span class="tag ' + cls + '">' + value + "</span>";
const inline = (label, value) =>
  '<span class="inline"><span>' + label + "</span><span>" + value + "</span></span>";
const keyValue = (k, v) => inline(t(k), esc(v));
const code = (str) => "<code>" + esc(str) + "</code>";
const last = (events, type) => events.findLast((e) => e.type === type);
let state = { phase: "idle", events: [], candidates: [] };
let playing = null,
  connected = false,
  pending = false,
  detail = "",
  selected = null,
  filter = "";
let view;

$$("[data-icon]").forEach((el) => (el.outerHTML = icon(el.dataset.icon)));
$$(".rail").forEach((el, i) => {
  const trail = el.cloneNode(false);
  trail.setAttribute("class", "trail");
  trail.setAttribute("pathLength", "100");
  trail.setAttribute("stroke-dashoffset", String(12 * i));
  el.after(trail);
});

function snapshot() {
  const events = playing ? state.events.slice(0, playing.index) : state.events;
  const trials = events.filter((e) => e.type === "trial");
  const subsets = trials.filter((e) => ["search", "baseline"].includes(e.stage));
  const passes = subsets.filter((e) => e.status === "PASS");
  const agent = last(events, "agent"),
    turn = last(events, "task"),
    min = last(events, "minimum");
  const guard = last(events, "guard"),
    tick = events.at(-1);
  const calls = events.filter((e) => e.type === "mcp" && e.stage === agent?.stage);
  const active = ["running", "stopping"].includes(state.phase);
  const final = !playing && ["verified", "recorded"].includes(state.phase);
  const error = ["failed", "stopped"].includes(state.phase);
  const phase = playing ? (playing.paused ? "paused" : "replaying") : state.phase;
  const best = passes.reduce((a, b) => (!a || a.length > b.grants.length ? b.grants : a), null);
  const space = 2 ** state.candidates.length;
  return {
    events,
    trials,
    subsets,
    passes,
    min,
    guard,
    tick,
    agent,
    turn,
    calls,
    active,
    final,
    error,
    phase,
    best,
    space,
  };
}

function progress() {
  const { tick, phase, agent, min, trials, space, subsets } = view;
  if (!connected) return t("reconnect");
  if (phase === "stopping") return t("stoppingNote");
  if (phase === "failed") return t(agent?.stage === "demo-A" ? "demoFailed" : "failure");
  if (phase === "stopped") return t("cancelNote");
  if (phase === "idle") return t("newRun");
  if (!tick) return t("loading");
  if (view.final) {
    const ts = tick.ts;
    return [t(phase === "recorded" ? "recorded" : "saved"), date(ts), clock(ts)].join("  ·  ");
  }
  if (tick.type === "trial") {
    const checks = trials.filter((e) => e.stage === "ablation").length;
    return subsets.length === space
      ? t("needed") + " · " + checks + "/" + (view.best?.length ?? "—")
      : t("scan") + " · " + subsets.length + "/" + space;
  }
  if (tick.type === "done" && tick.mode === "demo") return t("stoppingNote");
  if (tick.type === "agent" || tick.type === "mcp") return t(agent.stage);
  if (tick.type === "access" || (tick.type === "guard" && tick.actor === "probe"))
    return t("probe") + " · " + t(tick.stage);
  if (min) return t("checking") + " · " + t(tick.mode === "demo" ? "demo" : "minimum");
  return t(tick.type === "ready" ? "ready" : "loading");
}

function toolbar() {
  const { phase, final, active, error } = view;
  const badge = $("#badge");
  badge.className =
    "tag " + (error || !connected ? "bad" : final ? "good" : active ? "live" : "neutral");
  badge.innerHTML = !connected
    ? icon("warn") + t("offline")
    : (final ? icon("ok") : error ? icon("warn") : '<i class="dot"></i>') +
      t(final ? "verified" : phase);
  text("#meta", progress());
  $("#connection").classList.toggle("offline", !connected);
  text("#connection span", t(embedded ? "standalone" : connected ? "online" : "offline"));
  $("#replay").hidden = active || phase === "idle" || (error && !state.saved);
  $("#replay").disabled = pending;
  if (playing)
    button("#replay", playing.paused ? "play" : "pause", playing.paused ? "resume" : "pause");
  else button("#replay", "replay", error ? "restore" : "replay");
  $("#run").hidden = !!embedded && !playing;
  $("#run").disabled = $("#run").hidden || !connected || pending || phase === "stopping";
  $("#run").classList.toggle("halt", active || !!playing);
  if (!$("#run").hidden)
    button("#run", active || playing ? "stop" : "play", playing ? "end" : active ? "stop" : "run");
  $("#download").hidden = !final || !connected;
  timer();
}
function timer() {
  if (!view) return;
  const seconds = Math.max(0, Math.floor(Date.now() / 1000 - state.started));
  text(
    "#timer",
    view.active
      ? " · " + Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0")
      : playing
        ? " · " + playing.index + "/" + state.events.length
        : "",
  );
}
function diagram() {
  const { calls, events, active } = view;
  const ready = last(events, "ready");
  const allowed = calls.filter((e) => e.decision === "allow").length,
    blocked = calls.length - allowed;
  text("#model", ready?.model || "—");
  text("#engine", t("mcpLayer") + (ready ? " · v" + ready.openshell : ""));
  text("#grafVersion", ready ? "v" + ready.grafana : "—");
  text("#callCount", calls.length + " " + t("calls"));
  text("#allowCount", allowed + " " + t("allowed"));
  text("#denied", blocked ? blocked + " " + t("denied") : "");
  const updating = playing ? !playing.paused : connected && active && state.phase === "running";
  $("#flow").classList.toggle("streaming", !!updating && view.tick?.type === "mcp");
  text("#traffic", t("session") + (view.agent ? " · " + t(view.agent.stage) : ""));
  $("#traffic").hidden = !!view.final;
  $("#flow").classList.toggle("breach", blocked > 0);
  $$(".link").forEach((link) => {
    link.classList.toggle("lit", allowed > 0);
    link.querySelectorAll(".rail").forEach((path, n) => {
      path.classList.toggle("lit", n < allowed || (n === 4 && blocked > 0));
    });
  });
}

function cards() {
  const { subsets, space, passes, min, turn, agent, guard, calls, best } = view;
  const max = state.candidates.length,
    n = min?.grants.length ?? best?.length;
  const pct = n == null ? 0 : Math.round((100 * (max - n)) / max);
  const reduced = !pct
    ? ""
    : tag(icon("down") + (english ? pct + "%" : "%" + pct), min ? "good" : "neutral");
  $("#permit").title = t(min ? "minimum" : "candidates");
  html(
    "#permit",
    '<b class="before">' +
      (max || "—") +
      "</b>" +
      icon("arrow") +
      "<b>" +
      (n ?? "—") +
      "</b>" +
      reduced,
  );
  const segments = Array.from(
    { length: space },
    (_, i) => '<i class="' + (subsets[i]?.status || "") + '"></i>',
  ).join("");
  const counts =
    '<span class="legend"><span class="passed">' +
    passes.length +
    " " +
    t("pass").toLocaleLowerCase(english ? "en" : "tr") +
    '</span><span class="rejected">' +
    (subsets.length - passes.length) +
    " " +
    t("no").toLocaleLowerCase(english ? "en" : "tr") +
    "</span></span>";
  html(
    "#permBody",
    inline(t("combo"), "<strong>" + subsets.length + " / " + space + "</strong>") +
      '<span class="segments">' +
      segments +
      "</span>" +
      counts,
  );
  const pendingTurn = agent && agent.stage !== turn?.stage;
  const findings = turn?.findings || [];
  html(
    "#taskMetric",
    turn
      ? "<b>" +
          (turn.reported ?? findings.length) +
          "<small> / " +
          findings.length +
          "</small></b>" +
          tag(
            icon("check") + t(pendingTurn ? "latest" : "checked"),
            pendingTurn ? "neutral" : "good",
          )
      : '<strong class="waiting">' + t(agent ? "active" : "wait") + "</strong>",
  );
  html(
    "#findings",
    turn
      ? findings.map((f) => inline(icon("ok") + esc(f.panel), code(f.datasource_uid))).join("")
      : placeholder(agent ? t(agent.stage) : t("unknown")),
  );
  const agentGuard = guard?.actor === "agent",
    denied = calls.some((c) => c.decision === "deny");
  const awaitingAgent = agent?.stage === "demo-A" && !agentGuard;
  const provisional = awaitingAgent && denied;
  const waitLabel = view.error ? "unconfirmed" : provisional ? "checking" : "wait";
  html(
    "#write",
    awaitingAgent || !guard
      ? '<strong class="waiting">' + t(waitLabel) + "</strong>"
      : "<strong>" + t("deny") + "</strong>" + tag("HTTP " + guard.status, "bad"),
  );
  html(
    "#protection",
    inline(icon("folder") + code(guard?.tool || "create_folder"), "") +
      inline(t("actor"), t(agentGuard || awaitingAgent ? "agent" : guard ? "probe" : "wait")) +
      '<span class="intact">' +
      (awaitingAgent
        ? icon("clock") + t(provisional ? "provisional" : "unknown")
        : guard
          ? icon("ok") + t("clean")
          : icon("lock") + t("unknown")) +
      "</span>",
  );
}
function placeholder(message) {
  return '<span class="placeholder">' + icon("clock") + esc(message) + "</span>";
}

const hits = (n) => esc(n) + " " + t(n === 1 ? "hit" : "hits");
function row(e) {
  const runs = {
    begin: [t("source"), t(e.mode) + " · " + t("start")],
    ready: ["ClawTrim", t("ready")],
    agent: ["OpenClaw", t(e.stage)],
    task: [
      "Grafana",
      t(e.stage) + " · " + e.findings?.length + " " + t("diagnosis").toLocaleLowerCase(),
    ],
    mcp: ["OpenShell", e.tool],
    access: [t("probe"), t("access") + " · " + t(e.stage)],
    guard: ["OpenShell", e.tool + " · " + t(e.actor === "agent" ? "agent" : "probe")],
    trial: [
      "ClawTrim",
      "#" +
        e.index +
        " · " +
        (e.stage === "restore" ? t("recovered") : t(e.stage)) +
        " · " +
        (e.blocked || e.grants?.length + " " + t("grants").toLocaleLowerCase()),
    ],
    minimum: ["ClawTrim", t("minimum") + " · " + e.grants?.length],
    done: ["ClawTrim", t(e.mode === "demo" ? "validated" : "completed")],
  };
  let [by, msg] = runs[e.type];
  const reject = e.type === "guard" || e.decision === "deny" || e.status === "FAIL";
  let result =
    e.type === "guard"
      ? "HTTP " + e.status
      : reject
        ? t("deny")
        : e.decision
          ? t("allow")
          : ["ready", "agent", "begin"].includes(e.type)
            ? ""
            : t("pass");
  if (e.type === "access") result = hits(e.reads.reduce((sum, read) => sum + read.hits, 0));
  return (
    '<div class="event ' +
    (reject ? "blocked" : "") +
    '"><time>' +
    clock(e.ts) +
    '</time><span class="who">' +
    by +
    '</span><span class="what">' +
    esc(msg) +
    '</span><span class="result">' +
    result +
    "</span></div>"
  );
}
function stream() {
  const events = view.events;
  $("#access").hidden = !last(events, "access");
  const tail = events.slice(-3).reverse();
  html("#tail", tail.length ? tail.map(row).join("") : placeholder(progress()));
  html(
    "#proof",
    icon("hash") +
      (view.min ? t("version") + " " + code(view.min.hash.slice(0, 12)) : t("proof")) +
      icon("right"),
  );
}
function accessTable() {
  const { events, final, error, min } = view;
  const probes = events.filter((e) => e.type === "access");
  if (!probes.length) return "";
  const tools = new Set(probes.flatMap((e) => e.reads.map((r) => r.tool)));
  const phases = [
    ["baseline", "before", state.candidates],
    ["minimum", "after", min?.grants],
    ["restored", "restored", state.candidates],
    ["retrimmed", "retrimmed", min?.grants],
  ].map(([stage, label, grants]) => ({
    label: t(label),
    grants,
    reads: probes.findLast((e) => e.stage === stage)?.reads,
    guard: events.findLast((e) => e.type === "guard" && e.stage === stage),
    task: events.findLast((e) => e.type === "task" && e.stage === stage + "-A"),
  }));
  const pending = '<span aria-label="' + t("unknown") + '">—</span>';
  const line = (label, cell) => {
    const cells = phases.map((phase) => "<td>" + (cell(phase) ?? pending) + "</td>").join("");
    return '<tr><th scope="row">' + label + "</th>" + cells + "</tr>";
  };
  const heading = phases.map(({ label, reads, grants }) => {
    const count = reads && grants ? grants.length + " " + t("grantCount") : "—";
    return '<th scope="col">' + label + "<small>" + count + "</small></th>";
  }).join("");
  const status = final
    ? tag(icon("ok") + t("verified"))
    : tag(t(error ? "unconfirmed" : "checking"), error ? "bad" : "neutral");
  let rows = "";
  for (const tool of tools) {
    rows += line(code(tool), ({ reads }) => {
      const read = reads?.find((r) => r.tool === tool);
      if (!read) return;
      return (
        tag("HTTP " + esc(read.http_status), read.decision === "allow" ? "good" : "bad") +
        "<small>" + hits(read.hits) + "</small>"
      );
    });
  }
  rows += line(code("create_folder") + "<small>" + t("denyRule") + "</small>", ({ guard }) =>
    guard && tag("HTTP " + esc(guard.status), "bad"),
  );
  rows += line(
    "OpenClaw<small>" + t("findings") + "</small>",
    ({ task }) => task && esc(task.reported) + " / " + task.findings.length,
  );
  return (
    inline(t("probe") + " · Grafana", status) +
    "<p>" + t("accessInfo") + "</p>" +
    '<table class="access-table" aria-labelledby="detailTitle"><thead><tr><th scope="col">' +
    t("method") + "</th>" + heading + "</tr></thead><tbody>" + rows + "</tbody></table>"
  );
}
function showDetail(which) {
  selected = null;
  filter = "";
  detail = which;
  drawDetail();
  $("#detail").showModal();
  if (which === "events") $("#filter").focus();
}
function drawDetail() {
  if (!detail) return;
  const { subsets, min, guard, turn, calls, events, space, passes, best } = view;
  const target = $("#detailBody"),
    position = target.scrollTop;
  const focusedTrial = document.activeElement?.dataset.index;
  text("#detailTitle", t(detail));
  let body = "";
  if (detail === "events") {
    if (!$("#filter")) {
      target.innerHTML =
        '<label class="filter">' +
        icon("search") +
        '<input id="filter" type="search"></label><div id="entries"></div>';
      $("#filter").oninput = (e) => {
        filter = e.target.value;
        drawDetail();
      };
    }
    $("#filter").placeholder = t("logFilter");
    $("#filter").setAttribute("aria-label", t("logFilter"));
    const records = events
      .slice()
      .reverse()
      .filter(
        (e) =>
          JSON.stringify(e).toLowerCase().includes(filter.toLowerCase()) ||
          row(e)
            .replace(/<[^>]+>/g, "")
            .toLowerCase()
            .includes(filter.toLowerCase()),
      );
    html("#entries", records.map(row).join("") || placeholder(t("empty")));
    return;
  }
  if (detail === "permissions") {
    const grants = min?.grants || best;
    const indexes = Array.from({ length: space }, (_, i) => {
      const trial = subsets[i];
      const result = !trial ? t("pending") : trial.blocked ? t("deny") : t("pass");
      const label = esc(
        [t("attempt") + " " + (i + 1), result, trial?.blocked].filter(Boolean).join(" · "),
      );
      return `<button class="cell ${trial?.status || ""}" data-index="${i}" ${trial ? "" : "disabled"}
          aria-label="${label}" title="${label}" aria-pressed="${selected === i}">${i + 1}</button>`;
    }).join("");
    const test = subsets[selected];
    body =
      "<p>" +
      t("searchInfo") +
      '</p><div class="matrix">' +
      indexes +
      "</div>" +
      inline(passes.length + " " + t("pass"), subsets.length - passes.length + " " + t("no")) +
      "<hr>";
    if (test) {
      body += inline(
        t("attempt") + " #" + test.index,
        tag(t(test.blocked ? "deny" : "pass"), test.blocked ? "bad" : "good"),
      );
      if (test.blocked) body += keyValue("blockedBy", test.blocked);
    }
    const tools = test?.grants || grants;
    if (tools)
      body += state.candidates
        .map((x) =>
          inline(
            code(x),
            tag(
              t(tools.includes(x) ? (test ? "in" : "kept") : test ? "out" : "removed"),
              tools.includes(x) ? "good" : "neutral",
            ),
          ),
        )
        .join("");
    else body += placeholder(t("pending"));
    if (min && !test)
      body += keyValue(
        "needed",
        view.trials.filter((e) => e.stage === "ablation" && e.status === "FAIL").length +
          "/" +
          grants.length,
      );
  } else if (detail === "access") {
    body = accessTable();
  } else if (detail === "grafana") {
    body = turn
      ? "<p>" +
        t("taskInfo") +
        "</p>" +
        keyValue("source", t(turn.stage)) +
        keyValue("panels", turn.panels) +
        keyValue("duration", (turn.duration_ms / 1000).toFixed(1) + " " + t("seconds")) +
        "<hr>" +
        inline(t("label"), t("issues")) +
        turn.findings
          .map((f) => inline(esc(f.panel) + " · " + code(f.dashboard_uid), code(f.datasource_uid)))
          .join("")
      : "";
  } else if (detail === "security") {
    if (guard)
      body =
        "<p>" +
        t("securityInfo") +
        "</p>" +
        keyValue("method", guard.tool) +
        keyValue("actor", t(guard.actor === "agent" ? "agent" : "probe")) +
        keyValue("rule", t("denyRule")) +
        keyValue("protocol", "MCP · L7 · HTTP 403");
    if (calls.length)
      body +=
        "<hr><h3>" +
        t("session") +
        "</h3>" +
        calls
          .map((e) =>
            inline(code(e.tool), tag(t(e.decision), e.decision === "deny" ? "bad" : "good")),
          )
          .join("");
  } else if (detail === "proof") {
    const ready = last(events, "ready");
    body = events
      .filter((e) => e.type === "begin")
      .map((e) => keyValue(e.mode, e.run))
      .join("");
    if (ready)
      body +=
        keyValue("agent", ready.model) +
        keyValue("OpenShell", ready.openshell) +
        keyValue("Grafana", ready.grafana);
    if (min) body += "<hr><h3>" + t("version") + "</h3>" + code(min.hash);
    body +=
      "<hr>" +
      events
        .filter((e) => e.type === "task")
        .map((e) =>
          keyValue(
            e.stage,
            (e.reported ?? e.findings.length) +
              "/" +
              e.findings.length +
              " · " +
              (e.duration_ms / 1000).toFixed(1) +
              " " +
              t("seconds"),
          ),
        )
        .join("");
  }
  target.innerHTML = body || placeholder(t("unknown"));
  if (focusedTrial !== undefined) {
    target.querySelector('[data-index="' + focusedTrial + '"]')?.focus({ preventScroll: true });
  }
  target.scrollTop = position;
}
function render() {
  view = snapshot();
  document.documentElement.lang = english ? "en" : "tr";
  text("#lang span", english ? "EN" : "TR");
  $$("[data-t]").forEach((el) => {
    el.textContent = t(el.dataset.t);
  });
  for (const [selector, key] of [
    ["#full", "fullscreen"],
    ["#close", "cancel"],
  ]) {
    $(selector).title = t(key);
    $(selector).setAttribute("aria-label", t(key));
  }
  toolbar();
  diagram();
  cards();
  stream();
  drawDetail();
  $("#error").hidden = true;
}

if (embedded) {
  state = JSON.parse(embedded.textContent);
  connected = true;
  $("#replay").classList.add("primary");
} else {
  const source = new EventSource("/api/events");
  source.onmessage = ({ data }) => {
    const next = JSON.parse(data);
    if (next.started !== state.started || next.phase !== state.phase) playing = null;
    connected = true;
    state = next;
    pending = false;
    render();
  };
  source.onerror = () => {
    connected = false;
    pending = false;
    render();
  };
}
async function action(name) {
  if (embedded) return;
  pending = true;
  toolbar();
  try {
    const response = await fetch("/api/" + name, {
      method: "POST",
      headers: { "X-ClawTrim": "1" },
    });
    if (!response.ok) throw Error();
  } catch {
    pending = false;
    toolbar();
    text("#error", t("error"));
    $("#error").hidden = false;
  }
}
$("#run").onclick = () => {
  if (playing) {
    playing = null;
    render();
  } else action(view.active ? "stop" : "run");
};
$("#replay").onclick = () => {
  if (view.error) return action("restore");
  if (playing) playing.paused = !playing.paused;
  else playing = { index: 1, paused: false, next: Date.now() + 500 };
  render();
};
setInterval(() => {
  if (!playing || playing.paused || playing.next > Date.now()) return;
  if (playing.index >= state.events.length) playing = null;
  else {
    const current = state.events[playing.index++];
    playing.next =
      Date.now() + (current.type === "trial" ? 105 : current.type === "mcp" ? 270 : 570);
  }
  render();
}, 60);
setInterval(timer, 500);
$("#lang").onclick = () => {
  toggleLanguage();
  render();
};
$("#full").onclick = async () => {
  if (document.fullscreenElement) await document.exitFullscreen();
  else await document.documentElement.requestFullscreen();
};
document.onfullscreenchange = () =>
  html("#full", icon(document.fullscreenElement ? "shrink" : "full"));
$$("[data-detail]").forEach((button) => (button.onclick = () => showDetail(button.dataset.detail)));
$("#detail").setAttribute("aria-labelledby", "detailTitle");
$("#close").onclick = () => $("#detail").close();
$("#detail").onclose = () => {
  detail = "";
  $("#detailBody").replaceChildren();
};
$("#detail").onkeydown = (e) => {
  if (e.key === "Escape") {
    e.preventDefault();
    $("#detail").close();
  }
};
$("#detail").onclick = (e) => {
  if (e.target.matches(".cell")) {
    const index = Number(e.target.dataset.index);
    selected = selected === index ? null : index;
    drawDetail();
    $('[data-index="' + index + '"]').focus({ preventScroll: true });
  }
  if (e.target === $("#detail")) {
    const r = e.target.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)
      e.target.close();
  }
};
render();
