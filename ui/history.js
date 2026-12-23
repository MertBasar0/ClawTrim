import { english, toggleLanguage } from "./lang.js";

const $ = (id) => document.getElementById(id);
const tr = (turkish, en) => english ? en : turkish;
const labels = {
  title: ["Geçici erişim", "Temporary access"],
  agent: ["Ajan", "Agent"],
  task: ["Görev", "Task"],
  permission: ["İzin talebi", "Permission request"],
  target: ["Hedef pano", "Dashboard"],
  scope: ["İzin, bu sandbox’taki tüm görünür panoların geçmişini kapsar. Yazma izni vermez.",
    "Access covers the history of every visible dashboard in this sandbox. Writes stay blocked."],
  revisions: ["Son iki değişiklik", "Latest two changes"],
  evidence: ["Erişim karşılaştırması", "Access comparison"],
  check: ["Ölçüm", "Measurement"],
  before: ["İzin öncesi", "Before"],
  during: ["İzin açıkken", "During"],
  after: ["Son kontrol", "Final check"],
  read: ["Sürüm geçmişi", "Version history"],
  hits: ["Grafana’ya ulaşan GET", "GETs reaching Grafana"],
  write: ["Yazma testi", "Write test"],
};
const paths = {
  full: "M8 4H4v4m12-4h4v4M4 16v4h4m8 0h4v-4",
  globe: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18M12 3c-6 5-6 13 0 18 6-5 6-13 0-18Z",
  shield: "M12 2q4 3 8 3v6q0 7-8 11-8-4-8-11V5q4 0 8-3ZM8.5 12l2.5 2.5 5-5",
  key: "M14 13a6 6 0 1 0-3-3L3 18v3h4l1-3h3v-2ZM16 7h.01",
  box: "M12 2 3 7v10l9 5 9-5V7L12 2M3 7l9 5 9-5M12 12v10",
  hash: "M10 3 6 21m12-18-4 18M4 9h17M3 15h17",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  ok: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M8 12l3 3 5-6",
  tick: "m5 12 4 4 10-10",
  lock: "M5 10h14v11H5ZM8 10V7a4 4 0 0 1 8 0v3M12 15v2",
  open: "M5 10h14v11H5ZM8 10V7a4 4 0 0 1 8 0M12 15v2",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2",
  play: "M7 4v16l13-8Z", pause: "M8 5v14m8-14v14",
  repeat: "M3 11a9 9 0 1 1 2 7M3 5v6h6",
  no: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M6 6l12 12",
  warn: "M12 3 2 20h20ZM12 9v4m0 3v.1",
  history: "M3 11a9 9 0 1 1 2 7M3 5v6h6M12 7v5l4 2",
};
function icon(name) {
  const i = document.createElement("i");
  // Only fixed application paths are used as markup. All event data is plain text.
  i.innerHTML = '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="' + paths[name] + '"/></svg>';
  return i;
}
function label(node, name, text) {
  node.replaceChildren(icon(name), document.createTextNode(text));
}
function fact(id, name, text, style = "") {
  const node = $(id);
  node.className = "fact " + style;
  label(node, name, text);
}
document.querySelectorAll("[data-icon]").forEach((n) => n.replaceWith(icon(n.dataset.icon)));
function language() {
  document.documentElement.lang = english ? "en" : "tr";
  $("lang").querySelector("span").textContent = tr("TR", "EN");
  $("full").ariaLabel = tr("Tam ekran", "Full screen");
  document.title = "ClawTrim · " + tr(...labels.title);
  document.querySelectorAll("[data-tr]").forEach((n) => n.textContent = tr(...labels[n.dataset.tr]));
}
let state = {phase:"idle", events:[], saved:false, pending:null};
// The live views share the player and transport. Each approval belongs to one
// endpoint. A mismatch between route and page must never open another grant.
const scoped = document.documentElement.hasAttribute("data-single");
if (location.pathname !== (scoped ? "/single" : "/history")) throw new Error("Wrong approval route");
const api = scoped ? "/api/single/" : "/api/history/";
const single = scoped ? await import("./single.js") : null;
if (single) Object.assign(labels, single.labels);
let online = false, pendingPost = null, warning = "", playback = null;
let anchor = 0, expired = false;
const now = () => state.now + (performance.now() - anchor) / 1000;
const fmtTime = (n) => [Math.floor(n / 60), n % 60].map(k => String(k).padStart(2, "0")).join(":");
const duration = (ms) => (ms / 1000).toLocaleString(english ? "en" : "tr", {
  minimumFractionDigits:2, maximumFractionDigits:2,
}) + tr(" sn", " s");
function context() {
  const events = playback ? state.events.slice(0, playback.count) : state.events;
  const get = (type, stage) => events.find(e => e.type === type && (!stage || e.stage === stage));
  const req = get("request"), active = get("active"), decision = get("decision")?.decision;
  const phase = playback ? "recorded" : state.phase;
  const running = phase === "running", recorded = phase === "recorded";
  const clock = playback ? playback.time : recorded ? events.at(-1)?.ts : now();
  const remaining = (e) => Math.max(0, Math.ceil(e.until - clock));
  const revoked = get("revoked"), revoking = get("revoking");
  return {phase, running, recorded, events, setup:get("setup"), req, decision, active, revoked, revoking,
    before:get("read","before"), during:get("read","during"), after:get("read","after"),
    prior:get("diagnosis","before"), post:get("diagnosis","after"), ended:get("closed"),
    waiting:!!req && !decision, denied:["declined","timeout"].includes(decision),
    remaining:active && !revoking && !revoked ? remaining(active) : req && !decision ? remaining(req) : 0};
}

function status(c) {
  if (!online && !playback) return tr("Bağlantı bekleniyor", "Reconnecting");
  if (playback) return tr("Kayıt oynatılıyor", "Playing recording");
  if (c.recorded) return tr("Doğrulanmış kayıt", "Verified recording");
  if (c.phase === "failed") return tr("Doğrulama başarısız", "Verification failed");
  if (c.invalidScope) return tr("Kapsam uyuşmuyor", "Scope mismatch");
  if (single && c.phase === "unused") return c.confirmedUnused
    ? tr("Geri alma doğrulandı", "Revocation verified") : tr("Doğrulanamadı", "Unverified");
  if (c.phase === "verified" && c.ended?.verified) return tr("Doğrulandı", "Verified");
  if (c.denied) return c.decision === "timeout" ? tr("Onay süresi doldu", "Request expired") : tr("Reddedildi", "Declined");
  if (!c.running) return tr("Hazır", "Ready");
  if (c.ended) return tr("Ortam kapatılıyor", "Closing lab");
  if (c.after) return tr("Son doğrulama", "Final verification");
  if (c.revoked) return tr("Erişim sınanıyor", "Testing access");
  if (c.revoking) return tr("Geri alınıyor", "Revoking");
  if (single && c.active && c.remaining) return single.status(c, tr);
  if (c.active) return c.remaining ? tr("İzin etkin", "Grant active") : tr("Doğrulanıyor", "Checking status");
  if (c.decision) return tr("İzin uygulanıyor", "Applying grant");
  if (c.waiting) return c.remaining ? tr("Onay gerekiyor", "Approval required") : tr("Süre doldu", "Time elapsed");
  if (c.setup) return tr("İlk kontrol", "Baseline check");
  return tr("Ortam hazırlanıyor", "Starting lab");
}

function description(c) {
  if (warning) return warning;
  if (!online && !playback) return tr("Son bilinen durum gösteriliyor. Karar vermek için bağlantı gerekiyor.",
    "Showing the last known state. Decisions require a connection.");
  if (c.invalidScope) return tr("Talep bu ekrandaki izinle uyuşmuyor. Onay devre dışı.",
    "The request does not match the displayed permission. Approval is disabled.");
  if (single && c.trigger) return single.description(c, tr);
  if (c.phase === "failed") {
    if (state.error === "startup") return tr("Laboratuvar başlatılamadı. Başka bir koşunun etkin olup olmadığını kontrol edin.",
      "Could not start the lab. Check for another active run.");
    if (!c.prior) return tr("İlk Grafana görevi doğrulanamadı. Ek izin açılmadı.",
      "The initial Grafana task could not be verified. No grant was issued.");
    if (!c.before) return tr("İlk erişim kontrolü tamamlanamadı. Ek izin açılmadı.",
      "The initial access check could not finish. No grant was issued.");
    return tr("Koşu doğrulanamadı. Son onaylanmış ölçümler gösteriliyor.",
      "Run not verified. Showing the last confirmed measurements.");
  }
  if (c.running && !c.setup) return tr("İzole OpenShell ortamı ve yerel model başlatılıyor…", "Starting isolated OpenShell sandbox and local model…");
  if (c.running && !c.prior) return tr("OpenClaw ilk görevde eksik veri kaynaklarını arıyor…", "OpenClaw is checking the initial task for missing data sources…");
  if (c.running && !c.before) return tr("Ajan mevcut izinlerle geçmişi okumayı deniyor…", "The agent is trying to read history under the original policy…");
  if (c.running && c.after) return tr("İlk görev yeniden çalıştırılıyor ve kanıtlar denetleniyor…", "Rechecking the original task and auditing evidence…");
  if (c.denied) return tr("Ek izin verilmedi. Başlangıç politikası korundu.", "No extra access was granted. The original policy stayed in place.");
  if (c.revoked && !c.after) return tr("Ajan geri alma sonrasında aynı okumayı yeniden deniyor…", "The agent is repeating the same read after rollback…");
  if (single) return single.description(c, tr);
  if (c.active && !c.revoking && !c.revoked) return tr("Ajan geçmişi okuyor. Görev bitince izin otomatik geri alınacak.",
    "The agent is reading history. Access will be revoked on completion.");
  if (c.waiting) return tr("İlk okuma engellendi. Ek erişim için operatör kararı gerekiyor.", "The first read was blocked. Additional access needs operator approval.");
  return tr("Grafana pano geçmişi için tek bir ek okuma izni", "One additional read permission for Grafana dashboard history");
}

function drawClock(c) {
  const ticking = c.phase !== "failed" && (c.waiting || (c.active && !c.revoking && !c.revoked));
  const time = ticking ? c.remaining : 0;
  const ratio = ticking ? time / (c.waiting ? 180 : c.req.ttl) : c.revoking && !c.revoked ? 0 : 1;
  $("timer").textContent = !ticking && !c.revoked && !c.denied && !c.revoking ? "--:--" : fmtTime(time);
  $("arc").style.strokeDasharray = "1.3 .7 ".repeat(Math.min(60, Math.ceil(ratio * 60))) + "0 120";
}
function gate(c) {
  const blocked = c.decision === "timeout" ? tr("Onay süresi doldu", "Request expired") : tr("Talep reddedildi", "Request declined");
  const stale = !online && !playback || c.phase === "failed";
  let name = "lock", caption = tr("Ek izin yok", "No extra grant"), title = tr("Erişim kapalı", "Access closed");
  let note = tr("En fazla 90 sn sonra geri alma", "Rollback starts within 90 s");
  if (c.revoked) {
    title = tr("İzin geri alındı", "Access revoked");
    caption = tr("Erişim kapalı", "Access closed");
    note = tr("Politika geri yüklendi · ", "Policy restored · ") + duration(c.revoked.rollbackMs);
  } else if (stale && (c.active || c.decision === "approved" || c.revoking)) {
    name = "warn"; caption = tr("Son durum", "Last known");
    title = tr("Geri alma doğrulanmadı", "Revocation unconfirmed");
    note = tr("Canlı kanıt yok", "Live evidence unavailable");
  } else if (c.phase === "failed") {
    title = tr("Kontrol durduruldu", "Check stopped");
    note = tr("Ek izin açılmadı", "No grant issued");
  } else if (c.revoking || (c.active && !c.remaining)) {
    name = "history"; caption = tr("Kontrol", "Checking");
    title = c.revoking ? tr("İzin geri alınıyor", "Revoking access") : tr("Süre doldu", "Time elapsed");
    note = tr("Politika doğrulaması bekleniyor", "Waiting for policy confirmation");
  } else if (c.active) {
    name = "open"; title = tr("Geçici izin etkin", "Temporary grant active");
    caption = tr("Kalan süre", "Time left");
    note = tr("Görev bitince veya süre dolunca", "Until task completion or expiry");
  } else if (c.waiting) {
    name = "clock"; caption = tr("Onay süresi", "To decide");
    title = c.remaining ? tr("Karar bekleniyor", "Awaiting decision") : tr("Süre doldu", "Time elapsed");
    note = tr("Onaydan sonra en fazla 90 sn", "90 s window after approval");
  } else if (c.denied) {
    title = tr("İzin açılmadı", "No grant issued"); note = blocked;
  } else if (c.decision) {
    name = "clock"; title = tr("İzin uygulanıyor", "Applying grant"); note = tr("OpenShell doğrulaması bekleniyor", "Waiting for OpenShell");
  } else if (!c.before) {
    title = tr("Başlangıç politikası", "Baseline policy"); caption = tr("Hazırlık", "Baseline");
    note = tr("3 okuma izni", "3 read permissions");
  }
  $("dialIcon").replaceChildren(icon(name));
  $("timerCaption").textContent = caption;
  $("revokeState").textContent = title;
  $("leaseNote").textContent = note;
  drawClock(c);
}

function request(c) {
  const heading = document.querySelector('[data-tr="permission"]');
  heading.textContent = !c.req || c.invalidScope ? tr(...labels.permission) : c.agentReason
    ? tr("İzin talebi · OpenClaw yazdı", "Access request · written by OpenClaw")
    : tr("İzin talebi · ClawTrim hazırladı", "Access request · prepared by ClawTrim");
  $("uid").textContent = c.setup?.uid || "—";
  const show = c.waiting && c.running && c.remaining > 0 && !c.invalidScope;
  const actionable = show && online && state.pending && !pendingPost && !warning;
  $("controls").hidden = !show;
  $("approve").disabled = $("decline").disabled = !actionable;
  label($("approve"), "tick", single ? tr("Bir kez izin ver", "Allow once") : tr("90 sn için onayla", "Approve for 90 s"));
  $("decline").textContent = tr("Reddet", "Decline");
  $("requestState").hidden = show;
  if (c.invalidScope) fact("requestState", "warn", tr("Kapsam uyuşmuyor", "Scope mismatch"), "bad");
  else if (c.denied) fact("requestState", "no", c.decision === "timeout" ? tr("Yanıt gelmedi", "No response") : tr("Reddedildi", "Declined"), "wait");
  else if (c.decision) {
    const scripted = c.setup.mode.endsWith("test");
    const approval = scripted ? tr("Test onayı", "Test approval") : tr("Operatör onayı", "Operator approval");
    fact("requestState", "ok", approval + " · " + c.req.ttl + tr(" sn", " s"), "good");
  } else if (c.phase === "failed") fact("requestState", "no", tr("Talep kapalı", "Request closed"), "bad");
  else if (c.waiting) fact("requestState", "clock", tr("Karar bekleniyor", "Awaiting decision"), "wait");
  else fact("requestState", "lock", c.before ? tr("İlk okuma engellendi", "Initial read blocked") : tr("Önce erişim sınanacak", "Initial read required"));
}
function result(c) {
  const box = $("versions");
  box.replaceChildren();
  if (c.during) {
    for (const item of c.during.versions) {
      const row = document.createElement("div"), number = document.createElement("b");
      const text = document.createElement("p"), stamp = document.createElement("time");
      row.className = "revision";
      number.textContent = "v" + item.version;
      stamp.dateTime = item.created;
      stamp.textContent = item.created.slice(0, 19).replace("T", "  ") + " UTC";
      text.append(document.createTextNode(item.message), stamp);
      row.append(number, text);
      box.append(row);
    }
    fact("result","ok", tr("2/2 sürüm doğrulandı", "2/2 revisions verified"),"good");
    return;
  }
  const empty = document.createElement("div");
  empty.className = "empty";
  empty.append(icon(c.active ? "history" : "lock"), c.phase === "failed"
    ? tr("Doğrulanmış sürüm sonucu yok.", "No verified revision result.")
    : c.active
    ? tr("Sürümler Grafana ile karşılaştırılıyor…", "Checking revisions against Grafana…")
    : c.denied ? tr("İzin verilmediği için geçmiş okunmadı.", "History was not read. No grant was issued.")
    : tr("Sürüm geçmişi için ek izin gerekiyor.", "Reading version history needs an additional grant."));
  box.append(empty);
  if (c.phase === "failed" && !c.before) return fact("result", "no", tr("Görev durduruldu", "Task stopped"), "bad");
  fact("result", c.before ? "no" : "clock", c.before ? tr("İlk okuma · HTTP 403", "Initial read · HTTP 403")
    : tr("Görev bekliyor", "Waiting for task"), c.before ? "bad" : "");
}

function progress(c) {
  const steps = $("steps");
  steps.replaceChildren();
  const names = tr(["Talep","Onay","Okuma","Geri alma","Kontrol"], ["Request","Approval","Read","Revoke","Check"]);
  const completed = [c.req,c.decision,c.during,c.revoked,c.after && c.post && c.ended];
  const pending = completed.findIndex((value, i) => !value && (!c.denied || i > 3));
  names.forEach((name, i) => {
    const entry = document.createElement("li");
    if (c.denied && [1,2,3].includes(i)) {
      entry.className = "skipped";
      entry.append(icon("no"));
    } else if (completed[i]) {
      entry.className = "done";
      entry.append(icon("tick"));
    } else {
      if (i === pending && c.phase !== "failed") entry.className = "current";
      const number = document.createElement("i");
      number.textContent = i + 1;
      entry.append(number);
    }
    entry.append(name);
    steps.append(entry);
  });
}

function evidence(c) {
  [c.before, c.during, c.after].forEach((row, i) => {
    for (const field of ["read","hits","write"]) {
      const cell = $(field).cells[i + 1];
      cell.className = !row ? "muted" : "";
      if (!row) {
        cell.textContent = c.denied && i === 1 ? tr("Atlandı","Skipped") : "—";
      } else if (field === "hits") cell.textContent = row.hits;
      else {
        const http = row[field === "read" ? "status" : "write"];
        const tag = document.createElement("span");
        tag.className = "http " + (http === 403 ? "block" : "good");
        label(tag, http === 403 ? "lock" : "tick", "HTTP " + http);
        cell.replaceChildren(tag);
      }
    }
  });
  $("diagnoses").textContent = c.prior ? tr("İlk görev · ", "Original task · ") + c.prior.findings +
    (c.post ? " → " + c.post.findings : "") + tr(" bulgu", " findings") : "";
  $("runtime").textContent = c.setup?.sandbox || tr("İzole laboratuvar", "Isolated lab");
  const applied = c.revoked || c.active || c.setup;
  $("policy").textContent = applied ? tr("Politika", "Policy") + " v" + applied.version +
    " · " + applied.hash.slice(0,12) : tr("Politika bekleniyor", "Waiting for policy");
  $("policy").title = applied?.hash || "";
  $("runtime").title = c.setup?.session || "";
  const mode = c.setup?.mode || "";
  $("source").textContent = mode.endsWith("test") ? tr("Betikli test", "Scripted test")
    : mode === "terminal" ? tr("Terminal kararı", "Terminal decision")
    : c.setup ? tr("Tarayıcı", "Browser") : "";
  if (c.setup) $("source").textContent += " · " + c.setup.run.slice(-8);
}

function render() {
  const c = liveContext();
  expired = c.remaining <= 0;
  const attention = c.phase === "failed" || !online || c.denied || c.invalidScope ||
    (c.phase === "unused" && !c.confirmedUnused);
  document.documentElement.style.setProperty("--accent", attention ? "var(--red)" :
    c.waiting || c.revoking && !c.revoked ? "var(--amber)" : c.active && !c.revoked ? "var(--lav)" : "var(--mint)");
  $("connection").dataset.online = online;
  $("connection").querySelector("span").textContent = online ? tr("Bağlı","Connected") : tr("Bağlantı yok","Offline");
  $("badge").dataset.state = c.phase;
  $("badge").textContent = status(c);
  $("info").textContent = description(c);
  $("info").dataset.error = !online || !!warning || c.phase === "failed" || c.invalidScope;
  const restore = ["failed","timeout","declined"].includes(state.phase);
  const paused = playback?.paused;
  label($("replay"), restore ? "history" : playback ? paused ? "play" : "pause" : "repeat",
    restore ? tr("Kayda dön","Restore replay") : playback ? paused ? tr("Devam","Resume") : tr("Duraklat","Pause")
      : tr("Kaydı oynat","Replay"));
  label($("run"),"play", c.running ? tr("Çalışıyor…","Running…") : tr("Canlı çalıştır","Run live"));
  $("replay").disabled = !online || !state.saved || c.running || !!pendingPost;
  $("run").disabled = !online || c.running || !!pendingPost;
  request(c);
  result(c);
  if (single) {
    $("scenario").disabled = $("run").disabled || !!playback;
    single.render(c, {tr, icon, label, duration, connected:online || !!playback});
    drawClock(c);
  } else {
    gate(c);
    progress(c);
    evidence(c);
  }
}

function liveContext() {
  const c = context();
  if (single) single.enrich(c, playback?.time ?? (c.recorded ? c.events.at(-1)?.ts : now()), state.scenario);
  c.invalidScope = c.waiting && (!Number.isFinite(c.req.until) ||
    (single ? !single.matches(c) : c.req.ttl !== 90 || "uses" in c.req || "reason" in c.req));
  return c;
}

async function post(action) {
  if (!online || pendingPost || playback) return;
  const headers = {"X-ClawTrim":"1"};
  if (action === "approve" || action === "decline") {
    const c = liveContext();
    if (!state.pending || !c.waiting || c.invalidScope || !c.remaining || !c.running) return;
    headers["X-ClawTrim-Request"] = state.pending;
  }
  const sent = state;
  pendingPost = action;
  warning = "";
  render();
  try {
    const reply = await fetch(api + action, {method:"POST", headers});
    if (!reply.ok) throw new Error("rejected");
  } catch {
    if (state === sent) {
      pendingPost = null;
      warning = action.startsWith("run") ? tr("Başlatılamadı. Diğer koşunun bitmesini bekleyin.", "Could not start. Check for another run.")
        : tr("İstek artık geçerli olmayabilir. Sayfayı yenileyin.", "The request may be stale. Refresh to check its status.");
      render();
    }
  }
}

// In replay, time moves between the actual recorded timestamps. Give short transitions
// enough screen time to read. A replay never receives a decision token.
function replay() {
  if (["failed","timeout","declined"].includes(state.phase)) return post("restore");
  if (playback) {
    playback.paused = !playback.paused;
    playback.last = performance.now();
  } else if (state.events.length && state.phase !== "running") {
    playback = {count:1, time:state.events[0].ts, elapsed:0, last:performance.now(), paused:false};
  }
  render();
}
function tick() {
  if (playback) {
    if (playback.paused) return;
    const {count} = playback;
    const current = state.events[count - 1], next = state.events[count];
    const span = Math.min(3600, Math.max(950, (next.ts - current.ts) * 135));
    const t = performance.now();
    playback.elapsed += t - playback.last;
    playback.last = t;
    if (playback.elapsed >= span) {
      playback.count++;
      playback.elapsed = 0;
      playback.time = next.ts;
      if (playback.count === state.events.length) playback = null;
      render();
      return;
    }
    playback.time = current.ts + (next.ts - current.ts) * playback.elapsed / span;
  }
  const c = liveContext();
  if (c.waiting || c.active && !c.revoking && !c.revoked) {
    if (!expired && c.remaining <= 0) render();
    else drawClock(c);
  }
}
$("lang").onclick = () => { toggleLanguage(); language(); render(); };
$("full").onclick = () => {
  const task = document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen();
  task.catch(() => {});
};
$("replay").onclick = replay;
$("run").onclick = () => {
  const action = single ? single.runAction() : "run";
  if (action) {
    playback = null;
    post(action);
  }
};
$("approve").onclick = () => post("approve");
$("decline").onclick = () => post("decline");
language();
render();
const stream = new EventSource(api + "events");
stream.onmessage = (event) => {
  state = JSON.parse(event.data);
  if (single) $("scenario").value = state.scenario ?? state.events[0]?.scenario ?? "normal";
  anchor = performance.now();
  online = true;
  pendingPost = playback = null;
  warning = "";
  render();
};
stream.onerror = () => { online = false; render(); };
setInterval(tick, 150);
