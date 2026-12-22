// Joined with the dashboard's presentation functions by lab.export_history.
// Only recorded events drive this page. All times on the dial use the original clock.
const state = JSON.parse($("recording").textContent);
state.phase = "recorded";
const online = true; // No live data source. All events are present locally.
const stages = [
  ["request", "Talep", "Request", "request"],
  ["approval", "Onay", "Approval", "active"],
  ["read", "Okuma", "Read", "read", "during"],
  ["revoke", "Geri alma", "Revoke", "revoked"],
  ["check", "Kontrol", "Check", "closed"],
];
const counts = stages.map(([, , , type, stage]) =>
  state.events.findIndex(e => e.type === type && (!stage || e.stage === stage)) + 1);
let playback = null;

const steps = stages.map(([id], i) => {
  const li = document.createElement("li"), button = document.createElement("button");
  button.dataset.step = id;
  button.onclick = () => seek(counts[i], true);
  li.append(button);
  $("steps").append(li);
  return button;
});

function progress(c) {
  const current = c.after ? 4 : c.revoking || c.revoked ? 3 : c.during ? 2 : c.decision ? 1 : 0;
  $("steps").ariaLabel = tr("Kayıtta bir adım seç", "Jump to a recorded step");
  steps.forEach((button, i) => {
    const name = tr(stages[i][1], stages[i][2]);
    const reached = i <= current;
    button.parentElement.className = reached ? "done" : "";
    button.setAttribute("aria-current", i === current ? "step" : "false");
    button.title = tr("Adıma git · ", "Jump to ") + name;
    const mark = document.createElement("i");
    if (i < current || c.ended) mark.append(icon("tick"));
    else mark.textContent = i + 1;
    button.replaceChildren(mark, name);
  });
}

function description(c) {
  if (c.ended) return tr("Kaydı oynatın veya incelemek için bir adım seçin.",
    "Play the recording or choose a step to inspect it.");
  if (c.after) return tr("Yeni okuma engellendi. İlk görev yeniden denetleniyor.",
    "The next read was denied. ClawTrim rechecks the original task.");
  if (c.revoked) return tr("İlk politika geri yüklendi. Ajan aynı okumayı tekrar deniyor.",
    "Original policy restored. The agent retries the same read.");
  if (c.revoking) return tr("Görev bitti. ClawTrim ilk politikayı geri yüklüyor.",
    "Task complete. ClawTrim is restoring the original policy.");
  if (c.during) return tr("İki sürüm Grafana ile eşleşti.", "Both versions matched the Grafana reference.");
  if (c.active) return tr("OpenShell ek okuma iznini uyguladı.", "OpenShell applied the additional read permission.");
  if (c.decision) return tr("Operatör 90 saniye için onay verdi.", "The operator approved a 90-second window.");
  if (c.req) return tr("Ek izin için operatör kararı bekleniyor.", "The agent needs operator approval to read history.");
  if (c.before) return tr("İlk okuma engellendi.", "OpenShell blocked the first history read.");
  return tr("Ajan ilk görev için üç okuma izni kullanıyor.", "OpenClaw has three tools for the original diagnosis.");
}

function render() {
  const c = context();
  const paused = playback?.paused;
  document.documentElement.style.setProperty("--accent", c.waiting || c.revoking && !c.revoked
    ? "var(--amber)" : c.active && !c.revoked ? "var(--lav)" : "var(--mint)");
  $("connection").querySelector("span").textContent = tr("Salt okunur", "Read only");
  $("badge").dataset.state = "recorded";
  $("badge").textContent = !playback ? tr("Doğrulanmış kayıt", "Verified replay") :
    paused ? tr("Kayıt duraklatıldı", "Replay paused") : tr("Hızlandırılmış kayıt", "Fast replay");
  $("info").textContent = description(c);
  $("restart").hidden = !playback;
  label($("restart"), "history", tr("Baştan", "Restart"));
  label($("replay"), !playback || paused ? "play" : "pause",
    !playback ? tr("Kaydı oynat", "Play recording") : paused ? tr("Devam", "Resume") : tr("Duraklat", "Pause"));
  $("uid").textContent = c.setup.uid;
  if (c.decision) fact("requestState", "ok", tr("Operatör onayı · 90 sn", "Operator approval · 90 s"), "good");
  else if (c.waiting) fact("requestState", "clock", tr("Karar bekleniyor", "Awaiting decision"), "wait");
  else fact("requestState", "lock", c.before ? tr("İlk okuma engellendi", "Initial read blocked")
    : tr("Önce erişim sınanacak", "Initial read required"));
  gate(c);
  result(c);
  progress(c);
  evidence(c);
  $("runtime").textContent = c.revoking
    ? tr("Geri alma başladı · ", "Rollback started at ") + duration(state.revokeAtMs)
    : tr("İzole laboratuvar", "Isolated lab");
  $("source").textContent = tr("Kayıt · ", "Run · ") + c.setup.run;
}

function seek(count, paused = false) {
  playback = count === state.events.length ? null :
    {count, time:state.events[count - 1].ts, elapsed:0, last:performance.now(), paused};
  render();
}

function tick() {
  if (!playback || playback.paused) return;
  const {count} = playback, current = state.events[count - 1], next = state.events[count];
  const span = Math.min(3600, Math.max(1200, (next.ts - current.ts) * 180));
  const t = performance.now();
  playback.elapsed += t - playback.last;
  playback.last = t;
  if (playback.elapsed >= span) return seek(count + 1);
  playback.time = current.ts + (next.ts - current.ts) * playback.elapsed / span;
  drawClock(context());
}

$("restart").onclick = () => seek(1);
$("replay").onclick = () => {
  if (!playback) return seek(1);
  playback.paused = !playback.paused;
  playback.last = performance.now();
  render();
};
$("lang").onclick = () => { english = !english; language(); if (!failureView()) render(); };
$("full").hidden = !document.fullscreenEnabled;
$("full").onclick = () => {
  const op = document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen();
  op.catch(() => {});
};
function navigate() {
  if (failureView()) {
    playback = null;
  } else {
    const i = stages.findIndex(([id]) => location.hash === "#" + id);
    seek(counts[i] || state.events.length, true);
  }
  requestAnimationFrame(() => window.scrollTo(0, 0));
}
language();
navigate();
addEventListener("hashchange", navigate);
setInterval(tick, 100);
