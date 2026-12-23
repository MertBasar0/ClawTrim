// Presentation for the local, single-dashboard flow. The shared history
// controller owns the event stream, decision token, clock and replay controls.
const $ = id => document.getElementById(id);
const stages = ["before", "other", "during", "repeat", "after"];
const layers = {openshell:"OpenShell", clawtrim:"ClawTrim", grafana:"Grafana"};
const actions = new Map([["normal","run"], ["exit","run-exit"], ["expiry","run-expiry"]]);
const requestFields = new Set(["type", "ts", "until", "ttl", "uid", "uses", "reason"]);

export function runAction() {
  return actions.get($("scenario").value);
}

export const labels = {
  title: ["Tek kullanımlık izin", "Single-use access"],
  scenario: ["Canlı senaryo", "Live scenario"],
  normal: ["Tek okuma", "Read once"],
  exit: ["Ajan kapanışı", "Agent exit"],
  expiry: ["Süre sonu", "Grant expiry"],
  board: ["Pano", "Dashboard"],
  reasonNotice: ["Ajanın gerekçesi. Doğrulanmadı.", "Agent's reason. Not verified."],
  scope: ["Yalnızca bu panonun geçmişi bir kez okunabilir. Süre en fazla 90 saniye. Yazma kapalı.",
          "Allow one history read on this dashboard only. Access lasts up to 90 seconds. Writes stay blocked."],
  remaining: ["Kalan kullanım", "Reads left"],
  evidence: ["Erişim kontrolleri", "Access checks"],
  check: ["Deneme", "Attempt"],
  read: ["Okuma", "Read"],
  layer: ["Katman", "Layer"],
  left: ["Kalan", "Left"],
  write: ["Yazma", "Write"],
  probe: [" testi", " probe"],
  before: ["İzin öncesi", "Before"],
  other: ["Diğer pano", "Other dashboard"],
  during: ["İzinli okuma", "Approved read"],
  repeat: ["Tekrar", "Repeat"],
  after: ["Son kontrol", "Final check"],
};

export function enrich(c, clock, scenario) {
  // Use the host's scenario for every decision and measurement. The selector
  // only starts the next live run and can never change an existing request.
  c.scenario = c.running && scenario !== undefined ? scenario : c.setup?.scenario ?? "normal";
  c.exercise = c.scenario === "exit" || c.scenario === "expiry";
  // Only new normal requests carry agent text. Never infer scope from it.
  const note = c.req?.reason;
  if (!c.exercise && typeof note === "string" && /^[ -~]{20,240}$/.test(note) && note.trim() === note) {
    c.agentReason = note;
  }
  c.limit = c.scenario === "expiry" ? 45 : 90;
  c.armed = c.events.find(e => e.type === "armed");
  c.idle = c.events.some(e => e.type === "waiting");
  // Admission spends the read before Grafana or the model can return.
  c.consumed = c.events.find(e => e.type === "consumed") || c.during;
  c.reads = new Map(c.events.filter(e => e.type === "read").map(e => [e.stage, e]));
  const reason = c.revoking?.reason || c.revoked?.reason;
  if (reason === "agent-exit" || reason === "expired") c.trigger = reason;
  const receipt = c.events.find(e => e.type === "unused");
  const expected = c.scenario === "exit" ? "agent-exit" : "expired";
  const closure = e => e && c.armed && !c.consumed && c.trigger && c.revoked?.reason === c.trigger &&
    (!c.exercise || expected === c.trigger) && c.decision === "approved" && matches(c) &&
    c.revoked.hash === c.setup.hash && e.reason === c.trigger && e.uid === c.setup.uid && e.spent === false &&
    Number.isFinite(e.revokeAtMs) && Number.isFinite(e.closedMs) &&
    e.revokeAtMs > 0 && e.closedMs >= e.revokeAtMs &&
    (e.revokeAtMs >= c.limit * 1000) === (c.trigger === "expired");
  if (closure(c.revoked)) c.closure = c.revoked;
  if (closure(receipt) && receipt.remaining === 0 && receipt.layer === "clawtrim" &&
      receipt.status === 403 && receipt.hits === 0 && (!c.closure ||
        (c.closure.revokeAtMs === receipt.revokeAtMs && c.closure.closedMs === receipt.closedMs))) c.unused = receipt;
  c.confirmedUnused = c.unused && c.ended?.verified === true && c.post && c.after?.uid === c.setup.uid &&
    c.after.layer === "openshell" && c.after.status === 403 && c.after.hits === 0 && c.after.write === 403 &&
    c.revoked.hash === c.setup.hash && c.after.hash === c.setup.hash;
  // The tool and the narrower grant have separate deadlines. Never extend either.
  if (c.armed) c.remaining = Math.min(c.remaining, Math.max(0, Math.ceil(c.armed.until - clock)));
}

export function matches({setup, req, before, limit, scenario, running, agentReason}) {
  return setup && actions.has(scenario) && (setup.scenario ?? "normal") === scenario && req?.ttl === limit
    && Object.keys(req).every(key => requestFields.has(key))
    && (agentReason !== undefined || (!("reason" in req) && (!running || scenario !== "normal")))
    && /^ct-[0-9a-f]{12}$/.test(setup.uid) && /^ct-[0-9a-f]{12}$/.test(setup.other)
    && setup.uid !== setup.other && req.uses === 1 && req.uid === setup.uid
    && before?.uid === setup.uid && before.status === 403 && before.layer === "openshell"
    && before.hits === 0 && before.write === 403;
}

export function status(c, tr) {
  if (!c.armed) return tr("Kapsam ayarlanıyor", "Setting scope");
  if (c.consumed) return tr("İzin kullanıldı", "Grant used");
  if (c.idle) return tr("Ajan bekliyor", "Agent waiting");
  return tr("İzin etkin", "Grant active");
}

export function description(c, tr) {
  if (c.trigger) {
    const reason = c.trigger === "agent-exit" ? tr("OpenClaw kapandı. ", "OpenClaw exited. ") :
      tr("İzin süresi doldu. ", "The grant expired. ");
    if (c.phase === "failed") return reason + tr("Koşu doğrulanamadı.", "Run not verified.");
    if (!c.revoked) return reason + tr("OpenShell ilk politikayı geri yüklüyor…", "OpenShell is restoring the original policy…");
    if (!c.after) return reason + tr("Erişimin kapandığı sınanıyor…", "Checking that access is closed…");
    if (c.running) return reason + tr("İlk görev ve kayıtlar doğrulanıyor…", "Checking the original task and evidence…");
    return reason + (c.confirmedUnused ?
      tr("İzin kullanılmadı. İlk politika özeti eşleşti.", "The grant was never used. The original policy hash matches.") :
      tr("Doğrulama bekleniyor.", "Awaiting verification."));
  }
  if (c.exercise && c.waiting) return c.scenario === "exit"
    ? tr("Kapanış testi · Ajan onaydan sonra hedef panoyu okumadan kapanacak.",
         "Exit test · After approval, OpenClaw will exit without reading the target dashboard.")
    : tr("Süre sonu testi · Ajan onaydan sonra izin süresi dolana kadar bekleyecek.",
         "Expiry test · After approval, OpenClaw will wait until the grant expires.");
  if (c.waiting) return tr("İlk okuma engellendi. Yalnızca belirtilen pano için bir okumaya izin verebilirsiniz.",
    "The first read was blocked. You can approve one read of the named dashboard.");
  if (c.revoking && !c.revoked) return tr("OpenShell başlangıç politikasını geri yüklüyor…",
    "OpenShell is restoring the original policy…");
  if (c.active && !c.revoked) {
    if (!c.remaining) return tr("Süre doldu. Geri alma kaydı bekleniyor.", "Time elapsed. Awaiting rollback confirmation.");
    if (!c.armed) return tr("OpenShell araç iznini açtı. ClawTrim pano sınırını uyguluyor…",
      "OpenShell activated the tool. ClawTrim is applying the dashboard limit…");
    if (c.reads.has("repeat")) return tr("ClawTrim ikinci okumayı engelledi. Politika geri alınacak.",
      "ClawTrim blocked the second read. Policy rollback is next.");
    if (c.during) return tr("İzin kullanıldı. OpenClaw aynı panoyu tekrar okumayı deniyor…",
      "Grant used. OpenClaw is trying the same dashboard again…");
    if (c.consumed) return tr("ClawTrim izinli okumayı iletti. Ajanın yanıtı doğrulanacak…",
      "ClawTrim forwarded the one allowed read. Waiting to verify the agent’s answer…");
    if (c.idle) return c.scenario === "exit"
      ? tr("Ajan okumadan kapanacak. ClawTrim süreci izliyor.", "ClawTrim is watching for OpenClaw to exit before it reads.")
      : tr("Ajan bekliyor. ClawTrim süre sonunda izni geri alacak.", "OpenClaw is waiting. ClawTrim will revoke access at expiry.");
    if (c.exercise && c.reads.has("other")) return tr("Diğer pano engellendi. Ajan bekleme komutunu başlatıyor…",
      "The other dashboard was blocked. OpenClaw is starting the wait command…");
    if (c.reads.has("other")) return tr("Diğer pano engellendi. Ajan onaylanan panoyu okuyor…",
      "The other dashboard was blocked. The agent is reading the approved dashboard…");
    return tr("OpenClaw kapsam dışındaki panoyu okumayı deniyor…", "OpenClaw is trying the other dashboard…");
  }
  return tr("NVIDIA OpenShell araç iznini, ClawTrim pano kimliğini ve kullanım sayısını denetler.",
    "NVIDIA OpenShell controls the tool. ClawTrim checks the dashboard ID and limits the read to one use.");
}

function showGate(c, {tr, icon, duration, connected}) {
  const stale = !connected || c.phase === "failed";
  let left = 0;
  let name = "lock", caption = tr("Ek izin yok", "No extra grant"), title = tr("Başlangıç politikası", "Baseline policy");
  let note = tr("3 okuma izni", "3 read permissions");
  if (c.revoked && c.revoked.hash === c.setup?.hash) {
    caption = tr("Erişim kapalı", "Access closed");
    title = c.unused || c.closure ? tr("Kullanılmadan geri alındı", "Revoked unused") : tr("İzin geri alındı", "Access revoked");
    note = tr("Politika geri yüklendi · ", "Policy restored · ") + duration(c.revoked.rollbackMs);
  } else if (stale && c.decision === "approved") {
    left = c.consumed ? 0 : "—";
    name = "warn"; caption = tr("Son durum", "Last known");
    title = tr("Geri alma doğrulanmadı", "Revocation unconfirmed");
    note = tr("Canlı kanıt yok", "Live evidence unavailable");
  } else if (c.invalidScope || c.phase === "failed") {
    title = tr("Kontrol durduruldu", "Check stopped");
    note = tr("Ek izin doğrulanmadı", "No confirmed grant");
  } else if (c.revoking || (c.active && !c.remaining)) {
    name = "history"; caption = tr("Kontrol", "Checking");
    title = c.revoking ? tr("İzin geri alınıyor", "Revoking access") : tr("Süre doldu", "Time elapsed");
    note = tr("Politika doğrulaması bekleniyor", "Waiting for policy confirmation");
  } else if (c.consumed) {
    caption = tr("İzin süresi", "Tool timer");
    title = tr("İzin kullanıldı", "Grant used");
    note = !c.during ? tr("Okuma doğrulanıyor…", "Verifying read…") :
      c.reads.has("repeat") ? tr("Tekrar engellendi", "Repeat blocked") :
      tr("Tekrar deneniyor…", "Testing repeat access…");
  } else if (c.armed) {
    left = c.reads.get("other")?.remaining ?? 1;
    name = "open"; caption = tr("Kalan süre", "Time left");
    title = tr("Tek okuma izni etkin", "One read available");
    note = c.reads.has("other") ? tr("Diğer pano engellendi", "Other dashboard blocked") :
      tr("Yalnızca hedef pano", "Target dashboard only");
  } else if (c.waiting) {
    name = "clock"; caption = tr("Onay süresi", "To decide");
    title = c.remaining ? tr("Karar bekleniyor", "Awaiting decision") : tr("Süre doldu", "Time elapsed");
    note = tr("Onaydan sonra en fazla " + c.limit + " sn", "Up to " + c.limit + " s after approval");
  } else if (c.denied) {
    title = tr("İzin açılmadı", "No grant issued");
    note = c.decision === "timeout" ? tr("Onay süresi doldu", "Request expired") : tr("Talep reddedildi", "Request declined");
  } else if (c.decision) {
    name = "clock"; caption = tr("Hazırlık", "Preparing");
    title = tr("İzin uygulanıyor", "Applying grant");
    note = c.active ? tr("Pano sınırı ayarlanıyor", "Setting dashboard scope") : tr("OpenShell bekleniyor", "Waiting for OpenShell");
  }
  $("remaining").textContent = left;
  $("remaining").dataset.available = left === 1;
  $("dialIcon").replaceChildren(icon(name));
  $("timerCaption").textContent = caption;
  $("revokeState").textContent = title;
  $("leaseNote").textContent = note;
}

function checks(c, {tr, label}) {
  const rows = stages.map((stage, i) => {
    const read = c.reads.get(stage);
    const skipped = (c.denied && i > 0 && i < 4) || (c.unused && (stage === "during" || stage === "repeat"));
    const row = document.createElement("tr");
    row.dataset.stage = stage;
    row.dataset.reason = read?.reason || "";
    row.dataset.state = read ? "measured" : skipped ? "skipped" : "pending";
    const header = document.createElement("th");
    header.scope = "row";
    const name = document.createElement("span");
    name.textContent = tr(...labels[stage]);
    header.append(name);
    row.append(header);
    const board = row.insertCell();
    board.className = "board";
    board.textContent = read?.uid ?? (stage === "other" ? c.setup?.other : c.setup?.uid) ?? "—";
    header.title = board.textContent;
    if (stage === "other") {
      board.id = "other";
      const alternate = document.createElement("code");
      alternate.textContent = board.textContent;
      header.append(alternate);
    }
    for (const field of ["status", "layer", "remaining", "hits", "write"]) {
      const cell = row.insertCell();
      cell.className = field;
      if (!read) {
        cell.textContent = skipped && field === "status" ? tr("Atlandı", "Skipped") : "—";
      } else if (field === "status" || field === "write") {
        const badge = document.createElement("span"), blocked = read[field] === 403;
        badge.className = "http " + (blocked ? "block" : "good");
        label(badge, blocked ? "lock" : "tick", String(read[field]));
        cell.append(badge);
      } else if (field === "layer") {
        cell.textContent = layers[read.layer];
        cell.title = read.reason;
      } else {
        cell.textContent = read[field];
      }
    }
    return row;
  });
  $("attempts").replaceChildren(...rows);
}

function grantChecks(c, {tr, label}) {
  const box = $("versions");
  box.replaceChildren();
  function add(key, title, value) {
    const row = document.createElement("div");
    row.dataset.proof = key;
    const result = document.createElement("b");
    result.textContent = value ?? "—";
    row.append(title, result);
    box.append(row);
  }
  const receipt = c.unused || c.closure;
  const recheck = c.after?.uid === c.setup?.uid && c.after?.layer === "openshell" && c.after.status === 403;
  // The host measures both offsets to tenths of a millisecond.
  const offset = ms => (ms / 1000).toLocaleString(tr("tr", "en"),
    {minimumFractionDigits:4, maximumFractionDigits:4}) + tr(" sn", " s");
  add("usage", tr("Kullanılan hak", "Reads used"), receipt ? "0 / 1" : c.consumed ? "1 / 1" : null);
  add("trigger", tr("Geri alma başladı", "Rollback began"), receipt && offset(receipt.revokeAtMs));
  add("closed", tr("İzin kapandı", "Gate closed"), receipt && offset(receipt.closedMs));
  add("gate", tr("ClawTrim kontrolü", "ClawTrim check"), c.unused && "HTTP " + c.unused.status);
  add("native", tr("OpenShell kontrolü", "OpenShell check"), recheck ? "HTTP " + c.after.status : null);

  const result = $("result");
  result.className = "fact wait";
  if (c.phase === "failed" || (c.phase === "unused" && !c.confirmedUnused)) {
    result.className = "fact bad";
    label(result, "warn", tr("Sonuç doğrulanamadı", "Unverified outcome"));
  } else if (c.confirmedUnused && !c.running) {
    result.className = "fact good";
    label(result, "ok", tr("Grafana geçmişi · 0 GET", "Grafana history · 0 GETs"));
  } else if (c.trigger) {
    label(result, "clock", tr("Erişim denetleniyor…", "Checking access…"));
  } else {
    label(result, "clock", c.idle ? tr("Ajan bekliyor", "Agent waiting") :
      tr("Kontroller bekleniyor", "Checks pending"));
  }
}

export function render(c, helpers) {
  const {tr, label} = helpers;
  const note = !c.invalidScope && c.agentReason;
  $("requestNote").hidden = !note;
  $("requestReason").textContent = note || "";
  const testing = c.exercise && !c.denied;
  const proof = !c.during && (testing || c.trigger);
  $("resultTitle").textContent = proof ? tr("İzin kontrolleri", "Grant checks") : tr("Son iki değişiklik", "Latest two changes");
  document.querySelector(".scope").textContent = c.exercise
    ? tr("Test için bu panoya tek okuma izni. En fazla " + c.limit + " sn. Yazma kapalı.",
         "Lab test · One read on this dashboard for up to " + c.limit + " s. Writes stay blocked.")
    : note ? tr("Bu pano · Tek okuma · En fazla 90 sn · Yazma kapalı",
                "This dashboard only · One read · Up to 90 s · No writes")
    : tr(...labels.scope);
  $("info").classList.toggle("exercise", !!(testing || c.trigger));
  showGate(c, helpers);
  if (proof) {
    grantChecks(c, helpers);
  } else if (c.consumed && !c.during) {
    $("result").className = "fact wait";
    label($("result"), "clock", tr("Okuma henüz doğrulanmadı", "Read not yet verified"));
  }
  checks(c, helpers);
  $("diagnoses").textContent = c.prior ? tr("İlk görev · ", "Original task · ") + c.prior.findings +
    (c.post ? " → " + c.post.findings : "") + tr(" bulgu", " findings") : "";
  $("runtime").textContent = c.setup?.sandbox || tr("İzole laboratuvar", "Isolated lab");
  $("runtime").title = c.setup?.session || "";
  const policy = c.revoked || c.active || c.setup;
  $("policy").textContent = policy ? tr("Politika v", "Policy v") + policy.version + " · " + policy.hash.slice(0, 12) :
    tr("Politika bekleniyor", "Waiting for policy");
  $("policy").title = policy?.hash || "";
  const mode = c.setup?.mode;
  $("source").textContent = mode?.endsWith("test") ? tr("Betikli test", "Scripted test") :
    mode === "terminal" ? tr("Terminal kararı", "Terminal decision") : c.setup ? tr("Tarayıcı", "Browser") : "";
  if (c.setup) $("source").textContent += " · " + c.setup.run.slice(-8);
}
