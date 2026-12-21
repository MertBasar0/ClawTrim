// Verdicts, tool differences and traces come from the offline Python reviewer.
const $ = selector => document.querySelector(selector);
const { entries, proof, tools, limit, allow } = JSON.parse($("#catalog").textContent);
const byTrial = new Map(entries.map(entry => [entry.review.trial, entry]));
const byGrants = new Map(entries.map(entry => [entry.review.candidate.join(), entry]));
const minimum = byTrial.get(proof.minimum_trial).review.candidate;
const words = {
  lab: ["Policy lab", "İzin laboratuvarı"],
  offline: ["Offline · Recorded evidence", "Çevrimdışı · Kayıtlı sonuçlar"],
  open: ["Import YAML", "YAML aç"],
  task: ["GRAFANA · MISSING DATA SOURCES", "GRAFANA · EKSİK VERİ KAYNAKLARI"],
  title: ["Which reads can you remove?", "Hangi izinleri kaldırabilirsin?"],
  subtitle: ["Change a permission to replay the task and check the proposed policy.",
             "Bir izni değiştir, kayıtlı görev sonucunu ve politika kararını gör."],
  undo: ["Undo", "Geri al"],
  optimize: ["Optimize permissions", "İzinleri optimize et"],
  optimized: ["Minimum reached", "En az izin seçildi"],
  examples: ["Try a policy", "Bir politika dene"],
  full: ["All six reads", "Altı okuma izni"], swap: ["Swap a read", "İzin takası"],
  extra: ["One extra", "Bir fazla"], min: ["Minimum", "En az izin"],
  reads: ["MCP read permissions", "MCP okuma izinleri"], tool: ["Tool", "Araç"],
  base: ["Approved", "Onaylı"], proposed: ["Proposed", "Önerilen"],
  locked: ["Fixed deny rule", "Sabit ret kuralı"],
  gate: ["Policy check", "Politika denetimi"], trial: ["Trial", "Deneme"],
  recorded: ["Recorded calls", "Kayıtlı çağrılar"],
  diff: ["Changes from approved", "Onaylı politikaya göre"],
  json: ["Review JSON", "Rapor JSON"], draft: ["Draft YAML", "Taslak YAML"],
  yaml: ["Verified YAML", "Doğrulanmış YAML"],
  all: ["All 64 recorded policies", "Kayıtlı 64 politika"],
  more: ["Evidence and limits", "Kanıtlar ve sınırlar"],
  method: [
    "Each trial replayed a fixed Grafana workload in OpenShell. A denial stops this probe. The folder write was tested separately. V5 used five of these tool sets in 120 later OpenClaw sessions. Its results are shown separately and do not decide the policy check.",
    "Her denemede aynı Grafana görevi OpenShell üzerinde çalıştırıldı. İlk ret, denemeyi durdurdu. Klasör yazma işlemi ayrı sınandı. Daha sonraki 120 OpenClaw oturumunda V5 bu izin kümelerinden beşini kullandı. Ayrı gösterilen V5 sonuçları politika kararını etkilemez."
  ],
  foot: ["Local comparison only. No agent runs or policy changes.", "Yerel karşılaştırma. Ajan çalışmaz, etkin politika değişmez."],
  replay: ["Access replay ↗", "Erişim kaydı ↗"], sessions: ["120 V5 sessions ↗", "120 V5 oturumu ↗"],
  search_dashboards: ["Find dashboards", "Panoları bul"],
  get_dashboard_panel_queries: ["Read panel queries", "Panel sorgularını oku"],
  list_datasources: ["List data sources", "Veri kaynaklarını listele"],
  get_dashboard_summary: ["Read dashboard summaries", "Pano özetlerini oku"],
  list_dashboard_versions: ["List dashboard versions", "Pano sürümlerini listele"],
  search_folders: ["Search folders", "Klasörleri ara"],
  yes: ["Allowed", "İzinli"], no: ["Off", "Kapalı"],
  added: ["Added", "Eklendi"], removed: ["Removed", "Kaldırıldı"],
  trimmed: ["Trimmed", "Çıkarıldı"], restored: ["Restored", "Geri geldi"],
  APPROVE: ["Minimum access verified", "En az izin doğrulandı"],
  REVIEW: ["Task passed with extra access", "Görev fazla izinle geçti"],
  BLOCK: ["A required read was denied", "Gerekli bir okuma reddedildi"],
  INVALID: ["Unsupported policy", "Desteklenmeyen politika"],
  invalid: ["Use the original lab YAML and edit only its six known read rules. Import another file or choose a preset.",
            "Orijinal laboratuvar YAML dosyasında yalnızca altı okuma kuralını düzenle. Başka dosya aç veya bir örnek seç."],
  empty: ["No matching recorded trial", "Eşleşen kayıt yok"],
  exact: ["All three required reads are enabled. The proposed policy matches the approved policy.",
          "Üç gerekli okuma izni de açık. Önerilen politika onaylı politikayla aynı."],
  fail: ["Denied", "Reddedilen"], pass: ["findings", "bulgu"],
  other: ["This set was not used in V5.", "V5 bu izin kümesiyle çalıştırılmadı."],
  unchanged: ["No changes", "Değişiklik yok"],
  hash: ["Recorded OpenShell policy SHA-256", "Kayıtlı OpenShell politika SHA-256 özeti"],
};
let tr = false;
const t = key => words[key][Number(tr)];
const fmt = n => "#" + String(n).padStart(2, "0");
const make = (tag, text, className) => {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
};
const switches = [];
const grid = [];
const historyStack = [];
let current = byTrial.get(Number(location.hash.slice(1))) || byTrial.get(1);
let generation = 0;

for (const tool of ["search_dashboards", "get_dashboard_panel_queries", "list_datasources",
                    ...tools.filter(tool => !minimum.includes(tool))]) {
  const row = make("label", "", "columns read");
  const name = make("span", "", "name");
  const desc = make("span", "");
  desc.dataset.text = tool;
  name.append(desc, make("code", tool));
  const base = make("span", minimum.includes(tool) ? "✓" : "–", "base");
  const input = document.createElement("input");
  input.type = "checkbox";
  input.dataset.tool = tool;
  input.addEventListener("change", () => {
    const selected = switches.filter(item => item.input.checked).map(item => item.tool).sort();
    select(byGrants.get(selected.join()));
  });
  const change = make("span", "", "change");
  const control = make("span", "", "control");
  control.append(change, input);
  row.append(name, base, control);
  $("#switches").append(row);
  switches.push({ tool, row, base, input, change });
  $("#segments").append(make("i", ""));
}
for (const entry of entries) {
  const {trial, verdict} = entry.review;
  const button = make("button", trial);
  button.dataset.state = verdict;
  button.addEventListener("click", () => select(entry));
  button.addEventListener("keydown", event => {
    const cols = getComputedStyle($("#grid")).gridTemplateColumns.split(" ").length;
    const shift = {ArrowRight:1, ArrowLeft:-1, ArrowUp:-cols, ArrowDown:cols,
                   Home:1-trial, End:entries.length-trial}[event.key];
    if (shift === undefined) return;
    event.preventDefault();
    const index = Math.min(entries.length-1, Math.max(0, trial-1+shift));
    select(entries[index]);
    grid[index].focus();
  });
  grid.push(button);
  $("#grid").append(button);
}
function select(entry, remember = true) {
  generation++;
  if (current !== entry && remember) {
    historyStack.push(current);
    if (historyStack.length > 100) historyStack.shift();
  }
  current = entry;
  render();
}
function v5Text(group) {
  if (!group) return t("other");
  const {total, denied, exact, inconclusive} = group;
  if (denied) return denied + "/" + total + (tr ? " negatif kontrolde HTTP 403" : " controls returned HTTP 403");
  let message = exact + "/" + total + (tr ? " doğru nihai teşhis" : " exact final diagnoses");
  if (total !== exact) message += " · " + (total-exact-inconclusive) + (tr ? " başarısız" : " failed") +
    " · " + inconclusive + (tr ? " sonuçsuz" : " inconclusive");
  return message;
}
function render() {
  const r = current?.review;
  const verdict = r?.verdict || "INVALID";
  const size = r?.candidate.length;
  const optimized = verdict === "APPROVE";
  // Show the last proposal separately from the approved baseline used by CI.
  const previous = optimized ? historyStack.at(-1)?.review : null;
  document.body.dataset.state = verdict;
  $("#undo").disabled = !historyStack.length;
  $("#optimize").disabled = !r || optimized;
  $("#optimize span").textContent = t(optimized ? "optimized" : "optimize");
  $("#export-yaml span").textContent = t(optimized ? "yaml" : "draft");
  $("#export-json").disabled = $("#export-yaml").disabled = !r;
  $("#count").textContent = (size ?? "–") + " / " + tools.length;
  [...$("#segments").children].forEach((dot, i) => dot.classList.toggle("on", i < size));
  for (const b of document.querySelectorAll("[data-trial]")) {
    b.setAttribute("aria-pressed", String(Number(b.dataset.trial) === r?.trial));
  }
  for (const {tool, row, base, input, change} of switches) {
    const approved = minimum.includes(tool);
    input.disabled = !r;
    input.checked = r?.candidate.includes(tool) ?? false;
    const diff = r && input.checked !== approved;
    const changed = previous && input.checked !== previous.candidate.includes(tool);
    const label = changed ? t(input.checked ? "restored" : "trimmed")
      : diff ? t(input.checked ? "added" : "removed") : "";
    change.textContent = label;
    row.dataset.change = changed ? "optimized" : diff ? (input.checked ? "add" : "remove") : "";
    base.title = t("base") + " · " + t(approved ? "yes" : "no");
    input.setAttribute("aria-label", [t("proposed"), tool, base.title, label].filter(Boolean).join(", "));
  }
  $("#verdict").textContent = verdict;
  $("#trial").textContent = r ? t("trial") + " " + fmt(r.trial) : "—";
  $("#headline").textContent = t(verdict);
  $("#transition").hidden = !previous;
  if (previous) {
    $("#transition").textContent = fmt(previous.trial) + " → " + fmt(r.trial) + "   ·   " +
      previous.candidate.length + " → " + size + (tr ? " izin" : " reads") + "   ·   " +
      previous.task + " → " + r.task;
  }
  let reason = t("invalid");
  if (previous) {
    const count = previous.missing.length;
    const trim = previous.excess.length;
    const changes = [];
    if (trim) changes.push(tr ? trim + " fazla izin kaldırıldı" : "Removed " + trim + " extra " + (trim === 1 ? "read" : "reads"));
    if (count) changes.push(tr ? count + " gerekli izin geri geldi" : "Restored " + count + " required " + (count === 1 ? "read" : "reads"));
    reason = changes.join(" · ");
  } else if (optimized) reason = t("exact");
  if (verdict === "REVIEW") {
    const count = r.excess.length;
    reason = tr ? count + " ek izni kaldırarak doğrulanmış en küçük kümeye dön."
      : "Remove " + count + " extra " + (count === 1 ? "read" : "reads") + " to match the verified minimum.";
  }
  if (verdict === "BLOCK") reason = t("fail") + " · " + r.blocked;
  $("#reason").textContent = reason;
  $("#outcome").textContent = r ? r.task + (r.findings ? " · " + r.findings + " " + t("pass") : "") : "—";
  $("#outcome").dataset.task = r?.task || "";
  $("#compact").textContent = r ? fmt(r.trial) + " · " + verdict + " · " + (r.blocked || $("#outcome").textContent)
    : "INVALID · " + t("INVALID");
  $("#trace").replaceChildren();
  for (const [i, call] of (r?.calls || []).entries()) {
    const li = make("li", "");
    li.dataset.decision = call.decision;
    li.append(make("small", "0" + (i+1)), make("code", call.tool), make("b", call.decision));
    $("#trace").append(li);
  }
  if (!r) $("#trace").append(make("li", t("empty")));
  $("#cohort").textContent = r ? v5Text(current.v5) : "—";
  $("#delta").replaceChildren();
  if (r && (r.added.length || r.removed.length)) {
    for (const [key, sign] of [["added", "+"], ["removed", "−"]]) {
      if (r[key].length) $("#delta").append(make("span", sign + r[key].length + " " + t(key).toLowerCase(), key));
    }
  } else $("#delta").textContent = r ? t("unchanged") : "—";
  const sameSize = entries.filter(e => e.review.candidate.length === size);
  const passing = sameSize.filter(e => e.review.task === "PASS").length;
  $("#coverage").textContent = !r ? "" : tr ? size + " izinle " + sameSize.length + " denemeden " + passing + " tanesi geçti"
    : passing + " of " + sameSize.length + " passed with " + size + (size === 1 ? " read" : " reads");
  for (const [i, button] of grid.entries()) {
    const item = entries[i].review;
    const selected = item.trial === r?.trial;
    button.setAttribute("aria-pressed", String(selected));
    button.tabIndex = selected || (!r && i === 0) ? 0 : -1;
    button.title = t("trial") + " " + fmt(item.trial) + " · " + item.candidate.length + "/6 · " + item.verdict;
    button.setAttribute("aria-label", button.title);
  }
  $("#hash").textContent = r ? t("hash") + " · " + r.policy_hash : "";
}
function localize() {
  document.documentElement.lang = tr ? "tr" : "en";
  document.title = "ClawTrim · " + t("lab");
  $("#language").textContent = tr ? "EN" : "TR";
  $("#language").lang = tr ? "en" : "tr";
  $("#language").title = tr ? "English" : "Türkçe";
  for (const n of document.querySelectorAll("[data-text]")) n.textContent = t(n.dataset.text);
  $("#presets").setAttribute("aria-label", t("examples"));
  $("#grid").setAttribute("aria-label", t("all"));
  $("#legend").replaceChildren();
  for (const state of ["BLOCK","REVIEW","APPROVE"]) {
    const count = entries.filter(entry => entry.review.verdict === state).length;
    const label = make("span", count + " " + state);
    label.dataset.state = state;
    $("#legend").append(label);
  }
  $("#proof").textContent = tr
    ? "Üçten az izin içeren " + proof.smaller_subsets + " denemenin tamamı başarısız oldu. Gerekli her izin tek tek kaldırılıp geri yüklendi."
    : "All " + proof.smaller_subsets + " smaller sets failed. Each required read was removed and restored independently.";
  render();
}

$("#language").addEventListener("click", () => { tr = !tr; localize(); });
$("#undo").addEventListener("click", () => { if (historyStack.length) select(historyStack.pop(), false); });
$("#optimize").addEventListener("click", () => select(byTrial.get(proof.minimum_trial)));
for (const button of document.querySelectorAll("[data-trial]")) {
  button.addEventListener("click", () => select(byTrial.get(Number(button.dataset.trial))));
}

// Never interpret untrusted YAML. Match complete normalized documents, just like the CLI.
function identify(bytes) {
  if (bytes.length > limit || bytes.some(value => value > 127)) return null;
  const text = String.fromCharCode(...bytes).replaceAll("\r\n", "\n");
  const lines = (text.endsWith("\n") ? text.slice(0, -1) : text).split("\n");
  const indexes = lines.flatMap((line, i) => line.startsWith(allow) ? [i] : []);
  if (indexes.length && indexes.at(-1) - indexes[0] + 1 === indexes.length) {
    lines.splice(indexes[0], indexes.length, ...indexes.map(i => lines[i]).sort());
  }
  const normalized = lines.join("\n") + "\n";
  return entries.find(entry => entry.yaml === normalized) || null;
}
$("#open").addEventListener("click", () => $("#import").click());
$("#import").addEventListener("change", async event => {
  const file = event.target.files[0];
  if (!file) return;
  event.target.value = "";
  const version = ++generation;
  $("#export-json").disabled = $("#export-yaml").disabled = true;
  let entry = null;
  try {
    if (file.size <= limit) entry = identify(new Uint8Array(await file.arrayBuffer()));
  } catch { /* Treat unreadable files as invalid. */ }
  if (version === generation) select(entry);
});
function download(filename, content, type) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([content], {type}));
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 2000);
}
$("#export-yaml").addEventListener("click", () => {
  if (!current) return;
  const kind = current.review.verdict === "APPROVE" ? "verified" : "draft";
  download("clawtrim-" + kind + "-" + current.review.trial + ".yaml", current.yaml, "application/yaml");
});
$("#export-json").addEventListener("click", () => {
  if (!current) return;
  download("clawtrim-review-" + current.review.trial + ".json",
           JSON.stringify(current.review, null, 2) + "\n", "application/json");
});
localize();
