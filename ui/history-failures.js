// A separate, scripted integration run. Never feed these probes to the operator timeline.
const controls = JSON.parse($("failureRecording").textContent);
const stories = {
  declined: {
    name: ["Talep reddedildi", "Request declined"], glyph: "no",
    text: ["Test betiği talebi reddetti. Politika değişmedi. Geçmiş sorgusu Grafana’ya ulaşmadı.",
      "The test responder declined the request. The policy stayed in place and the history read never reached Grafana."],
  },
  timeout: {
    name: ["Geç onay", "Late approval"], glyph: "clock",
    text: ["Doğru yanıt bir saniyelik karar süresinden sonra geldi. ClawTrim süresi geçen yanıtı kabul etmedi.",
      "The correct response arrived after the one-second deadline. ClawTrim ignored the late approval."],
  },
  "task-error": {
    name: ["Görev hatası", "Task error"], glyph: "warn",
    text: ["Geçmiş okunduktan sonra test bir rapor hatası üretti. ClawTrim süre sonunu beklemeden izni geri aldı.",
      "The test raised a report error after a successful read. ClawTrim rolled back the grant before its deadline."],
  },
  expired: {
    name: ["İzin süresi doldu", "Grant expired"], glyph: "history",
    text: ["Görev beklerken bağımsız gözetim süreci sekiz saniyelik süre dolunca geri almayı başlattı.",
      "The task was still waiting when the eight-second budget ran out. The independent watchdog started rollback."],
  },
  "owner-lost": {
    name: ["Süreç kapandı", "Owner process lost"], glyph: "pulse",
    text: ["Test, izni alan süreci zorla kapattı. Gözetim süreci bağlantının kesildiğini algılayıp ilk politikayı geri yükledi.",
      "The test killed the process holding the grant. The watchdog detected the closed connection and restored the original policy."],
  },
};
const caseLinks = controls.cases.map(({id}) => {
  const link = document.createElement("a");
  link.href = "#" + id;
  link.dataset.case = id;
  $("caseList").append(link);
  return link;
});
function part(tag, ...contents) {
  const el = document.createElement(tag);
  el.append(...contents);
  return el;
}
function seconds(ms) {
  return (ms / 1000).toLocaleString(english ? "en" : "tr", {
    minimumFractionDigits:3, maximumFractionDigits:3,
  }) + tr(" sn", " s");
}

function showTimes({request, receipt}) {
  const metric = (label, value) => part("div", part("span", label), part("strong", value));
  const unit = tr(" sn", " s");
  $("caseTimes").replaceChildren(...(receipt ? [
    metric(tr("İzin bütçesi", "Grant budget"), receipt.ttl + unit),
    metric(tr("Geri alma başlangıcı", "Rollback began at"), seconds(receipt.revoke_at_ms)),
    metric(tr("Doğrulama süresi", "Restored after"), "+" + seconds(receipt.rollback_ms)),
  ] : [
    metric(tr("Karar sınırı", "Reply deadline"), "1" + unit),
    metric(tr("Yanıt süresi", "Response time"), seconds(Date.parse(request.decided) - Date.parse(request.requested))),
    metric(tr("Ek izin", "Tools added"), "+0"),
  ]));
}

function showProbes({request, active, closed}) {
  const probes = active ? [active, closed] : [closed];
  const row = (title, renderCell) => {
    const label = part("th", title);
    label.scope = "row";
    return part("tr", label, ...probes.map(p => part("td", renderCell(p))));
  };
  const verdict = call => {
    const allow = call.decision === "allow";
    const el = part("span", icon(allow ? "open" : "lock"),
      call.status + " " + (allow ? tr("İzin", "Allow") : tr("Ret", "Deny")));
    el.className = "http " + (allow ? "good" : "block");
    return el;
  };
  const baseline = "v" + request.version + " · " + request.policy_hash.slice(0, 8);
  $("policyMatch").textContent = tr("İlk politika ", "Baseline ") + baseline;
  const head = part("tr", part("th", tr("Ölçüm", "Measurement")));
  if (active) head.append(part("th", tr("İzin açıkken", "Grant active")));
  head.append(part("th", tr("Son kontrol", "Final check")));
  $("probeHead").replaceChildren(head);
  $("probeBody").replaceChildren(
    row(tr("Politika", "Policy"), p => part("code", "v" + p.version + " · " + p.hash.slice(0, 8))),
    row(tr("Geçmiş okuması", "History read"), p => verdict(p.read)),
    row(tr("Grafana GET sayısı", "GETs reaching Grafana"), p => part("strong", String(p.after - p.before))),
    row(tr("Yazma testi", "Write probe"), p => verdict(p.write)),
  );
}

function showTrace({request, active, closed, receipt}) {
  const line = (caption, value) => part("div", part("span", caption), part("code", value));
  const utc = time => time.slice(11, 23);
  const log = [
    line(tr("İstek → karar", "Request → decision"), utc(request.requested) + " → " + utc(request.decided)),
    line(tr("Karar", "Decision"), request.decision),
    line("v" + request.version + " · SHA-256", request.policy_hash),
  ];
  if (receipt) log.push(
    line(tr("Süre başladı → izin doğrulandı", "Budget start → grant confirmed"),
      utc(receipt.started) + " → " + utc(receipt.granted)),
    line(tr("Geri alma nedeni", "Rollback trigger"), receipt.reason),
    line(tr("Başlangıç → ek süre", "Offset → time to restore"),
      receipt.revoke_at_ms + " ms → +" + receipt.rollback_ms + " ms"),
    line(tr("İlk politika doğrulandı", "Restoration confirmed"), utc(receipt.revoked)),
  );
  for (const p of active ? [active, closed] : [closed]) {
    log.push(part("h3", "v" + p.version + " · CONFIG:LOADED · " + utc(p.loaded)),
      line("SHA-256", p.hash),
      line(p.read.tool, utc(p.read.at) + " · " + p.read.decision + " · HTTP " + p.read.status),
      line(tr("Grafana GET sayacı", "Grafana GET counter"), p.before + " → " + p.after),
      line(p.write.tool, utc(p.write.at) + " · " + p.write.decision + " · HTTP " + p.write.status));
  }
  $("traceTitle").textContent = tr("Kayıt ayrıntıları", "Inspect the evidence") + " · " +
    request.requested.slice(0, 10) + " UTC";
  $("caseTrace").replaceChildren(...log);
}

function failureView() {
  const hash = location.hash.slice(1);
  const selected = hash === "failures" ? controls.cases[0] : controls.cases.find(c => c.id === hash);
  $("failures").hidden = !selected;
  $("panel").hidden = !!selected;
  $("showApproval").textContent = tr("Operatör onayı", "Operator approval");
  $("showFailures").textContent = tr("Hata testleri", "Failure tests") + " · " + controls.cases.length;
  const current = selected ? "showFailures" : "showApproval";
  for (const id of ["showApproval", "showFailures"]) {
    if (id === current) $(id).setAttribute("aria-current", "page");
    else $(id).removeAttribute("aria-current");
  }
  document.title = "ClawTrim · " + $(current).textContent;
  if (!selected) return false;

  document.documentElement.style.setProperty("--accent", "var(--mint)");
  $("connection").querySelector("span").textContent = tr("Salt okunur", "Read only");
  $("failureHeading").textContent = tr("İşler ters giderse", "When things go wrong");
  $("caseTotal").textContent = controls.cases.length + tr(" test geçti", " checks passed");
  $("failureIntro").textContent = tr("Betikli entegrasyon testleri. İzole ortamdaki MCP istemcisi gerçek OpenShell ve Grafana ile çalıştı.",
    "Scripted integration tests. A sandboxed MCP client made real calls through OpenShell to Grafana.");
  document.querySelector(".caseRun").textContent = tr("Kayıt · ", "Run · ") + controls.run;
  caseLinks.forEach((link, i) => {
    const {name, glyph} = stories[link.dataset.case];
    link.replaceChildren(icon(glyph), part("span", tr(...name)), icon("tick"));
    link.setAttribute("aria-current", link.dataset.case === selected.id ? "true" : "false");
  });
  const story = stories[selected.id];
  $("caseTitle").textContent = tr(...story.name);
  $("caseStory").textContent = tr(...story.text);
  const outcome = selected.active ? tr("İzin geri alındı", "Access revoked") : tr("İzin açılmadı", "No grant issued");
  label(document.querySelector(".caseVerdict"), "lock", outcome);
  showTimes(selected);
  showProbes(selected);
  showTrace(selected);
  $("caseNote").textContent = selected.active
    ? tr("Süre, izin yüklenirken başlar. Son ölçüm geri alma başlangıcından doğrulamaya kadar geçen ek süredir.",
      "The budget includes activation. The last interval measures rollback start to confirmed restoration.")
    : tr("Politika değişmedi. Yalnızca karar sonrasındaki ölçüm kaydedildi.",
      "The policy stayed unchanged. Only the post-decision probe was recorded.");
  $("caseVerify").textContent = tr("Depo kökünde doğrula", "Verify from the repo root");
  return true;
}
