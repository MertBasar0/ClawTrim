"""Compare the raw and filtered output of the same Grafana sessions, entirely offline."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from urllib.parse import quote

from . import study3_report as v3
from .paired_report import explanation, findings, totals
from .study_report import ARMS, SCRIPT, STATUS, STYLE, badge, csv_value, local_time, show
from .study2_report import evidence_paths, relative


STAGES = {"raw": "Ham ajan yanıtı", "verified": "Doğrulama sonrası"}
STATES = {
    "verified": "Liste doğrulandı", "incomplete": "Eksik bulgu kaldı",
    "invalid": "Geçersiz yanıt", "control": "Kontrol korundu", "unavailable": "Kanıt yetersiz",
}
REJECTIONS = {
    "source_present": "Veri kaynağı mevcut", "unobserved": "Panel kaydında yok",
    "duplicate": "Yinelenen bulgu",
}


def prepare(bundle):
    """Match the two views by trial, without converting them into independent runs."""
    raw, verified = bundle["raw"], bundle["verified"]
    if bundle["run"] != raw["run"] or any(raw[k] != verified[k] for k in ("run", "model", "verified_sessions")):
        raise ValueError("Expected the same study and session count")
    before, cases = v3.prepare(raw)
    after, _ = v3.prepare(verified)
    fields = ("index", "scenario", "name", "method", "arm", "file", "session", "agent_output",
              "policy_hash", "verification_file", "verification_state", "rejected", "expected", "evidence_run")
    for old, new in zip(before, after, strict=True):
        if any(old.get(k) != new.get(k) for k in fields):
            raise ValueError("Mismatched trial or verification evidence")
        if new["verification_state"] not in STATES or any(i["reason"] not in REJECTIONS for i in new["rejected"]):
            raise ValueError("Unknown verification outcome")
        if old["arm"] == "control":
            keys = ("status", "reason", "control_ok", "removed", "denied", "http_status", "incomplete_answer")
            if new["rejected"] or new.get("filtered_report") is not None or any(old[k] != new[k] for k in keys):
                raise ValueError("A negative control changed during filtering")
        elif old["status"] == "INCONCLUSIVE" and new["status"] != "INCONCLUSIVE":
            raise ValueError("Filtering cannot restore missing session evidence")
        elif findings(old) is not None and findings(new) is not None:
            if new["reported"] > old["reported"] or findings(new)[0] > findings(old)[0]:
                raise ValueError("Verification must not add findings")
    return before, after, cases


def paths_for(rows, run, source, parent):
    paths = evidence_paths(rows, run, source, parent)
    files = [{**r, "file": r["verification_file"], "session": None} for r in rows]
    checks = evidence_paths(files, run, source, parent)
    for r in rows:
        if r.get("agent_output") is False:
            paths[r["index"]] = paths[r["index"]][0], None
    return paths, {i: path for i, (path, _) in checks.items()}


def csv_bytes(stage, rows, paths, checks, summary):
    """Keep V3 columns for longitudinal comparisons, then add V4 filter metadata."""
    base = v3.csv_bytes(rows, paths, summary).decode("utf-8-sig")
    records = csv.reader(StringIO(base, newline=""), delimiter=";")
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow(next(records) + [
        "Aşama", "Doğrulama durumu", "Doğrulama kodu", "Çıkarılan bulgu",
        *REJECTIONS.values(), "Doğrulama dosyası",
    ])
    for record, r in zip(records, rows, strict=True):
        reasons = Counter(item["reason"] for item in r["rejected"])
        state = r["verification_state"]
        writer.writerow(record + [STAGES[stage], STATES[state], state, reasons.total(),
                                  *(reasons[k] for k in REJECTIONS), csv_value(checks[r["index"]])])
    return stream.getvalue().encode("utf-8-sig")


def card(stage, rows, prefix):
    diagnoses = [r for r in rows if r["arm"] != "control"]
    results = totals(diagnoses)
    all_tasks = Counter(r["status"] for r in rows)
    metrics = "".join(f'<div><dt>{label}</dt><dd>{results[key] if results["scored"] else "—"}</dd></div>'
                      for key, label in (("tp", "Doğru bulgu"), ("fp", "Fazladan bulgu"), ("fn", "Eksik bulgu")))
    return f"""<section class="card {stage}"><h2>{STAGES[stage]}</h2>
<div class="number">{results["PASS"]}<span> / {len(diagnoses)} başarılı teşhis</span></div>
<dl>{metrics}</dl><small>Bulgu hesabına giren rapor · {results["scored"]}/{len(diagnoses)}</small>
<p>Kontroller dahil {len(rows)} görevde <b>{all_tasks["PASS"]} başarılı</b>,
<b>{all_tasks["FAIL"]} başarısız</b> ve <b>{all_tasks["INCONCLUSIVE"]} sonuçsuz</b> deneme kaydedildi.</p>
<a href="{prefix}-{stage}.csv" download>CSV indir ↓</a>
<a href="{prefix}-{stage}.json" download>JSON indir ↓</a></section>"""


def scores(before, after):
    parts = ['<table class="scores"><thead><tr><th>İzin</th><th>Başarılı teşhis</th><th>Sayılabilen rapor</th>',
             '<th>Doğru bulgu</th><th>Fazladan bulgu</th><th>Eksik bulgu</th></tr></thead><tbody>']
    for arm in ("wide", "minimum"):
        a, b = (totals([r for r in rows if r["arm"] == arm]) for rows in (before, after))
        parts.append(f'<tr><th scope="row">{ARMS[arm]}</th>')
        for key in ("PASS", "scored", "tp", "fp", "fn"):
            left, right = [x[key] if key in ("PASS", "scored") or x["scored"] else "—" for x in (a, b)]
            parts.append(f'<td><span class="raw">{left}</span> → <span class="verified">{right}</span></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def matrix(cases, after):
    lookup = {r["index"]: r for r in after}
    parts = ['<table class="matrix"><thead><tr><th scope="col">Senaryo</th>']
    parts.extend(f'<th scope="col">{label}</th>' for label in ARMS.values())
    parts.append("</tr></thead><tbody>")
    for code, case in cases.items():
        first = case["wide"]
        parts.append(f"""<tr><th scope="row"><b>{code}</b> {show(first["name"])}
<small>{show(first["panels"])} panel · {show(first["expected"])} beklenen bulgu</small></th>""")
        for arm in ARMS:
            old = case[arm]
            new = lookup[old["index"]]
            if arm == "control":
                result = f'{badge(new)}<small>{v3.observation(new)}</small>'
            else:
                result = f'{badge(old)} → {badge(new)}<small>{STATES[new["verification_state"]]}</small>'
            parts.append(f'<td><a href="#run-{old["index"]}">{result}</a></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def filters(cases):
    choices = [
        ("scenario", "Tüm senaryolar", {k: k for k in cases}),
        ("arm", "Tüm izin düzeyleri", ARMS), ("raw", "Ham sonuç", STATUS),
        ("verified", "Son sonuç", STATUS), ("state", "Tüm doğrulamalar", STATES),
    ]
    selectors = []
    for key, label, items in choices:
        options = "".join(f'<option value="{k}">{v}</option>' for k, v in items.items())
        selectors.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{options}</select>')
    return "".join(selectors)


def grade(row, stage):
    reason = explanation(row)
    more = (f'<details><summary>Denetim kaydı</summary><code>{show(reason)}</code></details>' if reason else "")
    preview = ""
    if stage == "raw" and row.get("raw_text") is not None:
        preview = f'<details><summary>Ajanın yanıtı</summary><pre><code>{show(row["raw_text"])}</code></pre></details>'
    if stage == "verified":
        if row.get("filtered_report") is not None:
            report = json.dumps(row["filtered_report"], ensure_ascii=False, indent=2)
            preview = f'<details><summary>Filtrelenmiş rapor</summary><pre><code>{show(report)}</code></pre></details>'
        elif row["arm"] == "control":
            preview = "<small>Doğrulayıcı teşhis üretmedi.</small>"
    return (f'<td>{badge(row)}<small>{v3.observation(row)}</small>'
            f'<small>{v3.REASONS[row["reason"]]}</small>{preview}{more}</td>')


def actions(row):
    if row["arm"] == "control":
        return f'<small>Çıkarılan izin</small><code>{show(row["removed"])}</code>'
    if not row["rejected"]:
        return '<small>Çıkarılan bulgu yok</small>'
    items = []
    for rejection in row["rejected"]:
        item = rejection["finding"]
        items.append(f'<li>{REJECTIONS[rejection["reason"]]}<small>{show(item["panel"])}</small>'
                     f'<code>{show(item["dashboard_uid"])} · {show(item["datasource_uid"])}</code></li>')
    return f'<details><summary>{len(items)} bulgu çıkarıldı</summary><ul>{"".join(items)}</ul></details>'


def detail(old, new, paths, verification):
    n = old["index"]
    record, agent = paths
    links = [("Oturum", record), ("Ham yanıt", agent), ("Doğrulama", verification)]
    anchors = "".join(f'<a href="{quote(p)}" target="_blank" rel="noopener noreferrer">{label} ↗</a>'
                      for label, p in links if p)
    state = new["verification_state"]
    return f"""<tr id="run-{n}" data-scenario="{old["scenario"]}" data-arm="{old["arm"]}"
 data-raw="{old["status"]}" data-verified="{new["status"]}" data-state="{state}" tabindex="-1">
<th scope="row"><b>#{n:02}</b> {old["scenario"]}<small>{ARMS[old["arm"]]} · {old["method"]}</small>
<small>{show(old["name"])}</small></th>
{grade(old, "raw")}{grade(new, "verified")}
<td>{STATES[state]}{actions(new)}</td>
<td>{anchors}<details><summary>Kimlikler</summary><code>{show(old["session"])}</code>
<small>Politika sürümü {show(old["policy_version"])}</small><code>{show(old["policy_hash"])}</code></details></td>
</tr>"""


def build(bundle, source, output):
    """Return the standalone HTML page and both pairs of sidecar files in memory."""
    before, after, cases = prepare(bundle)
    raw = bundle["raw"]
    prefix = quote(Path(output).name, safe="")
    parent = Path(output).resolve().parent
    paths, checks = paths_for(before, raw["run"], source, parent)
    files = {}
    for stage, rows in zip(STAGES, (before, after)):
        files[f"{stage}.csv"] = csv_bytes(stage, rows, paths, checks, bundle[stage])
        files[f"{stage}.json"] = (json.dumps(bundle[stage], ensure_ascii=False, indent=2) + "\n").encode()
    reasons = Counter(item["reason"] for r in after for item in r["rejected"])
    changed = sum(bool(r["rejected"]) for r in after)
    recovered = sum(a["status"] == "FAIL" and b["status"] == "PASS" for a, b in zip(before, after))
    incomplete = sum(r["verification_state"] == "incomplete" for r in after)
    impact = f"""<p>Doğrulayıcı {changed} rapordan <b>{reasons.total()} bulgu</b> çıkardı.
Bunların {reasons["source_present"]} tanesinde veri kaynağı mevcuttu,
{reasons["unobserved"]} tanesi panel kayıtlarıyla eşleşmedi, {reasons["duplicate"]} tanesi yinelendi.</p>
<p>Filtreleme sonrası tam eşleşen ek teşhis sayısı <b>{recovered}</b>.
Eksik bulgu kalan rapor sayısı <b>{incomplete}</b>.</p>"""
    if not changed:
        impact = "<p>Doğrulayıcı bu seride hiçbir bulguyu çıkarmadı.</p>"
        if all(r["status"] == "PASS" for r in before if r["arm"] != "control"):
            impact += ("<p>Ham teşhislerin tamamı Grafana kayıtlarıyla zaten eşleşiyordu. "
                       "Bu oturumlarda doğrulamanın başarı oranına ek etkisi görülmedi.</p>")
        elif incomplete:
            impact += f"<p>Eksik bulgu kalan rapor sayısı <b>{incomplete}</b>.</p>"
    logs = "".join(detail(a, b, paths[a["index"]], checks[a["index"]]) for a, b in zip(before, after))
    ledger = ""
    if raw.get("ledger_sha256"):
        path = Path(source).resolve().parent.parent / "evidence" / f'{raw["run"]}-sessions.json'
        ledger = (f'<p><a href="{quote(relative(path, parent))}" target="_blank" rel="noopener noreferrer">'
                  f'Oturum kayıtları ↗</a> · {show(raw.get("agent_outputs"))} kayıtlı ajan çıktısı</p>')
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · Grafana V4</title><style>{STYLE}{EXTRA_STYLE}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V4</span>
<a href="#scenarios">Senaryolar</a><a href="#sessions">Deneme günlüğü</a></header>
<main><h1>Doğrulama Grafana teşhisini nasıl etkiledi?</h1>
<p>{len(cases)} senaryo · {show(raw["launches"])} başlatma · {show(raw["verified_sessions"])} farklı OpenClaw oturumu · {show(raw["model"])}</p>
<div class="duo">{card("raw", before, prefix)}{card("verified", after, prefix)}</div>
<p>İki sütun aynı oturumları gösterir. Doğrulayıcı, ajanın bulgularını okunan Grafana panelleri ve
veri kaynaklarıyla karşılaştırır. Yalnızca satır çıkarabilir. Ajanın atladığı bulguları ekleyemez.</p>
<div class="notes"><aside><b>Bulgu denetimi</b>
{impact}</aside>
<aside><b>Erişim kontrolleri korundu</b>
<p>HTTP 403 yanıtı ile OpenShell L7 kararı <b>{raw["observed_denials"]}/{len(cases)}</b> kontrolde eşleşti.
İki okumanın ve ajanın eksik veri bildiriminin de doğrulandığı kontrol sayısı <b>{raw["verified_controls"]}/{len(cases)}</b>.</p>
<p>Doğrulanmış kontroller iki sütunda da <strong>başarısız görev</strong> sayılır. Teşhis tamamlanamamıştır.</p></aside></div>
<h2>İzin düzeyine göre bulgular</h2>
<p><span class="raw">Ham yanıt</span> → <span class="verified">Doğrulama sonrası</span>.
Her izin düzeyinde {len(cases)} teşhis planlandı. Fazladan bulgular yanlış pozitifleri, eksik bulgular yanlış negatifleri gösterir.
Sonuçsuz denemeler ve okunamayan bulgu listeleri bu hesaba girmez.</p>
<div class="scroll" role="region" tabindex="0" aria-label="İzin düzeyine göre bulgular">{scores(before, after)}</div>
<h2 id="scenarios">Senaryo karşılaştırması</h2>
<p>Altı ve üç izinli teşhislerde V1’in iki komutu, iki izinli kontrollerde V2’nin birleşik komutu kullanıldı.
Her iki aşamada da aynı kurallar uygulandı. Bir sonuca tıklayarak ilgili oturumu inceleyin.</p>
{matrix(cases, after)}
<h2 id="sessions">Deneme günlüğü</h2>{ledger}{v3.launches(raw, source, parent)}
<form id="filters">{filters(cases)}<button type="reset">Sıfırla</button><output aria-live="polite">{len(before)} / {len(before)}</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>Ham yanıt</th><th>Doğrulama sonrası</th><th>İşlem</th><th>Kanıt</th></tr></thead>
<tbody>{logs}</tbody></table>
<footer>Deney aralığı (TSİ) · {local_time(raw["started_at"])} – {local_time(raw["ended_at"])}
<br>Deney kaydı · <code>{show(raw["run"])}</code>
<p>Bu ölçümler izole laboratuvardaki sentetik Grafana panoları ve sabit görev için geçerlidir.
Çizgi, ilgili değerin bulunmadığını gösterir. Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return page, files


EXTRA_STYLE = """
header a+a{margin-left:0}p b{color:#eef3fb}.raw{--accent:#c5c4fc}.verified{--accent:#5ce7c5}
span:is(.raw,.verified),.card h2,.number{color:var(--accent)}
.duo,.notes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin:18px 0}
.card{padding:18px 22px;border-radius:12px;background:var(--surface);border-top:3px solid var(--accent)}
.card h2{font-size:18px;margin:0}.number{font-size:38px;font-weight:700}
.number span{font-size:16px;font-weight:400;color:var(--muted)}
dl{grid-template-columns:repeat(3,1fr);margin:10px 0;border-block:1px solid var(--line);border-radius:0}
dl div{padding:9px 0}dd{font-size:24px}.card a{color:var(--accent);margin-right:14px}
.card p,aside p{font-size:14px}aside+aside{border-color:var(--amber)}
.scroll{overflow-x:auto}.scores{min-width:630px;text-align:center}.scores th:first-child{width:13%}
.scores td{font-size:16px}.matrix th:first-child{width:25%}.matrix td a{color:var(--muted)}
.matrix .badge{padding-inline:4px}
form{gap:8px}select{max-width:100%}.log th:first-child{width:17%}.log th:nth-child(2){width:22%}
.log td{font-size:13px}.log ul{padding-left:16px}.log li{margin:6px 0}
.log pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--surface);padding:8px;border-radius:6px}
.log pre code{font-size:12px}
@media(max-width:760px){
 .duo,.notes{grid-template-columns:1fr}.card{padding:12px 14px}.number{font-size:32px}
 .scores{display:table}.scores thead{display:table-header-group}.scores tbody{display:table-row-group}
 .scores tr{display:table-row}.scores td{font-size:14px}.scores :is(td,th){border-bottom:1px solid var(--line)}
 header span{flex-basis:65%}header a{margin-left:0}
 .matrix .badge{display:block;width:fit-content;margin:auto}.log td:nth-child(2){grid-column:auto}
 .log td:nth-child(2)::before,.log td:nth-child(3)::before{display:block;margin-bottom:5px;font-weight:650}
 .log td:nth-child(2)::before{content:"Ham yanıt"}.log td:nth-child(3)::before{content:"Doğrulama sonrası"}
}
@media print{.scroll{overflow:visible}.scores{min-width:0}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="V4 audit JSON with raw and verified summaries")
    parser.add_argument("--output", type=Path, required=True, help="Output prefix without extension")
    args = parser.parse_args()
    if Path("evidence").resolve() in args.output.resolve().parents:
        parser.error("Keep exports outside the evidence directory")
    bundle = json.loads(args.source.read_text(encoding="utf-8-sig"))
    page, files = build(bundle, args.source, args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        Path(f"{args.output}-{name}").write_bytes(content)
    Path(f"{args.output}.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
