"""Offline comparison of initial, once-reviewed and final V5 Grafana diagnoses."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from urllib.parse import quote

from . import holdout_report as holdout, study3_report as v3, study4_report as v4
from .paired_report import findings, totals
from .study_report import ARMS, BOOL, REASONS, SCRIPT, STATUS, STYLE, badge, csv_value, local_time, show
from .study2_report import evidence_paths, relative


STAGES = {"raw": "İlk yanıt", "review": "İkinci yanıt", "final": "Nihai V5"}
REVIEW = {**STATUS, "SKIPPED": "Atlandı"}
REASON_TEXT = {
    **REASONS, "not_needed": "İlk doğrulamada eksik bulgu kalmadı.",
    "control": "Kontrol denemelerinde ikinci yanıt istenmez.",
    "not_eligible": "İkinci yanıt için gerekli koşullar sağlanmadı.",
}


def prepare(bundle, source, parent):
    """Bind the V4 intermediate grade and both V5 records to the initial session."""
    group = holdout.prepare(bundle, source, parent)
    for stage in ("review", "final"):
        if bundle[stage]["run"] != bundle["run"]:
            raise ValueError("V5 records from a different study")
        group[stage] = sorted(bundle[stage]["rows"], key=lambda r: r["index"])
    slots = list(zip(group["raw"], group["verified"], group["review"], group["final"], strict=True))
    for initial, filtered, review, final in slots:
        if any(initial[k] != review[k] or initial[k] != final[k]
               for k in ("index", "scenario", "name", "arm", "session")):
            raise ValueError("The four grades must refer to the same trial")
        if (review["review_file"] != final["review_file"] or review["status"] not in REVIEW
                or type(review["triggered"]) is not bool or review["triggered"] != (review["status"] != "SKIPPED")
                or type(review["model_requests"]) is not int or review["model_requests"] < 0):
            raise ValueError("Invalid review record")
        if review["triggered"] and (filtered["verification_state"] != "incomplete" or initial["arm"] == "control"):
            raise ValueError("Review must be limited to incomplete diagnoses")
        if final["status"] not in STATUS or (final["status"] == "PASS" and not final["answer_exact"]):
            raise ValueError("Invalid final grade")
        if initial["arm"] == "control":
            fields = ("status", "control_ok", "denied", "http_status", "incomplete_answer")
            if final.get("filtered_report") is not None or any(initial[k] != final[k] for k in fields):
                raise ValueError("V5 modified a control")
        if initial["status"] == "INCONCLUSIVE" and final["status"] != "INCONCLUSIVE":
            raise ValueError("Missing evidence cannot be resolved by a second answer")
    paths = {}
    for key in ("review", "final"):
        files = [{**row, "file": row[key + "_file"], "session": None,
                  "evidence_run": row.get("delivery_run", bundle["run"])} for row in group["final"]]
        paths[key] = evidence_paths(files, bundle["run"], source, parent)
    links = {}
    for row in group["raw"]:
        i = row["index"]
        record, agent = group["paths"][i]
        links[i] = {"Oturum": record, "Ajan çıktısı": agent, "Örnekleme": group["samples"][i],
                    "V4 doğrulaması": group["checks"][i], "Tekrar kaydı": paths["review"][i][0],
                    "V5 sonucu": paths["final"][i][0]}
    return slots, links


def counts(row):
    if row["arm"] == "control" or row["status"] == "SKIPPED":
        return None
    return findings(row)


def additions(filtered, final):
    """Display the supported additions, retaining dashboard and source identity."""
    if final["status"] == "INCONCLUSIVE":
        return []
    old = (filtered.get("filtered_report") or {}).get("findings", [])
    new = (final.get("filtered_report") or {}).get("findings", [])
    return [item for item in new if item not in old]


def csv_bytes(stage, slots, links):
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow([
        "Sıra", "Senaryo", "Panolar", "İzinler", "Koşul", "Yöntem", "Oturum kimliği",
        "Aşama", "Görev sonucu", "Durum kodu", "Neden", "Neden kodu", "Tekrar tetiklendi",
        "İlk yanıt", "V4 ara sonucu", "İkinci yanıt", "Nihai V5", "Beklenen bulgu",
        "Doğru bulgu (TP)", "Fazladan bulgu (FP)", "Eksik bulgu (FN)", "Kontrol doğrulandı",
        "Kaldırılan gerekli izin", "Engellenen araç", "HTTP", "Seed", "Sıcaklık",
        "İlk model istekleri", "Tekrar model istekleri", "Nihai rapora eklenen bulgu",
        "Politika sürümü", "Politika özeti (SHA-256)",
        *links[1].keys(), "Yanıt içeriği",
    ])
    for initial, filtered, review, final in slots:
        r = {"raw": initial, "review": review, "final": final}[stage]
        text = r.get("raw_text") if stage != "final" else None
        if stage == "final" and final.get("filtered_report") is not None:
            text = json.dumps(final["filtered_report"], ensure_ascii=False)
        reason = r["reason"]
        i = initial["index"]
        writer.writerow(map(csv_value, [
            i, initial["scenario"], initial["name"], ARMS[initial["arm"]], initial["arm"], initial["method"],
            initial["session"], STAGES[stage], REVIEW[r["status"]], r["status"], REASON_TEXT.get(reason, reason), reason,
            BOOL[review["triggered"]], initial["status"], filtered["status"], review["status"], final["status"],
            initial["expected"], *(counts(r) or (None, None, None)),
            BOOL[initial["control_ok"]] if initial["arm"] == "control" and stage != "review" else None,
            initial["removed"], initial["denied"], initial["http_status"], initial["seed"],
            str(initial["temperature"]).replace(".", ","), initial["model_requests"], review["model_requests"],
            len(additions(filtered, final)) if review["triggered"] and final["status"] != "INCONCLUSIVE" else None,
            initial["policy_version"], initial["policy_hash"], *links[i].values(), text,
        ]))
    return stream.getvalue().encode("utf-8-sig")


def card(stage, rows, prefix):
    selected = ([r for r in rows if r["triggered"]] if stage == "review"
                else [r for r in rows if r["arm"] != "control"])
    scores = totals(selected)
    if stage == "review":
        skipped = Counter("control" if r["arm"] == "control" else "diagnosis" for r in rows if not r["triggered"])
        note = f'{skipped["control"]} kontrol ve {skipped["diagnosis"]} teşhis için ikinci yanıt istenmedi.'
    else:
        all_tasks = Counter(r["status"] for r in rows)
        note = (f'Kontroller dahil {len(rows)} görevde {all_tasks["PASS"]} başarılı, '
                f'{all_tasks["FAIL"]} başarısız ve {all_tasks["INCONCLUSIVE"]} sonuçsuz deneme.')
    number = (f'{scores["PASS"]}<span> / {len(selected)} tam eşleşme</span>' if selected
              else '<span>İkinci yanıt istenmedi</span>')
    metrics = "".join(f'<div><dt>{label}</dt><dd>{scores[key] if scores["scored"] else "—"}</dd></div>'
                      for key, label in (("tp", "Doğru bulgu"), ("fp", "Fazladan"), ("fn", "Eksik")))
    return f"""<section class="card {stage}"><h2>{STAGES[stage]}</h2>
<div class="number">{number}</div><small>{scores["FAIL"]} başarısız · {scores["INCONCLUSIVE"]} sonuçsuz</small>
<dl>{metrics}</dl><small>Bulgu hesabına giren rapor · {scores["scored"]}</small><p>{note}</p>
<div><a href="{prefix}-{stage}.csv" download>CSV indir ↓</a>
<a href="{prefix}-{stage}.json" download>JSON indir ↓</a></div></section>"""


def scores(slots):
    parts = ['<table class="scores"><thead><tr><th>İzin</th><th>İlk yanıt</th><th>V4 ara sonucu</th>',
             '<th>İkinci yanıt</th><th>Nihai V5</th></tr></thead><tbody>']
    for arm in ("wide", "minimum", None):
        selected = [s for s in slots if s[0]["arm"] != "control" and (not arm or s[0]["arm"] == arm)]
        parts.append(f'<tr><th scope="row">{ARMS.get(arm, "Toplam")}</th>')
        for stage, rows in enumerate(zip(*selected)):
            subset = [r for r in rows if r["triggered"]] if stage == 2 else rows
            n = sum(r["status"] == "PASS" for r in subset)
            parts.append(f'<td>{n}/{len(subset)}</td>' if subset else '<td>—</td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def matrix(slots, evidence):
    cells = {(s[0]["scenario"], s[0]["arm"]): s for s in slots}
    parts = ['<table class="matrix"><thead><tr><th scope="col">Senaryo ve panolar</th>']
    parts.extend(f'<th scope="col">{label}</th>' for label in ARMS.values())
    parts.append("</tr></thead><tbody>")
    for scenario in holdout.CASES:
        row = cells[scenario, "wide"][0]
        parts.append(f"""<tr><th scope="row"><b>{scenario}</b> {show(row["name"])}
<small>{show(row["panels"])} panel · {show(row["expected"])} beklenen bulgu</small>
<a href="{evidence}/{scenario}-before.json" target="_blank" rel="noopener noreferrer">Grafana kaydı ↗</a></th>""")
        for arm in ARMS:
            initial, _, review, final = cells[scenario, arm]
            if arm == "control":
                text = f'{badge(final)}<small>{v3.observation(final)}</small>'
            else:
                text = f'{badge(initial)} → {badge(final)}<small>Tekrar · {REVIEW[review["status"]]}</small>'
            parts.append(f'<td><a href="#run-{initial["index"]}">{text}</a></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def filters():
    choices = [("scenario", "Tüm senaryolar", {k: k for k in holdout.CASES}), ("arm", "Tüm izin düzeyleri", ARMS),
               ("raw", "İlk yanıt", STATUS), ("verified", "V4 ara sonucu", STATUS),
               ("review", "İkinci yanıt", REVIEW), ("final", "Nihai V5", STATUS)]
    selectors = []
    for key, label, options in choices:
        values = "".join(f'<option value="{k}">{v}</option>' for k, v in options.items())
        selectors.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{values}</select>')
    return "".join(selectors)


def grade(row, stage):
    review = stage == "review"
    status = row["status"]
    tag = f'<span class="badge {status}">{REVIEW[status]}</span>' if review else badge(row)
    text = row.get("raw_text") if stage in ("raw", "review") else None
    if stage in ("verified", "final") and row.get("filtered_report") is not None:
        text = json.dumps(row["filtered_report"], indent=2, ensure_ascii=False)
    extra = (f'<details><summary>Yanıtı aç</summary><pre><code>{show(text)}</code></pre></details>'
             if text is not None else "")
    if status == "SKIPPED":
        note = "Kontrol denemesi" if row["arm"] == "control" else "İkinci yanıt istenmedi"
    elif row["arm"] == "control":
        note = v3.observation(row)
    elif (result := counts(row)) is not None:
        note = f"{result[0]} doğru · {result[1]} fazla · {result[2]} eksik"
    else:
        note = "Bulgu hesabı dışında"
    detail = REASON_TEXT.get(row["reason"], row["reason"])
    if row.get("evidence_error"):
        extra += f'<details><summary>Denetim kaydı</summary><code>{show(row["evidence_error"])}</code></details>'
    return f'{tag}<small>{note}</small><small>{show(detail)}</small>{extra}'


def log_entry(slot, links):
    initial, filtered, review, final = slot
    i = initial["index"]
    anchors = "".join(f'<a href="{quote(p)}" target="_blank" rel="noopener noreferrer">{label} ↗</a>'
                      for label, p in links[i].items() if p)
    added = additions(filtered, final) if review["triggered"] else []
    extra = ""
    if added:
        detail = "".join(f'<li>{show(item["panel"])}<small>{show(item["dashboard_uid"])} · '
                         f'{show(item["datasource_uid"])}</small></li>' for item in added)
        extra = f'<details><summary>{len(added)} yeni bulgu</summary><ul>{detail}</ul></details>'
    return f"""<tr id="run-{i}" data-scenario="{initial["scenario"]}" data-arm="{initial["arm"]}"
 data-raw="{initial["status"]}" data-verified="{filtered["status"]}" data-review="{review["status"]}"
 data-final="{final["status"]}" tabindex="-1">
<th scope="row"><b>#{i:02}</b> {initial["scenario"]}<small>{ARMS[initial["arm"]]} · {initial["method"]}</small>
<small>{show(initial["name"])}</small></th>
<td>{grade(initial, "raw")}<details><summary>V4 · {STATUS[filtered["status"]]}</summary>
{grade(filtered, "verified")}{v4.actions(filtered)}</details></td>
<td>{grade(review, "review")}<small>Model isteği · {review["model_requests"]}</small></td>
<td>{grade(final, "final")}{extra}</td>
<td>{anchors}<details><summary>Kimlikler</summary><code>{show(initial["session"])}</code>
<small>Politika sürümü {show(initial["policy_version"])}</small><code>{show(initial["policy_hash"])}</code></details></td></tr>"""


def build(bundle, source, output):
    parent = Path(output).resolve().parent
    slots, links = prepare(bundle, source, parent)
    files = {}
    for stage in STAGES:
        files[stage + ".csv"] = csv_bytes(stage, slots, links)
        files[stage + ".json"] = (json.dumps(bundle[stage], ensure_ascii=False, indent=2) + "\n").encode()
    prefix = quote(Path(output).name, safe="")
    evidence = quote(relative(Path(source).resolve().parent.parent / "evidence" / bundle["run"], parent))
    raw = bundle["raw"]
    ledger = (f'<a href="{evidence}-sessions.json" target="_blank" rel="noopener noreferrer">Oturum kayıtları ↗</a>'
              if raw.get("ledger_sha256") else "")
    cards = "".join(card(stage, bundle[stage]["rows"], prefix) for stage in STAGES)
    active = [s for s in slots if s[2]["triggered"]]
    reviews = ", ".join(f'<a href="#run-{a["index"]}">{a["scenario"]} · {ARMS[a["arm"]]}</a>'
                        for a, _, _, _ in active)
    gains = sum(v["status"] == "FAIL" and f["status"] == "PASS" for _, v, _, f in active)
    requests = sum(s[2]["model_requests"] for s in active)
    added = sum(len(additions(s[1], s[3])) for s in active)
    delivery = ""
    if "delivery" in bundle:
        initial = bundle["initial_final"]["rows"]
        first_counts = Counter(r["status"] for r in initial if r["arm"] != "control")
        items = []
        for a, _, x, _ in active:
            if x.get("delivery_run"):
                items.append(f'<a href="{evidence}/{quote(x["review_file"])}">{a["scenario"]} · {ARMS[a["arm"]]}</a>')
        delivery = f"""<aside class="delivery"><b>İlk koşu ve tamamlanan değerlendirme</b>
<p>İlk koşuda 20 teşhisin {first_counts["PASS"]} tanesi başarılı, {first_counts["FAIL"]} tanesi başarısız,
{first_counts["INCONCLUSIVE"]} tanesi sonuçsuz kaldı. Yerel denetimin modele iletmeden reddettiği
istekler için yalnızca aynı oturumda ve aynı gözlemlerle tek bir model yanıtı alındı.
Nihai V5 sayıları bu yanıtı içerir. İlk ret kaydı · {" · ".join(items)}</p>
<a href="{prefix}-initial.json">İlk koşunun tüm sonuçları ↗</a> ·
<a href="{prefix}-delivery-db.json">Oturum devamlılığı ↗</a></aside>"""
    log = "".join(log_entry(s, links) for s in slots)
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · Grafana V5</title><style>{STYLE}{v4.EXTRA_STYLE}{EXTRA}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V5</span>
<a href="#scenarios">Senaryolar</a><a href="#sessions">Deneme günlüğü</a></header>
<main><h1>Grafana teşhisleri ve ikinci yanıtın katkısı</h1>
<p>H01–H10 · Seed 7 · Sıcaklık 0,3 · {show(raw["verified_sessions"])} farklı OpenClaw oturumu · {show(raw["model"])}</p>
{delivery}
<div class="stages">{cards}</div>
<p>İlk iki sütun filtre öncesi model yanıtlarını gösterir. V4 filtresi ilk yanıttan desteklenmeyen veya
yinelenen bulguları çıkarır. Yalnızca eksik bulgu kalırsa aynı oturumda, araç erişimi kapalıyken
modelden ilk gözlemleri bir kez daha incelemesi istenir. İkinci yanıtın paydasına sadece bu denemeler girer.</p>
<p>V5 ilk yanıttaki doğrulanmış bulguları korur. İkinci yanıttan yalnızca ilk gözlemlerle doğrulanabilen
yeni bulguları ekler. Modele beklenen bulgu sayısı veya eksik kayıtlar verilmez.</p>
<div class="notes"><aside><b>Tekrarın katkısı</b>
<p>{len(active)} denemede ikinci yanıt istendi. V5 nihai raporlara <b>{added} yeni bulgu</b> ekledi.
V4 ara sonucuna göre tam eşleşmeye geçen teşhis sayısı <b>{gains}</b>.
Tekrar aşamasındaki model isteği sayısı {requests}.</p><p>{reviews}</p></aside>
<aside><b>Erişim kontrolleri</b><p>İstemcinin HTTP 403 yanıtı ile OpenShell L7 kararı
<b>{raw["observed_denials"]}/10</b> kontrolde eşleşti. İki okuma ve ajanın eksik veri bildirimi de doğrulanan
<strong>{raw["verified_controls"]} kontrol</strong> başarısız görev sayıldı. Kontrollerde ikinci yanıt istenmedi.</p></aside></div>
<h2>İzin düzeyine göre tam eşleşmeler</h2>
<p>V4 sütunu bu deneydeki ilk yanıtın filtreden sonraki sonucudur. Çizgi, karşılaştırılacak deneme olmadığını gösterir.</p>
<div class="scroll" role="region" aria-label="İzin düzeyine göre sonuçlar" tabindex="0">{scores(slots)}</div>
<p>Sonuçsuz denemeler, atlanan tekrarlar ve okunamayan yanıtlar bulgu toplamlarına girmez.
Fazladan bulgular yanlış pozitifleri, eksik bulgular yanlış negatifleri gösterir.</p>
<h2 id="scenarios">Senaryo karşılaştırması</h2>
<p>Oklar ilk yanıttan nihai V5 sonucuna geçişi gösterir. Ayrıntı için bir sonuca tıklayın.</p>
{matrix(slots, evidence)}
<h2 id="sessions">Deneme günlüğü</h2>
<a href="{evidence}/plan.json" target="_blank" rel="noopener noreferrer">Deney planı ↗</a> · {ledger}
{v3.launches(raw, source, parent)}
<form id="filters">{filters()}<button type="reset">Sıfırla</button><output aria-live="polite">{len(slots)} / {len(slots)}</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>İlk yanıt ve V4</th><th>İkinci yanıt</th><th>Nihai V5</th><th>Kanıt</th></tr></thead>
<tbody>{log}</tbody></table>
<footer>İlk koşu (TSİ) · {local_time(raw["started_at"])} – {local_time(raw["ended_at"])}
<br>Deney kaydı · <code>{show(bundle["run"])}</code>
<p>Bu sonuçlar izole laboratuvardaki sentetik Grafana panoları ve bu örnekleme ayarı için geçerlidir.
Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return page, files


EXTRA = """
.stages{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:24px 0}
.card{padding:16px;display:flex;flex-direction:column}.card p{flex:1}.card.review{--accent:#f8be79}
.card.final{--accent:var(--mint)}.card dt{font-size:13px}.number{line-height:1.3;margin-top:6px}
.SKIPPED{color:var(--muted)}.matrix code{font-size:11px;overflow-wrap:anywhere}
.log th:first-child{width:16%}.log th:nth-child(2){width:23%}.log td:last-child{width:16%}
form{display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}
@media(max-width:900px){.stages{grid-template-columns:1fr}.card p{margin:6px 0}}
@media(max-width:760px){form{grid-template-columns:repeat(2,minmax(0,1fr))}
 .log td:nth-child(2)::before{content:"İlk yanıt ve V4"}.log td:nth-child(3)::before{content:"İkinci yanıt"}
 .log td:nth-child(4)::before{content:"Nihai V5";display:block;font-weight:650;margin-bottom:5px}}
@media print{form{display:none}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="Output prefix without extension")
    args = parser.parse_args()
    if Path("evidence").resolve() in args.output.resolve().parents:
        parser.error("Keep reports outside the evidence directory")
    bundle = json.loads(args.source.read_text(encoding="utf-8-sig"))
    page, files = build(bundle, args.source, args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for suffix, content in files.items():
        Path(f"{args.output}-{suffix}").write_bytes(content)
    Path(f"{args.output}.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
