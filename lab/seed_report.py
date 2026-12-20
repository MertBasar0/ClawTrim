"""Offline Turkish dashboard for the two V4 cohorts at temperature 0.3."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from urllib.parse import quote

from . import study3_report as v3, study4_report as v4
from .paired_report import totals
from .study_report import ARMS, BOOL, SCRIPT, STATUS, STYLE, badge, csv_value, local_time, show
from .study2_report import evidence_paths, relative


CHANGES = {
    "fixed": "Düzeltilen teşhis", "remaining": "Başarısız kalan teşhis",
    "correct": "Başta doğru teşhis", "control": "Doğrulanmış kontrol",
    "unexpected": "Beklenmeyen kontrol yanıtı", "inconclusive": "Sonuçsuz",
}


def outcome(old, new):
    if "INCONCLUSIVE" in (old["status"], new["status"]):
        return "inconclusive"
    if new["arm"] == "control":
        return "control" if new["control_ok"] else "unexpected"
    if new["status"] == "FAIL":
        return "remaining"
    return "fixed" if old["status"] == "FAIL" else "correct"


def prepare(data, source, parent):
    """Bind every raw/verified pair to its seed, session and sampling evidence."""
    if sorted(data["seeds"]) != [7, 2026] or data["temperature"] != 0.3:
        raise ValueError("Expected only seeds 7 and 2026 at temperature 0.3")
    cohorts = sorted(data["cohorts"], key=lambda c: c["seed"])
    if [c["seed"] for c in cohorts] != sorted(data["seeds"]) or len({c["run"] for c in cohorts}) != 2:
        raise ValueError("Expected one distinct run per seed")
    if len({c["raw"]["model"] for c in cohorts}) != 1:
        raise ValueError("The cohorts used different models")
    groups, seen = [], set()
    for cohort in cohorts:
        seed, temp = cohort["seed"], cohort["temperature"]
        if temp != data["temperature"] or type(seed) is not int:
            raise ValueError("Inconsistent sampling settings")
        before, after, _ = v4.prepare(cohort)
        paths, checks = v4.paths_for(before, cohort["run"], source, parent)
        samples = evidence_paths([{**r, "file": r["sampling_file"], "session": None} for r in before],
                                 cohort["run"], source, parent)
        for a, b in zip(before, after, strict=True):
            fields = ("seed", "temperature", "model_requests", "sampling_file", "native_requests", "sampling_verified")
            if (a["seed"] != seed or a["temperature"] != temp or type(a["model_requests"]) is not int
                    or a["model_requests"] < 0 or any(a.get(k) != b.get(k) for k in fields)):
                raise ValueError("Trial has inconsistent sampling evidence")
            if a["session"]:
                if a["session"] in seen:
                    raise ValueError("Duplicate OpenClaw session")
                seen.add(a["session"])
        groups.append({"bundle": cohort, "raw": before, "verified": after, "paths": paths,
                       "checks": checks, "samples": {i: path for i, (path, _) in samples.items()}})
    return groups


def export(groups, data, stage):
    """Keep original run metadata in JSON and retain V4 columns in the combined CSV."""
    summaries = []
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    for group in groups:
        cohort = group["bundle"]
        summary = cohort[stage]
        base = v4.csv_bytes(stage, group[stage], group["paths"], group["checks"], summary)
        records = csv.reader(StringIO(base.decode("utf-8-sig"), newline=""), delimiter=";")
        columns = next(records)
        if not summaries:
            writer.writerow(["Seed", "Sıcaklık", "Model isteği", "Örnekleme dosyası", "Değişim",
                             "Örnekleme doğrulandı", "İlk ayarları eşleşen istek", *columns])
        summaries.append({**summary, "seed": cohort["seed"], "temperature": cohort["temperature"]})
        for record, a, b in zip(records, group["raw"], group["verified"], strict=True):
            writer.writerow([a["seed"], str(a["temperature"]).replace(".", ","), a["model_requests"],
                             csv_value(group["samples"][a["index"]]), CHANGES[outcome(a, b)],
                             BOOL[a.get("sampling_verified")], csv_value(a.get("native_requests")), *record])
    payload = {"seeds": [c["seed"] for c in summaries], "temperature": data["temperature"],
               "view": stage, "cohorts": summaries}
    return stream.getvalue().encode("utf-8-sig"), (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode()


def transition(left, right):
    return f'<span class="raw">{left}</span> → <span class="verified">{right}</span>'


def scores(groups, before, after):
    parts = ['<table class="scores"><thead><tr><th>Seed</th><th>6 izin</th><th>3 izin</th>',
             '<th>Doğru bulgu</th><th>Fazladan bulgu</th><th>Eksik bulgu</th>',
             '<th>Doğrulanan kontrol</th><th>Sonuçsuz</th></tr></thead><tbody>']
    samples = [(g["bundle"]["seed"], g["raw"], g["verified"]) for g in groups]
    for label, old, new in [*samples, ("Toplam", before, after)]:
        parts.append(f'<tr><th scope="row">{label}</th>')
        for arm in ("wide", "minimum"):
            passed = [sum(r["arm"] == arm and r["status"] == "PASS" for r in rows) for rows in (old, new)]
            parts.append(f'<td>{transition(*passed)}</td>')
        values = [totals([r for r in rows if r["arm"] != "control"]) for rows in (old, new)]
        for key in ("tp", "fp", "fn"):
            stats = [v[key] if v["scored"] else "—" for v in values]
            parts.append(f'<td>{transition(*stats)}</td>')
        controls = [r for r in new if r["arm"] == "control"]
        unverified = sum(r["status"] == "INCONCLUSIVE" for r in new)
        parts.append(f'<td>{sum(r["control_ok"] is True for r in controls)}/{len(controls)}</td>'
                     f'<td>{unverified}</td></tr>')
    return "".join(parts) + "</tbody></table>"


def anchor(row):
    return f'run-{row["seed"]}-{row["index"]}'


def matrix(pairs):
    groups = {}
    for a, b in pairs:
        groups.setdefault((a["scenario"], a["seed"]), {})[a["arm"]] = (a, b)
    parts = ['<table class="matrix"><thead><tr><th scope="col">Senaryo ve seed</th>']
    parts.extend(f'<th scope="col">{label}</th>' for label in ARMS.values())
    parts.append("</tr></thead><tbody>")
    for (scenario, seed), case in sorted(groups.items()):
        row = case["wide"][0]
        parts.append(f'<tr><th scope="row"><b>{scenario}</b> {show(row["name"])}'
                     f'<small>Seed {seed} · {show(row["expected"])} beklenen bulgu</small></th>')
        for arm in ARMS:
            old, new = case[arm]
            if arm == "control":
                result = f'{badge(new)}<small>{v3.observation(new)}</small>'
            else:
                result = f'{badge(old)} → {badge(new)}<small>{CHANGES[outcome(old, new)]}</small>'
            parts.append(f'<td><a href="#{anchor(old)}">{result}</a></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def impact(pairs):
    changed = [(a, b) for a, b in pairs if b["rejected"]]
    fixed = sum(outcome(a, b) == "fixed" for a, b in pairs)
    counts = Counter(item["reason"] for _, r in changed for item in r["rejected"])
    if not changed:
        return "<p>Filtre iki seride de bulgu çıkarmadı. Başarılı teşhis sayısı değişmedi.</p>"
    breakdown = " · ".join(f"{v4.REJECTIONS[k]} ({v})" for k, v in counts.items())
    items = []
    for a, b in changed:
        reasons = Counter(item["reason"] for item in b["rejected"])
        labels = " · ".join(f"{v4.REJECTIONS[k]} × {v}" for k, v in reasons.items())
        items.append(f'<li><a href="#{anchor(a)}">Seed {a["seed"]} · {a["scenario"]} · {ARMS[a["arm"]]}</a>'
                     f' · {CHANGES[outcome(a, b)]}<small>{labels}</small></li>')
    return f"""<p>Doğrulayıcı {len(changed)} rapordan {counts.total()} bulgu çıkardı.
Filtreleme sonrasında <b>{fixed} ek teşhis</b> tam eşleşti.</p><p>{breakdown}</p>
<details class="corrections"><summary>Çıkarılan bulgular ve etkilenen oturumlar</summary>
<ul>{"".join(items)}</ul></details>"""


def filters(before):
    choices = [("seed", "Tüm seed değerleri", {k: f"Seed {k}" for k in sorted({r["seed"] for r in before})}),
               ("arm", "Tüm izin düzeyleri", ARMS),
               ("scenario", "Tüm senaryolar", {k: k for k in sorted({r["scenario"] for r in before})}),
               ("raw", "Ham sonuç", STATUS), ("verified", "Son sonuç", STATUS),
               ("state", "Tüm doğrulamalar", v4.STATES), ("change", "Tüm değişimler", CHANGES)]
    selectors = []
    for key, label, options in choices:
        values = "".join(f'<option value="{k}">{v}</option>' for k, v in options.items())
        selectors.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{values}</select>')
    return "".join(selectors)


def detail(a, b, group):
    n = a["index"]
    record, agent = group["paths"][n]
    targets = [("Oturum", record), ("Ham yanıt", agent), ("Doğrulama", group["checks"][n]),
               ("Örnekleme", group["samples"][n])]
    links = "".join(f'<a href="{quote(p)}" target="_blank" rel="noopener noreferrer">{label} ↗</a>'
                    for label, p in targets if p)
    state, change = b["verification_state"], outcome(a, b)
    sample_status = (f'<small>Örnekleme doğrulandı · {BOOL[a["sampling_verified"]]}</small>'
                     if "sampling_verified" in a else "")
    return f"""<tr id="{anchor(a)}" data-seed="{a["seed"]}" data-scenario="{a["scenario"]}" data-arm="{a["arm"]}"
 data-raw="{a["status"]}" data-verified="{b["status"]}" data-state="{state}" data-change="{change}" tabindex="-1">
<th scope="row"><b>#{n:02}</b> {a["scenario"]}<small>Seed {a["seed"]} · {ARMS[a["arm"]]}</small>
<small>{show(a["name"])}</small><small>{a["model_requests"]} model isteği</small>{sample_status}</th>
{v4.grade(a, "raw")}{v4.grade(b, "verified")}
<td>{CHANGES[change]}<small>{v4.STATES[state]}</small>{v4.actions(b)}</td>
<td>{links}<details><summary>Kimlikler</summary><code>{show(a["session"])}</code>
<small>Politika sürümü {show(a["policy_version"])}</small><code>{show(a["policy_hash"])}</code></details></td>
</tr>"""


def provenance(group, source, parent):
    cohort = group["bundle"]
    summary = cohort["raw"]
    run = summary["run"]
    ledger = ""
    if summary.get("ledger_sha256"):
        path = Path(source).resolve().parent.parent / "evidence" / f"{run}-sessions.json"
        ledger = f' · <a href="{quote(relative(path, parent))}" target="_blank" rel="noopener noreferrer">Oturum kayıtları ↗</a>'
    requests = sum(r["model_requests"] for r in group["raw"])
    sampling = ""
    if all("native_requests" in r and "sampling_verified" in r for r in group["raw"]):
        native = sum(r["native_requests"] for r in group["raw"])
        verified = sum(r["sampling_verified"] is True for r in group["raw"])
        sampling = (f"<br>Örnekleme kaydı doğrulanan deneme · {verified}/{len(group['raw'])}"
                    f"<br>OpenClaw’ın gönderdiği seed ve sıcaklık {native} istekte planla eşleşti."
                    f" Yerel aracı kalan {requests - native} isteğin ayarlarını uyguladı.")
    return f"""<p><b>Seed {cohort["seed"]}</b> · {local_time(summary["started_at"])} – {local_time(summary["ended_at"])} TSİ
<br>{show(summary["launches"])} başlatma · {show(summary["verified_sessions"])} oturum · {requests} model isteği{sampling}
<br><code>{show(run)}</code>{ledger}</p>{v3.launches(summary, source, parent)}"""


def concordance(records):
    if not records:
        return ""
    rows = [r for r in records if r["arm"] != "control" and r["same_raw_findings"] is not None]
    if not rows:
        return "<p>İki seride de aynı girdilerle değerlendirilebilen teşhis çifti bulunamadı.</p>"
    raw = sum(r["same_raw_findings"] for r in rows)
    filtered = sum(r["same_filtered_findings"] for r in rows)
    text = sum(r["same_text"] for r in rows)
    return f"""<h2>Tohum değiştiğinde yanıtlar ne kadar tutarlıydı?</h2>
<p>Aynı izinlerle, aynı panel ve veri kaynağı kayıtlarını okuyan <b>{len(rows)}/20</b> teşhis çifti karşılaştırılabildi.
Ham metinler <b>{text}/{len(rows)}</b> çiftte birebir aynıydı.
Sıralamayı dikkate almadan karşılaştırdığımızda bulgular ham yanıtlarda <b>{raw}/{len(rows)}</b>,
doğrulama sonrasında <b>{filtered}/{len(rows)}</b> çiftte eşleşti.
İki yanıtın birbiriyle eşleşmesi doğruluğu tek başına göstermez.</p>"""


def build(data, source, output):
    parent = Path(output).resolve().parent
    groups = prepare(data, source, parent)
    prefix = quote(Path(output).name, safe="")
    files = {}
    for stage in v4.STAGES:
        files[stage + ".csv"], files[stage + ".json"] = export(groups, data, stage)
    before = [r for group in groups for r in group["raw"]]
    after = [r for group in groups for r in group["verified"]]
    pairs = list(zip(before, after, strict=True))
    controls = [r for r in after if r["arm"] == "control"]
    denials = sum(g["bundle"]["raw"]["observed_denials"] for g in groups)
    verified = sum(r["control_ok"] is True for r in controls)
    sessions = sum(g["bundle"]["raw"]["verified_sessions"] for g in groups)
    unknown = sum(r["status"] == "INCONCLUSIVE" for r in after)
    failed_controls = sum(r["status"] == "FAIL" and not r["control_ok"] for r in controls)
    incomplete = sum(r["verification_state"] == "incomplete" for r in after)
    log = "".join(detail(a, b, group) for group in groups for a, b in zip(group["raw"], group["verified"]))
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · V4 örnekleme deneyi</title><style>{STYLE}{v4.EXTRA_STYLE}{EXTRA}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V4</span>
<a href="#scenarios">Senaryolar</a><a href="#sessions">Deneme günlüğü</a></header>
<main><h1>İki farklı model tohumuyla Grafana teşhisi</h1>
<p>Tohumlar 7 ve 2026 · Sıcaklık 0,3 · 10 senaryo · {sessions} farklı OpenClaw oturumu · {show(groups[0]["bundle"]["raw"]["model"])}</p>
<div class="duo">{v4.card("raw", before, prefix)}{v4.card("verified", after, prefix)}</div>
<p>İki sütun aynı oturumların farklı aşamalarını gösterir. Doğrulayıcı yalnızca gözlemlerle desteklenmeyen,
mevcut bir veri kaynağını hatalı gösteren veya yinelenen bulguları çıkarır. Eksik bulgu ekleyemez.
Önceki sıfır sıcaklık deneyi bu toplamlara dahil edilmedi.</p>
<h2>Model tohumuna göre sonuçlar</h2>
<p>{transition("Ham yanıt", "Doğrulama sonrası")}. Her seri 6 ve 3 izinle onar teşhis denemesi ve 10 kontrol içerir.
İlk iki izin sütunu başarılı teşhis sayısını gösterir.</p>
<div class="scroll" role="region" aria-label="Seed değerine göre karşılaştırma" tabindex="0">{scores(groups, before, after)}</div>
<div class="notes"><aside><b>Filtre hangi hataları giderdi?</b>{impact(pairs)}
<p>Filtreleme sonrası hâlâ eksik bulgu içeren rapor sayısı <b>{incomplete}</b>.</p></aside>
<aside><b>Erişim engelleri</b>
<p>İstemcinin HTTP 403 yanıtı ile OpenShell L7 kararı <b>{denials}/{len(controls)}</b> kontrolde eşleşti.
İki okumanın ve ajanın eksik veri bildiriminin de doğrulandığı <strong>{verified} kontrol</strong>
her iki aşamada da başarısız görev sayıldı. Beklenmeyen kontrol yanıtı sayısı {failed_controls}.</p></aside></div>
<p>Kanıtı doğrulanamayan <b>{unknown} deneme</b> sonuçsuz kaldı. Bu denemeler ve okunamayan bulgu listeleri
doğru, fazladan ve eksik bulgu sayılarına dahil edilmedi. Fazladan bulgular yanlış pozitifleri,
eksik bulgular yanlış negatifleri gösterir.</p>
{concordance(data.get("pairs"))}
<h2 id="scenarios">Aynı senaryoda iki tohum</h2>
<p>Teşhislerde V1’in iki komutu, iki izinli kontrollerde V2’nin birleşik komutu kullanıldı.
Ham ve filtrelenmiş sonuçları birlikte incelemek için bir oturuma tıklayın.</p>
{matrix(pairs)}
<h2 id="sessions">Deneme günlüğü</h2>
<form id="filters">{filters(before)}<button type="reset">Sıfırla</button><output aria-live="polite">{len(before)} / {len(before)}</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>Ham yanıt</th><th>Doğrulama sonrası</th><th>İşlem</th><th>Kanıt</th></tr></thead>
<tbody>{log}</tbody></table>
<footer>{"".join(provenance(g, source, parent) for g in groups)}
<p>Sonuçlar bu iki örnekleme ayarıyla izole laboratuvarda denenen sentetik Grafana panoları için geçerlidir.
Çizgi, ilgili değerin bulunmadığını gösterir. Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return page, files


EXTRA = """
.scores{min-width:860px}.scores th:first-child{width:10%}
.scores tbody tr:last-child{background:var(--surface)}.scores tbody tr:last-child>*{font-weight:650}
.matrix tbody tr:nth-child(4n+1),.matrix tbody tr:nth-child(4n+2){background:var(--surface)}
.corrections li{margin-top:8px}.corrections ul{padding-left:16px}
form{display:grid;grid-template-columns:repeat(4,minmax(0,1fr)) auto}output{margin-left:0}
@media(max-width:760px){form{grid-template-columns:repeat(2,minmax(0,1fr))}#change{grid-column:1/-1}}
@media print{form{display:none}.scores{min-width:0}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="Output prefix without extension")
    args = parser.parse_args()
    if Path("evidence").resolve() in args.output.resolve().parents:
        parser.error("Keep reports outside the evidence directory")
    data = json.loads(args.source.read_text(encoding="utf-8-sig"))
    page, files = build(data, args.source, args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for suffix, content in files.items():
        Path(f"{args.output}-{suffix}").write_bytes(content)
    Path(f"{args.output}.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
