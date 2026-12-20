"""Build a standalone Turkish study report and a semicolon-delimited Excel export."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
import hashlib
from html import escape
from io import StringIO
import os
from pathlib import Path
from urllib.parse import quote


ARMS = {"wide": "6 izin", "minimum": "3 izin", "control": "2 izin · Kontrol"}
STATUS = {"PASS": "Başarılı", "FAIL": "Başarısız", "INCONCLUSIVE": "Sonuçsuz"}
REASONS = {
    "exact": "Teşhis Grafana verileriyle birebir eşleşti.",
    "expected_denial": "OpenShell erişimi engelledi. Ajan verinin eksik olduğunu bildirdi.",
    "wrong_diagnosis": "Teşhis Grafana verileriyle eşleşmedi.",
    "invalid_report": "Ajan raporu beklenen biçimde değildi.",
    "unexpected_control_report": "Ajan kontrol denemesinde beklenen eksik veri yanıtını vermedi.",
    "incomplete_evidence": "Doğrulama için yeterli kanıt yok.",
    "runtime_error": "Çalıştırma sırasında hata oluştu.",
}
BOOL = {True: "Evet", False: "Hayır", None: "—"}


def show(value):
    return "—" if value is None else escape(str(value))


def local_time(iso):
    dt = datetime.fromisoformat(iso).astimezone(timezone(timedelta(hours=3)))
    return dt.strftime("%d.%m.%Y %H.%M.%S")


def csv_value(value):
    # Prevent Excel from evaluating an identifier or a file name as a formula.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def diagnostic(row):
    return row.get("evidence_error") or " · ".join(row.get("errors", []))


def followup(row):
    return row.get("postcheck", row)


def csv_bytes(rows, paths):
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow([
        "Sıra", "Senaryo", "Panolar", "İzinler", "Koşul", "Kaldırılan gerekli izin",
        "Görev sonucu", "Durum kodu", "Neden", "Neden kodu", "Kontrol doğrulandı",
        "Panel sayısı", "Beklenen bulgu", "Raporlanan bulgu", "Engellenen araç", "HTTP",
        "Grafana değişmedi", "Süre (ms)", "Oturum kimliği", "Politika sürümü",
        "Politika özeti (SHA-256)", "Doğrulayıcı kaydı", "Kanıt dosyası", "Ajan çıktısı",
        "Çalışan komut", "Ek denetim sonucu", "Ek denetim durum kodu", "Ek denetim nedeni",
        "Ek denetim bulgu sayısı", "Ek denetimde kontrol doğrulandı", "Ek denetim HTTP",
        "Sıkıştırılmış kayıt açıldı", "Teşhis tam eşleşti", "Ajan eksik veri bildirdi",
    ])
    for r in rows:
        review = followup(r)
        writer.writerow(map(csv_value, [
            r["index"], r["scenario"], r["name"], ARMS[r["arm"]], r["arm"], r["removed"],
            STATUS[r["status"]], r["status"], REASONS[r["reason"]], r["reason"],
            BOOL[r["control_ok"]] if r["arm"] == "control" else None, r["panels"],
            r["expected"], r["reported"], r["denied"], r["http_status"], BOOL[r["unchanged"]],
            r["duration_ms"], r["session"], r["policy_version"], r["policy_hash"],
            diagnostic(r), *paths[r["index"]],
            r.get("command_count"), STATUS[review["status"]], review["status"], REASONS[review["reason"]],
            review["reported"], BOOL[review["control_ok"]] if r["arm"] == "control" else None,
            review["http_status"], BOOL["postcheck" in r],
            BOOL[r.get("answer_exact")] if r["arm"] != "control" else None,
            BOOL[r.get("incomplete_answer")],
        ]))
    return stream.getvalue().encode("utf-8-sig")


def badge(row):
    kind = "expected" if row["control_ok"] else row["status"]
    return f'<span class="badge {kind}">{STATUS[row["status"]]}</span>'


def matrix_cell(r):
    if "postcheck" in r:
        review = followup(r)
        note = f'Ek denetim · {STATUS[review["status"]]}'
        if review.get("control_ok"):
            note += " (403)"
        elif review["reported"] is not None:
            note += f' ({show(review["reported"])}/{show(r["expected"])})'
    elif r["control_ok"]:
        note = "Beklenen ret · 403"
    elif r.get("supplemental"):
        note = "403 · 1/2 komut"
    elif r["status"] == "INCONCLUSIVE" and r.get("answer_exact"):
        note = f'{show(r["reported"])}/{show(r["expected"])} doğru · kayıt sorunu'
    elif r["http_status"] is not None:
        note = f'HTTP {show(r["http_status"])}'
    elif r["reported"] is None:
        note = "Bulgu sayısı yok"
    else:
        note = f'{show(r["reported"])} / {show(r["expected"])} bulgu'
    return (f'<td><a href="#run-{r["index"]}">{badge(r)}<small>{note}</small></a></td>')


def matrix(rows, by_case):
    headers = []
    for arm, label in ARMS.items():
        totals = Counter(r["status"] for r in rows if r["arm"] == arm)
        count = " · ".join(f"{n} {STATUS[k].lower()}" for k in STATUS if (n := totals[k]))
        headers.append(f'<th scope="col">{label}<small>{count}</small></th>')
    parts = ['<table class="matrix"><thead><tr><th scope="col">Senaryo</th>',
             *headers, '</tr></thead><tbody>']
    for case, data in sorted(by_case.items()):
        first = data["wide"]
        cells = "".join(matrix_cell(data[a]) for a in ARMS)
        parts.append(f"""<tr><th scope="row"><b>{show(case)}</b> {show(first["name"])}
<small>{show(first["panels"])} panel · {show(first["expected"])} beklenen bulgu</small></th>
{cells}</tr>""")
    return "".join(parts) + "</tbody></table>"


def detail(r, path, agent):
    number = r["index"]
    arm = r["arm"]
    status = r["status"]
    scenario = show(r["scenario"])
    removed = f'<small>Çıkarılan araç</small><code>{show(r["removed"])}</code>' if r["removed"] else ""
    denial = (f'<small>HTTP {show(r["http_status"])} · <code>{show(r["denied"])}</code></small>'
              if r["denied"] else "")
    error = diagnostic(r)
    if "postcheck" in r:
        review = followup(r)
        extra = (f'<div>Ek denetim {badge(review)}</div>{REASONS[review["reason"]]}'
                 f'<small>{show(diagnostic(review))}</small>')
        if review["denied"]:
            extra += f'<small>HTTP {show(review["http_status"])} · <code>{show(review["denied"])}</code></small>'
        findings = (f'<small>Ek denetim</small>{show(review["reported"])} / {show(r["expected"])} bulgu'
                    if r["reported"] != review["reported"] else "")
    else:
        extra, findings = "", ""
    note = (f'<details><summary>Doğrulayıcı kaydı</summary><code>{show(error)}</code></details>'
            if error else "")
    if r["status"] == "INCONCLUSIVE" and r.get("answer_exact") and not extra:
        note = f'<div>Teşhis tam eşleşti. {show(error)}</div>'
    result = (f'<a href="{quote(agent)}" target="_blank" rel="noopener noreferrer">Ajan çıktısı ↗</a>'
              if agent else "")
    ms = r["duration_ms"]
    duration = "—" if ms is None else f"{ms / 1000:.2f} sn".replace(".", ",")
    return f"""<tr id="run-{number}" data-status="{status}" data-scenario="{scenario}" data-arm="{arm}" tabindex="-1">
<th scope="row"><b>#{number:02}</b> {scenario}<small>{ARMS[arm]}</small>{removed}</th>
<td>{badge(r)}<div>{REASONS[r["reason"]]}</div>{denial}{extra}{note}</td>
<td><small>Raporlanan / beklenen</small>{show(r["reported"])} / {show(r["expected"])} bulgu
{findings}<small>Grafana değişmedi</small>{BOOL[r["unchanged"]]}
<small>Çalışan komut</small>{show(r.get("command_count"))} / 2</td>
<td>{duration}<small>Politika sürümü {show(r["policy_version"])}</small>
<details><summary>Kimlikler</summary><small>OpenClaw oturumu</small><code>{show(r["session"])}</code>
<small>Politika özeti</small><code>{show(r["policy_hash"])}</code></details>
<a href="{quote(path)}" target="_blank" rel="noopener noreferrer">Kanıt #{number:02} ↗</a>{result}</td></tr>"""


def build(summary, bundle, output):
    """Render audited rows without dropping failures or unknown observations."""
    rows = sorted(summary["rows"], key=lambda r: r["index"])
    paths, by_case = {}, {}
    root, parent = Path(bundle).resolve(), Path(output).resolve().parent
    for row in rows:
        path = (root / row["file"]).resolve()
        if root not in path.parents:
            raise ValueError("Evidence path outside the study")
        agent = path.with_name(path.stem + "-agent.json")
        paths[row["index"]] = (
            Path(os.path.relpath(path, parent)).as_posix(),
            Path(os.path.relpath(agent, parent)).as_posix() if not agent.is_symlink() and agent.is_file() else None,
        )
        group = by_case.setdefault(row["scenario"], {})
        if row["arm"] in group or row["arm"] not in ARMS:
            raise ValueError("Unexpected study arm")
        group[row["arm"]] = row
    if len(rows) != 30 or len(paths) != 30 or any(case.keys() != ARMS.keys() for case in by_case.values()):
        raise ValueError("Expected a complete 10 × 3 study")

    status = Counter(r["status"] for r in rows)
    controls = sum(r["control_ok"] is True for r in rows if r["arm"] == "control")
    blocked = sum(followup(r)["http_status"] == 403 and followup(r)["denied"] == r["removed"]
                  for r in rows if r["arm"] == "control")
    paired = sum(case["wide"]["status"] == case["minimum"]["status"] == "PASS"
                 for case in by_case.values())
    reviewed_pairs = sum(followup(case["wide"])["status"] == followup(case["minimum"])["status"] == "PASS"
                         for case in by_case.values())
    restored = sum("postcheck" in row for row in rows)
    partial = sum(bool(row.get("supplemental")) for row in rows)
    second = Counter(followup(r)["status"] for r in rows)
    post_controls = sum(followup(r)["control_ok"] is True for r in rows if r["arm"] == "control")
    total_panels = sum(case["wide"]["panels"] for case in by_case.values())
    total_broken = sum(case["wide"]["expected"] for case in by_case.values())
    denial_text = f"İstemci ve OpenShell, 10 kontrol denemesinin {blocked} tanesinde aynı erişim reddini kaydetti."
    followup_note = ""
    if summary.get("transcript_sha256"):
        exact = sum(r.get("answer_exact") is True for r in rows if r["arm"] != "control")
        matching = (f"Altı ve üç izinli koşuların her birinde teşhis doğruydu. İki politika da {total_broken} "
                    "hatalı referansın tümünü buldu. Yanlış pozitif yoktu." if exact == 20
                    else f"Altı ve üç izinli koşularda 20 yanıttan {exact} tanesi tam eşleşti.")
        exceptions = "".join(f'<p><a href="#run-{r["index"]}">#{r["index"]:02}</a> · {show(diagnostic(r))}</p>'
                             for r in rows if r.get("answer_exact") and r["status"] == "INCONCLUSIVE"
                             and "postcheck" not in r)
        followup_note = f"""<aside><b>Ek denetim · Aynı oturumlar</b>
<p>İlk okuyucunun açamadığı {restored} sıkıştırılmış OpenClaw kaydını aynı ölçütlerle inceledik.
Ek denetim sonunda <b>{second["PASS"]} başarılı, {second["FAIL"]} başarısız, {second["INCONCLUSIVE"]} sonuçsuz</b> görev var.
{matching} Her iki koşulda da tüm kanıtları doğrulanan senaryo sayısı <b>{reviewed_pairs}/10</b>.</p>
<p>{denial_text}
İki komutun da kaydedildiği ve ajanın eksik veriyi bildirdiği kontrol sayısı <b>{post_controls}/10</b>.</p>
<p>{partial} oturumda ajan ilk retten sonra ikinci komutu çalıştırmadı. Bu oturumlar sonuçsuz kaldı.
İlk sayımlar korundu. Hiçbir oturum tekrarlanmadı.</p>{exceptions}</aside>"""
    counts = "".join(f'<div class="{s}"><dt>{label}</dt><dd>{status[s]}</dd></div>'
                     for s, label in STATUS.items())
    selectors = []
    for key, label, items in [("scenario", "Tüm senaryolar", {k: k for k in sorted(by_case)}),
                              ("arm", "Tüm izin düzeyleri", ARMS), ("status", "Tüm sonuçlar", STATUS)]:
        options = "".join(f'<option value="{show(k)}">{show(v)}</option>' for k, v in items.items())
        selectors.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{options}</select>')
    details = "".join(detail(r, *paths[r["index"]]) for r in rows)
    csv_path = quote(Path(output).name + ".csv", safe="")
    digest = b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode("ascii")
    html = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · Grafana izin deneyi</title><style>{STYLE}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell</span><a href="{csv_path}" download>CSV indir ↓</a></header>
<main><h1>Grafana teşhisi için kaç izin gerekiyor?</h1>
<p>10 senaryo · {total_panels} hedef panel · {total_broken} hatalı referans · {show(summary["verified_sessions"])} farklı OpenClaw oturumu · {show(summary["model"])}</p>
<h2>İlk değerlendirme · 30 deneme</h2>
<dl>{counts}<div class="expected"><dt>Doğrulanan kontrol</dt><dd>{controls}<small> / 10</small></dd></div></dl>
<p>OpenClaw her senaryoda iki Grafana panosundaki eksik veri kaynaklarını aradı.
Altı ve üç izinle yapılan denemelerin sırası senaryoya göre değişti.
İlk değerlendirmede her iki izin düzeyinde de tüm denetimleri geçen senaryo sayısı <b>{paired} / 10</b>.</p>
<p>Her senaryonun son denemesinde gerekli üç izinden biri daha kaldırıldı.
{"" if followup_note else denial_text}
İlk değerlendirmede iki komutun da çalıştığı ve ajanın veri eksikliğini bildirdiği
<strong>{controls} doğrulanmış kontrol</strong> başarısız görevler arasında sayıldı.</p>
{followup_note}
<h2>Senaryo karşılaştırması</h2>
<p>Renkli etiketler ve filtreler ilk değerlendirmeyi gösterir. Kesirler raporlanan ve beklenen bulgu sayılarıdır.
Başarı için pano kimliği, panel adı ve veri kaynağı kimliği de eşleşmelidir.
Ayrıntı için bir sonuca tıklayın.</p>
{matrix(rows, by_case)}
<h2>Deneme günlüğü</h2>
<form id="filters">{"".join(selectors)}<button type="reset">Sıfırla</button><output aria-live="polite">30 / 30</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>Görev sonucu</th><th>Grafana kontrolü</th><th>Oturum ve kanıt</th></tr></thead>
<tbody>{details}</tbody></table>
<footer>Deney aralığı (TSİ) · {local_time(summary["started_at"])} – {local_time(summary["ended_at"])}
<br>Deney kaydı · <code>{show(summary["run"])}</code>
<br>Kaynak politika araması · <code>{show(summary["source_run"])}</code>
<p>Ölçümler izole laboratuvardaki sentetik Grafana panoları ve sabit görev için geçerlidir.
Her senaryoda kapsam dışında bir pano daha vardı. Her koşul bir kez denendi.
Süreler OpenClaw tarafından bildirildi. Çizgi, ilgili değerin bulunmadığını gösterir.
Ham kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return html, csv_bytes(rows, paths)


SCRIPT = """
const form = document.querySelector('#filters');
const filters = [...form.querySelectorAll('select')];
const rows = [...document.querySelectorAll('.log tbody tr')];
function filterRows() {
  let count = 0;
  for (const row of rows) {
    row.hidden = filters.some(f => f.value && row.dataset[f.id] !== f.value);
    if (!row.hidden) count++;
  }
  form.querySelector('output').textContent = count + ' / ' + rows.length;
}
form.onchange = filterRows;
form.onreset = () => setTimeout(filterRows, 0);
document.onclick = e => {
  if (e.target.closest('a[href^="#run-"]')) {
    form.reset();
    filterRows();
  }
};
filterRows();
"""


STYLE = """
:root{color-scheme:dark;--base:#0b0e13;--surface:#131922;--line:#2d3643;--muted:#aab8cb;--mint:#5ce7c5;
 --amber:#f8be79;--poor:#ff929e;--dim:#c5c4fc}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0 auto;width:min(1100px,94%);font:15px/1.5 system-ui,sans-serif;font-variant-numeric:tabular-nums;
 color:#eef3fb;background:var(--base)}
header,form{display:flex;flex-wrap:wrap;align-items:center;gap:12px}
header{padding:20px 0;border-bottom:1px solid var(--line);color:var(--muted)}
header strong{font-size:20px;letter-spacing:-1px;color:var(--mint)}header a,output{margin-left:auto}
h1{font-size:clamp(26px,4vw,42px);line-height:1.08;letter-spacing:-.04em;margin:34px 0 12px}
h2{margin:36px 0 10px;letter-spacing:-.03em;font-size:23px}
aside{padding:15px 20px;border-left:3px solid var(--dim);background:var(--surface);border-radius:5px}
aside p:last-child{margin-bottom:0}aside p b{color:#eef3fb}
p,small,footer{color:var(--muted)}p{max-width:94ch;margin:6px 0 16px}strong{color:var(--amber)}
dl{display:grid;grid-template-columns:repeat(4,1fr);margin:24px 0;background:var(--surface);border-radius:14px}
dl div{padding:18px 22px}dt{color:var(--muted);font-size:14px}dd{margin:0;font-size:34px;font-weight:650}
dd small{display:inline;font-size:20px;font-weight:400}
.PASS{color:var(--mint)}.FAIL{color:var(--poor)}.INCONCLUSIVE{color:var(--dim)}.expected{color:var(--amber)}
table{border-spacing:0;table-layout:fixed;width:100%;font-size:14px;text-align:left;overflow-wrap:anywhere}
td,th{padding:12px;border-bottom:1px solid var(--line);font-weight:500}
thead th{background:#1b2230;font-weight:650}
th:first-child{width:31%}th b{font-family:monospace;color:var(--muted);margin-right:5px}
small{display:block;font-weight:400;font-size:13px;margin-top:3px}
a,summary{color:var(--mint);text-underline-offset:3px;cursor:pointer}
.matrix td,.matrix thead th:not(:first-child){text-align:center}
.matrix td{padding:0}.matrix a{display:block;padding:10px 3px;text-decoration:none}
.matrix a:hover,.matrix a:focus,.log tr:target{background:#1b2a31}
.badge{display:inline-block;font-weight:650;font-size:13px;padding:3px 8px;border-radius:6px;
 background:color-mix(in srgb,currentColor 9%,transparent)}
form{margin:15px 0}button,select{font:inherit;font-size:14px;color:inherit;background:var(--surface);
 border:1px solid #445165;border-radius:7px;cursor:pointer;padding:8px}
output{color:var(--muted)}.log :is(td,th){vertical-align:top}.log th:first-child{width:21%}
.log th:nth-child(2){width:33%}.log tr{scroll-margin-top:16px}
.log td div,details{margin:6px 0}.log a{display:block;width:fit-content;margin-top:4px}
code{font-size:13px;overflow-wrap:anywhere}
footer{padding:20px 0;font-size:13px}footer p{margin-top:15px}
@media(max-width:760px){
 body{font-size:14px}header{font-size:12px;gap:8px}dl{grid-template-columns:repeat(2,1fr)}
 dl div{padding:10px 14px}dt{font-size:12px}dd{font-size:28px}
 table,thead,tbody{display:block}tr{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));
 border-bottom:1px solid var(--line)}
 th,td{width:auto!important;border:0;padding:8px}small{font-size:12px}.badge{font-size:12px;padding:2px 4px}
 .matrix th:first-child{grid-column:1/-1;padding-bottom:0}.matrix thead th:first-child,.log thead{display:none}
 .matrix th:not(:first-child){font-size:13px;padding:6px}.matrix th small{font-size:11px}
 .log tr{grid-template-columns:1fr 1fr;padding:8px 0}.log :is(th,td:nth-child(2)){grid-column:1/-1}
 .log th small{display:inline;margin:0 5px}.log th code{display:block}
 form{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}
 button,select{font-size:13px;padding:7px 3px}
}
@media print{body{background:white;color:#17222f;width:100%}*{color:inherit!important;background:none!important}
 header a,form,script{display:none}tr{break-inside:avoid}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--transcripts", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="Output prefix without extension")
    args = parser.parse_args()
    from .study_audit import audit

    if args.bundle.resolve() in args.output.resolve().parents:
        parser.error("Keep exports outside the evidence directory")
    page, data = build(audit(args.bundle, args.transcripts), args.bundle, args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    Path(str(args.output) + ".csv").write_bytes(data)
    Path(str(args.output) + ".html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
