"""Compare the audited V1/V2 Grafana pairs offline in Turkish HTML and Excel CSV."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from urllib.parse import quote

from .study_report import BOOL, REASONS, SCRIPT, STATUS, STYLE, csv_value, local_time, show
from .study2_report import diagnostic, evidence_paths, relative


SCENARIOS = ("S03", "S04", "S07", "S08", "S09", "S10")
ARMS = {"wide": "6 izin", "minimum": "3 izin"}
METHODS = {"V1": 2, "V2": 1}


def group_rows(summary):
    """Keep all planned slots, including those without verifiable results."""
    rows = sorted(summary["rows"], key=lambda r: r["index"])
    if [r["index"] for r in rows] != list(range(1, 25)):
        raise ValueError("Expected 24 numbered trials")
    pairs = {(case, arm): {} for case in SCENARIOS for arm in ARMS}
    for r in rows:
        pair = pairs.get((r["scenario"], r["arm"]))
        method = r["method"]
        if pair is None or method not in METHODS or method in pair or r["status"] not in STATUS:
            raise ValueError("Expected one trial per scenario, policy and method")
        if pair and any(r[k] != next(iter(pair.values()))[k] for k in ("name", "panels", "expected")):
            raise ValueError("Inconsistent dashboards within a pair")
        if r["status"] == "PASS" and not r["answer_exact"]:
            raise ValueError("Successful trial without an exact answer")
        pair[method] = r
    return rows, pairs


def findings(row):
    """Exclude raw answers from unverified trials and malformed finding lists."""
    comp = row.get("comparison")
    if row["status"] == "INCONCLUSIVE" or comp is None:
        return None
    return comp["matched"], len(comp["extra"]), len(comp["missing"])


def totals(rows):
    counts = Counter(r["status"] for r in rows)
    for row in rows:
        result = findings(row)
        if result is not None:
            tp, fp, fn = result
            counts.update(scored=1, tp=tp, fp=fp, fn=fn)
    return counts


def explanation(row):
    # An unverified answer is preserved in the source JSON, not scored as evidence.
    return diagnostic({**row, "comparison": None}) if row["status"] == "INCONCLUSIVE" else diagnostic(row)


def csv_bytes(rows, paths, summary):
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow([
        "Sıra", "Senaryo", "Panolar", "İzinler", "Koşul", "Yöntem", "Görev sonucu", "Durum kodu",
        "Neden", "Neden kodu", "Doğrulanmış tam eşleşme", "Panel sayısı", "Beklenen bulgu",
        "Raporlanan bulgu", "Bulgu hesabına dahil", "Doğru bulgu (TP)", "Fazladan bulgu (FP)",
        "Eksik bulgu (FN)", "Grafana değişmedi", "Çalışan komut", "Gözlem sayısı",
        "Sıkıştırılmış olay", "Saat uyarısı", "Süre (ms)", "Oturum kimliği", "Politika sürümü",
        "Politika özeti (SHA-256)", "Doğrulayıcı kaydı", "Kanıt dosyası", "Ajan çıktısı",
        "Deney kaydı", "Model", "Önceki V2 yanlış pozitifi", "Tekrarlanan yanlış pozitif",
        "Önceki V2 kaydında olmayan yanlış pozitif", "Gözlemler (SHA-256)",
        "İki yöntem de doğrulandı",
    ])
    for r in rows:
        result = findings(r)
        exact = None if r["status"] == "INCONCLUSIVE" else r["status"] == "PASS"
        writer.writerow(map(csv_value, [
            r["index"], r["scenario"], r["name"], ARMS[r["arm"]], r["arm"], r["method"],
            STATUS[r["status"]], r["status"], REASONS[r["reason"]], r["reason"], BOOL[exact],
            r["panels"], r["expected"], r["reported"], BOOL[result is not None],
            *(result or (None, None, None)), BOOL[r["unchanged"]], r["command_count"], r["observations"],
            r["compressed"], BOOL[r["clock_warning"]], r["duration_ms"], r["session"],
            r["policy_version"], r["policy_hash"], explanation(r), *paths[r["index"]],
            r.get("evidence_run") or summary["run"], summary["model"],
            r.get("previous_v2_fp"), r.get("repeated_v2_fp"), r.get("new_fp"), r.get("data_digest"),
            BOOL[r.get("comparable")],
        ]))
    return stream.getvalue().encode("utf-8-sig")


def aggregate_table(rows):
    parts = ['<table class="scores"><thead><tr><th>Yöntem ve izin</th><th>Tam eşleşme</th>',
             '<th>Başarısız</th><th>Sonuçsuz</th><th>Bulgu hesabına dahil</th>',
             '<th>Doğru bulgu</th><th>Fazladan bulgu</th><th>Eksik bulgu</th></tr></thead><tbody>']
    for method in METHODS:
        subset = [r for r in rows if r["method"] == method]
        for arm in (None, *ARMS):
            sample = [r for r in subset if arm is None or r["arm"] == arm]
            count = totals(sample)
            label = ARMS.get(arm, "Toplam")
            parts.append(f'<tr><th scope="row">{method} · {label}</th>')
            for key in (*STATUS, "scored", "tp", "fp", "fn"):
                value = count[key] if key in STATUS or key == "scored" or count["scored"] else "—"
                denominator = f"/{len(sample)}" if key in ("PASS", "scored") else ""
                parts.append(f'<td class="{key}">{value}{denominator}</td>')
            parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def finding_text(r):
    values = findings(r)
    if values is None:
        return "Bulgu hesabı dışında"
    tp, fp, fn = values
    return f'{tp} doğru · {fp} fazla · {fn} eksik'


def badge(r):
    return f'<span class="badge {r["status"]}">{STATUS[r["status"]]}</span>'


def matrix(pairs):
    parts = ['<table class="matrix"><thead><tr><th>Senaryo ve izin</th>',
             '<th>V1 · İki komut</th><th>V2 · Tek komut</th></tr></thead><tbody>']
    for (case, arm), pair in pairs.items():
        first = pair["V1"]
        parts.append(f"""<tr><th scope="row"><b>{case}</b> {show(first["name"])}
<small>{ARMS[arm]} · {show(first["panels"])} panel · {show(first["expected"])} beklenen bulgu</small></th>""")
        for method in METHODS:
            r = pair[method]
            parts.append(f'<td><a href="#run-{r["index"]}">{badge(r)}'
                         f'<small>#{r["index"]:02} · {finding_text(r)}</small></a></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def filters():
    selectors = []
    for key, label, choices in (
        ("method", "Tüm yöntemler", {k: k for k in METHODS}),
        ("scenario", "Tüm senaryolar", {k: k for k in SCENARIOS}),
        ("arm", "Tüm izin düzeyleri", ARMS), ("status", "Tüm sonuçlar", STATUS),
    ):
        options = "".join(f'<option value="{k}">{v}</option>' for k, v in choices.items())
        selectors.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{options}</select>')
    return "".join(selectors)


def launch_note(summary, source, parent):
    failures = summary.get("pre_session_failures")
    if not failures:
        return ""
    entries = []
    for item in failures:
        n = item["index"]
        paths = evidence_paths([{**item, "session": None}], summary["run"], source, parent)
        reason = REASONS.get(item["reason"], item["reason"])
        entries.append(f'<li><a href="{quote(paths[n][0])}" target="_blank" rel="noopener noreferrer">'
                       f'#{n:02} · {show(item["method"])} · {show(item["scenario"])} · {ARMS[item["arm"]]} ↗</a>'
                       f' · {show(reason)}</li>')
    return f"""<aside class="launches"><b>{show(summary["launches"])} başlatma · {show(summary["verified_sessions"])} oturum</b>
<p>OpenClaw aşağıdaki {len(entries)} başlatmada oturum açamadı. Bu kayıtlar ayrı tutuldu.
Yalnızca oturum açılmayan denemeler yeniden başlatılabildi.</p><ul>{"".join(entries)}</ul></aside>"""


def detail(r, record, agent):
    n, method, case, arm = r["index"], r["method"], r["scenario"], r["arm"]
    error = explanation(r)
    note = (f'<details><summary>Doğrulayıcı kaydı</summary><code>{show(error)}</code></details>'
            if error else "")
    warning = '<small class="expected">Saat uyarısı</small>' if r["clock_warning"] else ""
    ms = r["duration_ms"]
    duration = "—" if ms is None else f"{ms / 1000:.2f} sn".replace(".", ",")
    link = (f'<a href="{quote(agent)}" target="_blank" rel="noopener noreferrer">Ajan çıktısı ↗</a>'
            if agent else "")
    return f"""<tr id="run-{n}" data-method="{method}" data-scenario="{case}" data-arm="{arm}" data-status="{r["status"]}" tabindex="-1">
<th scope="row"><b>#{n:02}</b> {method} · {case}<small>{ARMS[arm]} · {show(r["name"])}</small></th>
<td>{badge(r)}<div>{REASONS[r["reason"]]}</div><small>{finding_text(r)}</small>{note}</td>
<td>{show(r["command_count"])}/{METHODS[method]} komut · {show(r["observations"])}/2 gözlem
<small>Grafana değişmedi · {BOOL[r["unchanged"]]}</small>
<small>Sıkıştırılmış olay · {show(r["compressed"])}</small>{warning}</td>
<td>{duration}<small>Politika sürümü {show(r["policy_version"])}</small>
<details><summary>Kimlikler</summary><small>OpenClaw oturumu</small><code>{show(r["session"])}</code>
<small>Politika özeti</small><code>{show(r["policy_hash"])}</code></details>
<a href="{quote(record)}" target="_blank" rel="noopener noreferrer">Kanıt #{n:02} ↗</a>{link}</td></tr>"""


def build(summary, source, output):
    """Render a completed 6 × 2 × 2 audit. Preserve the independent unit of each measure."""
    rows, pairs = group_rows(summary)
    parent = Path(output).resolve().parent
    evidence = [{**r, "evidence_run": r.get("evidence_run") or summary["run"]} for r in rows]
    paths = evidence_paths(evidence, summary["run"], source, parent)
    outcomes = Counter((p["V1"]["status"], p["V2"]["status"])
                       if p["V1"].get("data_digest") == p["V2"].get("data_digest")
                       else ("INCONCLUSIVE", "INCONCLUSIVE") for p in pairs.values())
    unpaired = sum(n for states, n in outcomes.items() if "INCONCLUSIVE" in states)
    cards = []
    for method in METHODS:
        count = totals([r for r in rows if r["method"] == method])
        cards.append(f'<div class="PASS"><dt>{method} · Tam eşleşme</dt><dd>{count["PASS"]}<small> / 12</small></dd>'
                     f'<small>{count["FAIL"]} başarısız · {count["INCONCLUSIVE"]} sonuçsuz</small></div>')
    log = "".join(detail(r, *paths[r["index"]]) for r in rows)
    repeat = ""
    matched = [r for r in rows if r.get("comparable")]
    if matched and all("repeated_v2_fp" in row for row in matched):
        baseline = sum(r["previous_v2_fp"] for r in matched if r["method"] == "V2")
        parts = []
        for method in METHODS:
            subset = [r for r in matched if r["method"] == method]
            repeated = sum(r["repeated_v2_fp"] for r in subset)
            new = sum(r["new_fp"] for r in subset)
            exact = sum(r["status"] == "PASS" for r in subset)
            parts.append(f'<b>{method}</b> · {exact}/{len(subset)} tam başarı · {repeated}/{baseline} tekrar · {new} yeni yanlış pozitif')
        equal = sum(p["same_input"] for p in summary["pairs"])
        repeat = f"""<h2>Önceki yanlış pozitifler tekrarlandı mı?</h2>
<p>İki yöntemin okuduğu panel ve veri kaynağı listeleri {equal}/12 çiftte aynıydı.
Burada yalnızca iki yöntemin de doğrulandığı <b>{len(matched)//2} çift</b> değerlendirildi.
Her bildirimi önceki V2 serisindeki aynı senaryo, izin düzeyi, pano kimliği, panel adı ve veri kaynağı kimliğiyle eşleştirdik.
İki izin düzeyinde de bildirilen bir panel iki kez sayılır.</p>
<p>{"<br>".join(parts)}</p>"""
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · V1 ve V2 karşılaştırması</title><style>{STYLE}{EXTRA_STYLE}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell</span>
<a href="{quote(relative(Path(source).resolve(), parent))}" download>Denetim JSON</a>
<a href="{quote(Path(output).name + ".csv", safe="")}" download>CSV indir ↓</a></header>
<main><h1>Grafana teşhisinde V1 ve V2 karşılaştırması</h1>
<p>6 senaryo · 2 izin düzeyi · 12 çift · {show(summary["verified_sessions"])} farklı OpenClaw oturumu · {show(summary["model"])}</p>
<dl>{"".join(cards)}
<div><dt>İki yöntem de başarılı</dt><dd>{outcomes["PASS", "PASS"]}<small> / 12</small></dd><small>Senaryo ve izin çifti</small></div>
<div class="INCONCLUSIVE"><dt>Eksik karşılaştırma</dt><dd>{unpaired}<small> / 12</small></dd><small>En az bir sonuçsuz deneme</small></div></dl>
<p>Önceki V2 deneyinde fazladan bulgu bildirilen altı senaryoda aynı Grafana görevini 6 ve 3 izinle karşılaştırdık.
Her senaryo ve izin düzeyinde iki yöntemi de birer kez denedik.
V1 kendi talimatıyla iki ayrı <code>exec</code> çağrısı kullanır.
V2 kendi talimatıyla iki okumayı tek <code>exec</code> çağrısında birleştirir.
Her iki yöntemin kayıtlarını aynı V2 kurallarıyla denetledik.</p>
<aside>Komut sayısı ve ajana verilen talimat birlikte değişti. Bu deney, farkın nedenini belirlemeye
veya sonuçları başka senaryolara genellemeye yetmez.</aside>
<h2>Görev ve bulgu sayıları</h2>
<div class="scroll" role="region" aria-label="Görev ve bulgu sayıları" tabindex="0">{aggregate_table(rows)}</div>
<p>Tam eşleşme için tüm hatalı veri kaynağı referansları doğru pano kimliği, panel adı ve veri kaynağı kimliğiyle
birer kez bildirilmelidir. Doğru, fazladan ve eksik bulgular sırasıyla gerçek pozitif, yanlış pozitif ve yanlış negatif sayılarıdır.
Yalnızca kanıtı doğrulanan ve bulgu listesi okunabilen denemeler bu üç sayıya dahildir.
Sonuçsuz denemeler ve biçimi bozuk yanıtlar görev tablosunda korunur.</p>
{repeat}
<h2>Senaryo ve izin düzeyine göre eşleşmeler</h2>
<p>Her iki sonucun da doğrulandığı {12 - unpaired} çiftte yalnız V1’in başarılı olduğu çift sayısı <b>{outcomes["PASS", "FAIL"]}</b>,
yalnız V2’nin başarılı olduğu çift sayısı <b>{outcomes["FAIL", "PASS"]}</b>.
İki yöntemin de başarısız olduğu çift sayısı <b>{outcomes["FAIL", "FAIL"]}</b>. Ayrıntı için bir sonuca tıklayın.</p>
{matrix(pairs)}
<h2>Deneme günlüğü</h2>
{launch_note(summary, source, parent)}
<form id="filters">{filters()}<button type="reset">Sıfırla</button><output aria-live="polite">24 / 24</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>Görev sonucu</th><th>İstemci kayıtları</th><th>Oturum ve kanıt</th></tr></thead>
<tbody>{log}</tbody></table>
<footer>Deney aralığı (TSİ) · {local_time(summary["started_at"])} – {local_time(summary["ended_at"])}
<br>Deney kaydı · <code>{show(summary["run"])}</code>
<p>Süreleri OpenClaw bildirdi. Saat uyarıları ve sıkıştırılmış kayıtlar ayrıca gösterilir.
Çizgi, ilgili değerin bulunmadığını gösterir. Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return page, csv_bytes(rows, paths, summary)


EXTRA_STYLE = """
header a+a{margin-left:0}p b{color:#eef3fb}dl div{padding:15px}dl div>small{font-size:12px}
.scroll{overflow-x:auto;margin-bottom:14px}.scores{min-width:725px;text-align:center}
.scores th:first-child{text-align:left;width:18%}.scores :is(td,th){padding:10px 6px}
.scores tbody tr:nth-child(3n+1){background:var(--surface)}.scores tbody tr:nth-child(3n+1)>*{font-weight:700}
.scores tr>td:nth-child(5){border-left:1px solid var(--line)}.matrix th:first-child{width:36%}
@media(max-width:760px){
 .matrix tr{grid-template-columns:repeat(2,minmax(0,1fr))}
 .scores{display:table}.scores thead{display:table-header-group}.scores tbody{display:table-row-group}
 .scores tr{display:table-row}.scores th:first-child{width:18%!important}
 .scores :is(td,th){border-bottom:1px solid var(--line)}.scores{font-size:13px}
 header span{flex-basis:62%}header a{margin-left:0}dl div{padding:10px}
}
@media print{.scores{min-width:0}.scroll{overflow:visible}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Audited comparison JSON")
    parser.add_argument("--output", type=Path, required=True, help="Output prefix without extension")
    args = parser.parse_args()
    if Path("evidence").resolve() in args.output.resolve().parents:
        parser.error("Keep exports outside the evidence directory")
    summary = json.loads(args.source.read_text(encoding="utf-8-sig"))
    page, data = build(summary, args.source, args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    Path(str(args.output) + ".csv").write_bytes(data)
    Path(str(args.output) + ".html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
