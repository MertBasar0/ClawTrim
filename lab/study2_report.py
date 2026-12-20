"""Render the audited, single-command Grafana study as offline Turkish HTML and CSV."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
from urllib.parse import quote

from .study_report import (
    ARMS, BOOL, REASONS, SCRIPT, STATUS, STYLE, badge, csv_value, local_time, matrix, show,
)


def denial(row):
    return (row["arm"] == "control" and row["http_status"] == 403
            and bool(row["removed"]) and row["denied"] == row["removed"])


def diagnostic(row):
    # The verifier may provide both a missing-evidence reason and finding errors.
    messages = [row.get("evidence_error"), *(row.get("errors") or [])]
    if row.get("comparison"):
        for key, title in (("extra", "Fazladan bildirilen"), ("missing", "Eksik kalan")):
            for item in row["comparison"][key]:
                messages.append(f'{title} {item["panel"]} ({item["dashboard_uid"]}, {item["datasource_uid"]})')
    return " · ".join(str(message) for message in messages if message)


def group_rows(summary):
    """Cross-check the export against the audit. Never rescore a session here."""
    rows = sorted(summary["rows"], key=lambda r: r["index"])
    if [r["index"] for r in rows] != list(range(1, 31)):
        raise ValueError("Expected 30 numbered trials")
    cases = {f"S{i:02}": {} for i in range(1, 11)}
    for r in rows:
        arm = r["arm"]
        group = cases.get(r["scenario"])
        if group is None or arm not in ARMS or arm in group or r["status"] not in STATUS:
            raise ValueError("Expected one trial per scenario and policy")
        if arm == "control" and r["status"] == "PASS":
            raise ValueError("A negative control cannot be a successful diagnosis")
        if r["control_ok"] and not (denial(r) and r["status"] == "FAIL" and r["incomplete_answer"]
                                    and r["command_count"] == 1 and r["observations"] == 2):
            raise ValueError("Control inconsistent with the recorded evidence")
        group[arm] = r
    for arm in ARMS:
        counts = Counter(group[arm]["status"] for group in cases.values())
        if any(counts[k] != summary["task_counts"][arm].get(k, 0) for k in STATUS):
            raise ValueError("Task counts disagree with the session log")
    if (sum(r["control_ok"] is True for r in rows) != summary["verified_controls"]
            or sum(map(denial, rows)) != summary["observed_denials"]):
        raise ValueError("Control totals disagree with the session log")
    return rows, cases


def relative(path, parent):
    return Path(os.path.relpath(path, parent)).as_posix()


def evidence_paths(rows, run, source, parent):
    # The JSON summary lives next to the report in submit-local. Its sibling
    # evidence directory can be opened in a browser without a local web server.
    if not run or run in (".", "..") or Path(run).name != run or "\\" in run:
        raise ValueError("Invalid run name")
    root = Path(source).resolve().parent.parent / "evidence" / run
    paths = {}
    for row in rows:
        name = row["file"]
        if Path(name).name != name or "\\" in name or Path(name).suffix != ".json":
            raise ValueError("Invalid evidence file name")
        other = row.get("evidence_run", run)
        if not other or other in (".", "..") or Path(other).name != other or "\\" in other:
            raise ValueError("Invalid supplementary evidence directory")
        record = root.parent / other / name
        agent = record.with_name(record.stem + "-agent.json")
        paths[row["index"]] = (relative(record, parent), relative(agent, parent) if row["session"] else None)
    return paths


def csv_bytes(rows, paths, summary):
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow([
        "Sıra", "Senaryo", "Panolar", "İzinler", "Koşul", "Kaldırılan gerekli izin",
        "Görev sonucu", "Durum kodu", "Neden", "Neden kodu", "Kontrol doğrulandı",
        "Panel sayısı", "Beklenen bulgu", "Raporlanan bulgu", "Teşhis tam eşleşti",
        "Ajan eksik veri bildirdi", "Engellenen araç", "HTTP", "Grafana değişmedi",
        "Çalışan komut", "Gözlem sayısı", "Sıkıştırılmış olay", "Saat uyarısı",
        "Süre (ms)", "Oturum kimliği", "Politika sürümü", "Politika özeti (SHA-256)",
        "Doğrulayıcı kaydı", "Kanıt dosyası", "Ajan çıktısı", "Deney kaydı", "Model",
        "Başlatma sırası", "Saat farkı (ns)", "Toplam geri sıçrama (ns)", "Eşleşen bulgu",
        "Fazladan bulgu", "Eksik bulgu",
    ])
    for r in rows:
        control = r["arm"] == "control"
        writer.writerow(map(csv_value, [
            r["index"], r["scenario"], r["name"], ARMS[r["arm"]], r["arm"], r["removed"],
            STATUS[r["status"]], r["status"], REASONS[r["reason"]], r["reason"],
            BOOL[r["control_ok"]] if control else None, r["panels"], r["expected"], r["reported"],
            None if control else BOOL[r["answer_exact"]], BOOL[r["incomplete_answer"]],
            r["denied"], r["http_status"], BOOL[r["unchanged"]], r["command_count"], r["observations"],
            r["compressed"], BOOL[r["clock_warning"]], r["duration_ms"], r["session"],
            r["policy_version"], r["policy_hash"], diagnostic(r), *paths[r["index"]],
            r.get("evidence_run", summary["run"]), summary["model"], r.get("launch_index", r["index"]),
            r.get("wall_minus_monotonic_ns"), r.get("backward_ns"),
            r["comparison"]["matched"] if r.get("comparison") else None,
            len(r["comparison"]["extra"]) if r.get("comparison") else None,
            len(r["comparison"]["missing"]) if r.get("comparison") else None,
        ]))
    return stream.getvalue().encode("utf-8-sig")


def comparison(totals):
    # The first two measurements refer to the SAME 30 V1 trials.
    labels = "".join(f'<span class="{code}">{label}</span>' for code, label in STATUS.items())
    parts = [f'<div class="history"><div><b>Görev sonuçları</b>{labels}</div>']
    for name, counts in (("V1 · İlk denetim", (15, 3, 12)), ("V1 · Ek denetim", (19, 4, 7)),
                         ("V2 · Yeni oturumlar", tuple(totals[k] for k in STATUS))):
        values = "".join(f'<span>{count}</span>' for count in counts)
        bars = "".join(f'<i class="{code}" style="flex:{count}"></i>' for code, count in zip(STATUS, counts))
        parts.append(f'<div><b>{name}</b>{values}<div aria-hidden="true">{bars}</div></div>')
    return "".join(parts) + "</div>"


def filters(cases):
    choices = [("scenario", "Tüm senaryolar", {k: k for k in cases}),
               ("arm", "Tüm izin düzeyleri", ARMS), ("status", "Tüm sonuçlar", STATUS)]
    selectors = []
    for key, title, values in choices:
        opts = "".join(f'<option value="{k}">{v}</option>' for k, v in values.items())
        selectors.append(f'<select id="{key}" aria-label="{title}"><option value="">{title}</option>{opts}</select>')
    return "".join(selectors)


def detail(r, record, agent):
    n, arm, scenario = r["index"], r["arm"], r["scenario"]
    tool = f'<small>Çıkarılan araç</small><code>{show(r["removed"])}</code>' if r["removed"] else ""
    http = (f'<small>HTTP {show(r["http_status"])} · <code>{show(r["denied"])}</code></small>'
            if r["denied"] else "")
    if arm == "control":
        note = f'Kontrol doğrulandı · {BOOL[r["control_ok"]]}<br>Eksik veri bildirimi · {BOOL[r["incomplete_answer"]]}'
    else:
        note = (f'{show(r["reported"])} / {show(r["expected"])} bulgu'
                f'<br>Tam eşleşme · {BOOL[r["answer_exact"]]}')
    warning = '<small class="expected">Saat uyarısı</small>' if r["clock_warning"] else ""
    if r.get("wall_minus_monotonic_ns") is not None:
        delta = f'{r["wall_minus_monotonic_ns"] / 1e6:+.1f}'.replace(".", ",")
        reverse = f'{r["backward_ns"] / 1e6:.1f}'.replace(".", ",")
        warning += f'<small>Saat farkı {delta} ms · Geri sıçrama {reverse} ms</small>'
    if r.get("launch_index"):
        tool += f'<small>Ek plan · Başlatma #{r["launch_index"]}</small>'
    error = diagnostic(r)
    debug = (f'<details><summary>Doğrulayıcı kaydı</summary><code>{show(error)}</code></details>'
             if error else "")
    ms = r["duration_ms"]
    duration = "—" if ms is None else f"{ms / 1000:.2f} sn".replace(".", ",")
    link = (f'<a href="{quote(agent)}" target="_blank" rel="noopener noreferrer">Ajan çıktısı ↗</a>'
            if agent else "")
    return f"""<tr id="run-{n}" data-status="{r["status"]}" data-scenario="{scenario}" data-arm="{arm}" tabindex="-1">
<th scope="row"><b>#{n:02}</b> {scenario}<small>{ARMS[arm]}</small>{tool}</th>
<td>{badge(r)}<div>{REASONS[r["reason"]]}</div>{http}<small>{note}</small>{debug}</td>
<td>{show(r["command_count"])}/1 komut · {show(r["observations"])}/2 gözlem
<small>Grafana değişmedi · {BOOL[r["unchanged"]]}</small>
<small>Sıkıştırılmış olay · {show(r["compressed"])}</small>{warning}</td>
<td>{duration}<small>Politika sürümü {show(r["policy_version"])}</small>
<details><summary>Kimlikler</summary><small>OpenClaw oturumu</small><code>{show(r["session"])}</code>
<small>Politika özeti</small><code>{show(r["policy_hash"])}</code></details>
<a href="{quote(record)}" target="_blank" rel="noopener noreferrer">Kanıt #{n:02} ↗</a>{link}</td></tr>"""


def build(summary, source, output):
    """Build HTML and UTF-8 BOM CSV in memory from a completed V2 audit."""
    rows, cases = group_rows(summary)
    parent = Path(output).resolve().parent
    paths = evidence_paths(rows, summary["run"], source, parent)
    total = Counter(r["status"] for r in rows)
    paired = sum(c["wide"]["status"] == c["minimum"]["status"] == "PASS" for c in cases.values())
    exact = sum(r["answer_exact"] is True for r in rows if r["arm"] != "control")
    full = sum(r["command_count"] == 1 and r["observations"] == 2 for r in rows)
    unchanged = sum(r["unchanged"] is True for r in rows)
    panels = sum(c["wide"]["panels"] for c in cases.values())
    findings = sum(c["wide"]["expected"] for c in cases.values())
    compressed = sum(r["compressed"] for r in rows)
    warnings = [f'<a href="#run-{r["index"]}">#{r["index"]:02}</a>' for r in rows if r["clock_warning"]]
    detail_lines = []
    for arm in ("wide", "minimum"):
        reports = [r["comparison"] for r in rows if r["arm"] == arm and r.get("comparison")]
        if len(reports) == 10:
            correct = sum(item["matched"] for item in reports)
            extra = sum(len(item["extra"]) for item in reports)
            missing = sum(len(item["missing"]) for item in reports)
            detail_lines.append(f"<b>{ARMS[arm]}</b> · {correct}/{findings} doğru bulgu · "
                                f"{extra} fazladan · {missing} eksik")
    count = "".join(f'<div class="{k}"><dt>{v}</dt><dd>{total[k]}</dd></div>' for k, v in STATUS.items())
    log = "".join(detail(r, *paths[r["index"]]) for r in rows)
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    note = ""
    if summary.get("pre_session_failures"):
        initial = summary["pre_session_failures"]
        originals = evidence_paths(initial, summary["run"], source, parent)
        links = ", ".join(f'<a href="{quote(originals[r["index"]][0])}">#{r["index"]:02}</a>'
                          for r in initial)
        initial_html = quote(Path(output).name + "-ilk-plan.html")
        note = f"""<aside><b>{summary["launches"]} başlatma · {summary["verified_sessions"]} gerçek oturum</b>
<p>İlk planda {links} için OpenClaw oturum açamadı. Sonuçsuz başlatmalar
<a href="{initial_html}">ilk planın raporunda</a> korundu.
Ek plan yalnızca açılmamış oturumları kapsıyor. Tablo plan sırasına göre dizildi.
Başlamış hiçbir oturum tekrarlanmadı.</p></aside>"""
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · Grafana izin deneyi V2</title><style>{STYLE}{EXTRA_STYLE}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V2</span>
<a href="{quote(relative(Path(source).resolve(), parent))}" download>Denetim JSON</a>
<a href="{quote(Path(output).name + ".csv", safe="")}" download>CSV indir ↓</a></header>
<main><h1>Üç izinle aynı Grafana teşhisi mümkün mü?</h1>
<p>10 senaryo · {panels} hedef panel · {findings} hatalı referans · {show(summary["verified_sessions"])} farklı OpenClaw oturumu · {show(summary["model"])}</p>
<dl>{count}<div class="expected"><dt>Doğrulanan kontrol</dt><dd>{summary["verified_controls"]}<small> / 10</small></dd></div></dl>
<p>OpenClaw iki Grafana panosunda eksik veri kaynağına başvuran panelleri aradı.
Altı ve üç izinle yapılan 20 denemede <b>{exact} tam eşleşen yanıt</b> ve
<b>{total["PASS"]} doğrulanmış başarı</b> kaydedildi.
Her iki izin düzeyinde de doğrulanan senaryo sayısı <b>{paired}/10</b>.</p>
<p>{"<br>".join(detail_lines)}</p>
<p>Kontrollerde gerekli üç izinden biri kaldırıldı. İstemcinin HTTP 403 yanıtıyla OpenShell’in L7 kararı
<b>{summary["observed_denials"]}/10</b> kontrolde eşleşti.
İki okuma da kayda geçtiğinde ve ajan eksik veriyi bildirdiğinde kontrol doğrulanır.
Teşhis tamamlanamadığı için bu kontroller <strong>başarısız görevler</strong> arasında sayılır.
Yeterli kanıtı olmayan denemeler sonuçsuz kalır.</p>
{note}
<h2>İki deneyin karşılaştırması</h2>
<div class="comparison">{comparison(total)}<div>
<p>İki deneyde de pano içerikleri ve kimlikleri aynıydı.
V1’de ajandan iki ayrı komut istendi. İlk ve ek denetim aynı 30 oturumu değerlendirdi.
Ek denetimde sıkıştırılmış kayıtlar da okundu.</p>
<p>V2’de sabit istemci tek <code>exec</code> çağrısıyla önce panelleri, ardından veri kaynaklarını sorgular.
İlk istek reddedilse de ikinci sorgu yapılır. OpenShell her MCP araç çağrısını L7 düzeyinde denetler.
Yöntem değiştiği için sonuçlardan modelin geliştiği çıkarılamaz.</p></div></div>
<h2>Senaryo karşılaştırması</h2>
<p>Kesirler raporlanan ve beklenen bulgu sayılarını gösterir.
Pano kimliği, panel adı ve veri kaynağı kimliğinin de eşleşmesi gerekir. Oturumu incelemek için bir sonuca tıklayın.</p>
{matrix(rows, cases)}
<h2>Deneme günlüğü</h2>
<p>Tek komut ve iki gözlem kaydı · {full}/30 &nbsp; Grafana değişmedi · {unchanged}/30<br>
Sıkıştırılmış olay · {compressed} &nbsp; Saat uyarısı · {len(warnings)} {" ".join(warnings)}</p>
<p>Saat sapması görüldüğünde veya zaman doğrulaması başarısız olduğunda saat uyarısı verilir.
Geçen süre bağımsız bir sayaçla doğrulanabiliyorsa uyarı tek başına sonucu değiştirmez.
Zamanı veya erişim politikası doğrulanamayan oturum sonuçsuz kalır.</p>
<form id="filters">{filters(cases)}<button type="reset">Sıfırla</button><output aria-live="polite">30 / 30</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>Görev sonucu</th><th>İstemci kayıtları</th><th>Oturum ve kanıt</th></tr></thead>
<tbody>{log}</tbody></table>
<footer>Deney aralığı (TSİ) · {local_time(summary["started_at"])} – {local_time(summary["ended_at"])}
<br>Deney kaydı · <code>{show(summary["run"])}</code>
<br>İlk seri · <code>{show(summary["source_run"])}</code>
{('<br>Ek plan · <code>' + show(summary["additional_run"]) + '</code>') if summary.get("additional_run") else ""}
<p>Ölçümler izole laboratuvardaki sentetik Grafana panoları ve bu görev için geçerlidir.
Süreleri OpenClaw bildirdi. Çizgi, ilgili değerin bulunmadığını gösterir.
Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return page, csv_bytes(rows, paths, summary)


EXTRA_STYLE = """
header a+a{margin-left:0}p b{color:#eef3fb}
.comparison{display:grid;grid-template-columns:1.15fr 1fr;align-items:center;gap:24px}
.comparison p{font-size:14px}.comparison p:last-child{margin-bottom:0}
.history{padding:14px 20px 20px;border-radius:14px;background:var(--surface)}
.history>div{display:grid;grid-template-columns:1.9fr repeat(3,1fr);align-items:center;gap:8px;text-align:center}
.history>div+div{margin-top:12px}.history>div:first-child{font-size:13px;color:var(--muted)}
.history b{text-align:left;font-size:14px;font-weight:550}
.history>div>div{display:flex;height:6px;grid-column:1/-1;overflow:hidden;border-radius:3px}
.history i{background:currentColor}.history i.FAIL{color:var(--poor)}
@media(max-width:940px){.comparison{grid-template-columns:1fr;gap:8px}}
@media(max-width:520px){.history{padding:10px}.history>div{grid-template-columns:repeat(3,1fr)}
.history b{grid-column:1/-1;text-align:center}.history>div:first-child b{display:none}
header span{flex-basis:66%}header a{margin-left:0}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Audited V2 JSON")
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
