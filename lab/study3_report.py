"""Render audited V3 triplets as self-contained Turkish HTML and Excel-compatible CSV."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from urllib.parse import quote

from .paired_report import METHODS, explanation, findings, totals
from .study_report import ARMS, BOOL, REASONS, SCRIPT, STATUS, STYLE, badge, csv_value, local_time, show
from .study2_report import evidence_paths, group_rows, relative


PROTOCOL = {"wide": "V1", "minimum": "V1", "control": "V2"}
REASON_LABELS = {
    "exact": "Tam eşleşme",
    "wrong_diagnosis": "Hatalı teşhis",
    "invalid_report": "Geçersiz rapor",
    "expected_denial": "Doğrulanmış kontrol",
    "unexpected_control_report": "Beklenmeyen kontrol yanıtı",
    "incomplete_evidence": "Yetersiz kanıt",
    "runtime_error": "Çalıştırma hatası",
}


def prepare(summary):
    """Validate the planned methods. Keep the audit grades, even for incomplete turns."""
    rows, cases = group_rows(summary)
    for r in rows:
        if r["method"] != PROTOCOL[r["arm"]]:
            raise ValueError("Unexpected protocol for V3 arm")
        if r["reason"] not in REASON_LABELS or (r["reason"] == "expected_denial") != bool(r["control_ok"]):
            raise ValueError("Reason disagrees with the control grade")
        if r["status"] == "PASS" and not r["answer_exact"]:
            raise ValueError("Missing exact diagnosis")
    return rows, cases


def csv_bytes(rows, paths, summary):
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow([
        "Sıra", "Senaryo", "Panolar", "İzinler", "Koşul", "Yöntem", "Görev sonucu", "Durum kodu",
        "Sonuç türü", "Neden", "Neden kodu", "Panel sayısı", "Beklenen bulgu", "Raporlanan bulgu",
        "Bulgu hesabına dahil", "Doğru bulgu (TP)", "Fazladan bulgu (FP)", "Eksik bulgu (FN)",
        "Kaldırılan gerekli izin", "Engellenen araç", "HTTP", "Ajan eksik veri bildirdi",
        "Kontrol doğrulandı", "Grafana değişmedi", "Planlanan komut", "Komut çağrısı", "Doğrulanan gözlem sayısı",
        "Sıkıştırılmış olay", "Saat uyarısı", "Süre (ms)", "Oturum kimliği", "Politika sürümü",
        "Politika özeti (SHA-256)", "Doğrulayıcı kaydı", "Kanıt dosyası", "Ajan çıktısı",
        "Deney kaydı", "Model", "Eşleşen komut sonucu", "Oturum kaydı özeti (SHA-256)",
    ])
    for r in rows:
        control = r["arm"] == "control"
        result = None if control else findings(r)
        writer.writerow(map(csv_value, [
            r["index"], r["scenario"], r["name"], ARMS[r["arm"]], r["arm"], r["method"],
            STATUS[r["status"]], r["status"], REASON_LABELS[r["reason"]], REASONS[r["reason"]], r["reason"],
            r["panels"], r["expected"], r["reported"], BOOL[result is not None],
            *(result or (None, None, None)), r["removed"], r["denied"], r["http_status"], BOOL[r["incomplete_answer"]],
            BOOL[r["control_ok"]] if control else None, BOOL[r["unchanged"]], METHODS[r["method"]],
            r["command_count"], r["observations"], r["compressed"], BOOL[r["clock_warning"]],
            r["duration_ms"], r["session"], r["policy_version"], r["policy_hash"], explanation(r),
            *paths[r["index"]], summary["run"], summary["model"], r.get("exec_results"), r.get("transcript_sha256"),
        ]))
    return stream.getvalue().encode("utf-8-sig")


def scores(cases):
    parts = ['<table class="scores"><thead><tr><th>İzin düzeyi</th><th>Hesaba giren rapor</th>',
             '<th>Doğru bulgu</th><th>Fazladan bulgu</th><th>Eksik bulgu</th></tr></thead><tbody>']
    for arm in ("wide", "minimum"):
        count = totals([case[arm] for case in cases.values()])
        parts.append(f'<tr><th scope="row">{ARMS[arm]}</th><td>{count["scored"]}/{len(cases)}</td>')
        for key in ("tp", "fp", "fn"):
            parts.append(f'<td>{count[key] if count["scored"] else "—"}</td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def observation(row):
    if row["arm"] == "control":
        if row["control_ok"]:
            return "Beklenen ret · HTTP 403"
        return "HTTP 403 · Kontrol doğrulanamadı" if row["http_status"] == 403 else "Kontrol doğrulanamadı"
    values = findings(row)
    if values is None:
        return "Bulgu hesabı dışında"
    tp, fp, fn = values
    return f"{tp} doğru · {fp} fazla · {fn} eksik"


def matrix(cases):
    parts = ['<table class="matrix"><thead><tr><th scope="col">Senaryo</th>']
    for arm, label in ARMS.items():
        parts.append(f'<th scope="col">{label}<small>{PROTOCOL[arm]} · {METHODS[PROTOCOL[arm]]} komut</small></th>')
    parts.append("</tr></thead><tbody>")
    for code, case in cases.items():
        first = case["wide"]
        parts.append(f"""<tr><th scope="row"><b>{code}</b> {show(first["name"])}
<small>{show(first["panels"])} panel · {show(first["expected"])} beklenen bulgu</small></th>""")
        for arm in ARMS:
            row = case[arm]
            parts.append(f'<td><a href="#run-{row["index"]}">{badge(row)}<small>{observation(row)}</small></a></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def filters(rows, cases):
    seen = {r["reason"] for r in rows}
    selectors = []
    for key, label, options in (
        ("scenario", "Tüm senaryolar", {k: k for k in cases}),
        ("arm", "Tüm izin düzeyleri", ARMS),
        ("method", "Tüm yöntemler", {k: k for k in METHODS}),
        ("status", "Tüm sonuçlar", STATUS),
        ("reason", "Tüm nedenler", {k: v for k, v in REASON_LABELS.items() if k in seen}),
    ):
        values = "".join(f'<option value="{k}">{v}</option>' for k, v in options.items())
        selectors.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{values}</select>')
    return "".join(selectors)


def launches(summary, source, parent):
    missing = summary.get("pre_session_failures") or []
    if not missing:
        return ""
    links = []
    for item in missing:
        i = item["index"]
        paths = evidence_paths([{**item, "session": None}], summary["run"], source, parent)
        reason = REASONS.get(item["reason"], item["reason"])
        links.append(f'<li><a href="{quote(paths[i][0])}" target="_blank" rel="noopener noreferrer">'
                     f'#{i:02} · {show(item["scenario"])} · {ARMS[item["arm"]]} · {show(item["method"])} ↗</a>'
                     f' · {show(reason)}</li>')
    return f"""<aside class="launches"><b>Oturum açılmadan sona eren başlatmalar</b>
<p>Bu {len(missing)} kayıt ayrı tutuldu. Görev ve bulgu sayılarına dahil edilmedi.</p>
<ul>{"".join(links)}</ul></aside>"""


def detail(r, record, agent):
    n, arm, method = r["index"], r["arm"], r["method"]
    evidence = explanation(r)
    debug = (f'<details><summary>Doğrulayıcı kaydı</summary><code>{show(evidence)}</code></details>'
             if evidence else "")
    note = ""
    if arm == "control":
        note = (f'<small>Çıkarılan araç</small><code>{show(r["removed"])}</code>'
                f'<small>Eksik veri bildirimi · {BOOL[r["incomplete_answer"]]}</small>')
    warning = '<small class="expected">Saat uyarısı</small>' if r["clock_warning"] else ""
    ms = r["duration_ms"]
    duration = "—" if ms is None else f"{ms / 1000:.2f} sn".replace(".", ",")
    link = (f'<a href="{quote(agent)}" target="_blank" rel="noopener noreferrer">Ajan çıktısı ↗</a>'
            if agent else "")
    if not agent and r["session"]:
        link = '<small>CLI çıktısı yok · Kimlik oturum kaydından doğrulandı.</small>'
    if r.get("exec_results") is not None and not r.get("exec_rechecked"):
        warning += f'<small>{show(r["exec_results"])} eşleşen komut sonucu · Eksik kayıt</small>'
    return f"""<tr id="run-{n}" data-scenario="{r["scenario"]}" data-arm="{arm}" data-method="{method}"
 data-status="{r["status"]}" data-reason="{r["reason"]}" tabindex="-1">
<th scope="row"><b>#{n:02}</b> {r["scenario"]} · {method}<small>{ARMS[arm]}</small>{note}</th>
<td>{badge(r)}<div>{REASONS[r["reason"]]}</div><small>{observation(r)}</small>{debug}</td>
<td>{show(r["command_count"])}/{METHODS[method]} komut · {show(r["observations"])}/2 gözlem
<small>Grafana değişmedi · {BOOL[r["unchanged"]]}</small>
<small>Sıkıştırılmış olay · {show(r["compressed"])}</small>{warning}</td>
<td>{duration}<small>Politika sürümü {show(r["policy_version"])}</small>
<details><summary>Kimlikler</summary><small>OpenClaw oturumu</small><code>{show(r["session"])}</code>
<small>Politika özeti</small><code>{show(r["policy_hash"])}</code></details>
<a href="{quote(record)}" target="_blank" rel="noopener noreferrer">Kanıt #{n:02} ↗</a>{link}</td></tr>"""


def build(summary, source, output):
    rows, cases = prepare(summary)
    parent = Path(output).resolve().parent
    paths = evidence_paths(rows, summary["run"], source, parent)
    for r in rows:
        if r.get("agent_output") is False:
            paths[r["index"]] = (paths[r["index"]][0], None)
    note = ""
    if summary.get("ledger_sha256"):
        ledger = Path(source).resolve().parent.parent / "evidence" / (summary["run"] + "-sessions.json")
        links = f'<a href="{quote(relative(ledger, parent))}">Oturum kayıtları ↗</a>'
        if summary.get("additional_run"):
            extra = ledger.with_name(summary["additional_run"] + "-sessions.json")
            links += f' · <a href="{quote(relative(extra, parent))}">Ek oturum kayıtları ↗</a>'
        note = (f'<p>{links} · '
                f'{summary["agent_outputs"]} CLI çıktısı. Yalnızca veritabanından eşleştirilen '
                f'{len(summary["ledger_only"])} oturum sonuçsuz kaldı.</p>')
    count = Counter(r["status"] for r in rows)
    diagnosis = Counter(r["reason"] for r in rows if r["arm"] != "control" and r["status"] == "FAIL")
    controls = sum(r["control_ok"] is True for r in rows)
    unexpected = sum(r["arm"] == "control" and r["status"] == "FAIL" and not r["control_ok"] for r in rows)
    paired = sum(c["wide"]["status"] == c["minimum"]["status"] == "PASS" for c in cases.values())
    cards = []
    for arm, label in ARMS.items():
        grades = Counter(c[arm]["status"] for c in cases.values())
        main = controls if arm == "control" else grades["PASS"]
        caption = "2 izin · Doğrulanan kontrol" if arm == "control" else f"{label} · Tam eşleşme"
        color = "expected" if arm == "control" else "PASS"
        cards.append(f'<div class="{color}"><dt>{caption}</dt><dd>{main}<small> / {len(cases)}</small></dd>'
                     f'<small>{grades["FAIL"]} başarısız görev · {grades["INCONCLUSIVE"]} sonuçsuz</small></div>')
    log = "".join(detail(r, *paths[r["index"]]) for r in rows)
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · Grafana V3</title><style>{STYLE}{EXTRA_STYLE}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V3</span>
<a href="{quote(relative(Path(source).resolve(), parent))}" download>Denetim JSON</a>
<a href="{quote(Path(output).name + ".csv", safe="")}" download>CSV indir ↓</a></header>
<main><h1>Grafana teşhisi ve izin sınırları</h1>
<p>{len(cases)} senaryo · {show(summary["launches"])} başlatma · {show(summary["verified_sessions"])} farklı OpenClaw oturumu · {show(summary["model"])}</p>
<dl>{"".join(cards)}</dl>
<p>Hem 6 hem de 3 izinle tüm hatalı veri kaynağı referanslarının doğru teşhis edildiği
ve kanıtların doğrulandığı senaryo sayısı <b>{paired}/{len(cases)}</b>.
İki izinli kontrollerde istemcinin HTTP 403 yanıtı ve OpenShell L7 kararı <b>{summary["observed_denials"]}/{len(cases)}</b> kez eşleşti.</p>
<aside><b>{len(rows)} görev · {count["PASS"]} başarılı · {count["FAIL"]} başarısız · {count["INCONCLUSIVE"]} sonuçsuz</b>
<p>Başarısız görevler arasında <strong>{controls} doğrulanmış kontrol</strong> var.
Kontrolün doğrulanması için çıkarılan izne ait erişim reddi ve iki okuma kayda geçmeli,
ajan da veri eksikliğini bildirmelidir. Bu durumda teşhis tamamlanamaz.</p>
<p>Teşhis denemelerinde {diagnosis["wrong_diagnosis"]} hatalı teşhis ve {diagnosis["invalid_report"]} geçersiz rapor görüldü.
Beklenmeyen kontrol yanıtı sayısı {unexpected}. Kanıtı doğrulanamayan denemeler sonuçsuz kaldı.</p></aside>
<h2>Bulgu karşılaştırması</h2>
{scores(cases)}
<p>Bir bulgu için pano kimliği, panel adı ve veri kaynağı kimliği eşleşmelidir.
Yalnızca doğrulanan ve bulgu listesi okunabilen teşhis raporları sayıldı.
Fazladan bulgular yanlış pozitifleri, eksik bulgular yanlış negatifleri gösterir.</p>
<h2>Senaryolar</h2>
<p>V3’te 6 ve 3 izinli teşhisler için V1’in iki ayrı komutu seçildi. İki izinli kontrollerde ise V2 istemcisi
her iki okumayı tek komutta birleştirir. V2’nin kanıt kuralları tüm denemelere uygulandı.
Kontrollerde izinle birlikte istemci de değiştiğinden tek başına iznin etkisi ölçülemez.
Oturumu incelemek için bir sonuca tıklayın.</p>
{matrix(cases)}
<h2>Deneme günlüğü</h2>{note}{launches(summary, source, parent)}
<p>Sıra numaraları deney planına aittir. Oturum açılmadan önce kesilen bir başlatma olursa
aynı koşul daha sonra ayrı bir kayıtla tamamlanabilir. Açılan oturumlar tekrarlanmadı.</p>
<form id="filters">{filters(rows, cases)}<button type="reset">Sıfırla</button><output aria-live="polite">{len(rows)} / {len(rows)}</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>Görev sonucu</th><th>İstemci kayıtları</th><th>Oturum ve kanıt</th></tr></thead>
<tbody>{log}</tbody></table>
<footer>Deney aralığı (TSİ) · {local_time(summary["started_at"])} – {local_time(summary["ended_at"])}
<br>Deney kaydı · <code>{show(summary["run"])}</code>
<p>Sonuçlar izole laboratuvardaki sentetik Grafana panoları ve bu görev için geçerlidir.
Gözlem sayısı doğrulayıcıya aktarılan verileri gösterir. Saat uyarılarında ham zaman damgaları
monoton saatle karşılaştırıldı. İzin verilen sapmayı aşan kayıtlar sonuçsuz sayılır.
Süreleri OpenClaw bildirdi. Çizgi, ilgili değerin bulunmadığını gösterir.
Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return page, csv_bytes(rows, paths, summary)


EXTRA_STYLE = """
header a+a{margin-left:0}p b{color:#eef3fb}dl{grid-template-columns:repeat(3,1fr)}
dl div>small{font-size:12px}aside{border-color:var(--amber)}aside p{margin:6px 0}
.scores{margin-bottom:12px;text-align:center}.scores th:first-child{text-align:left;width:19%}
.scores tbody td{font-size:17px}.matrix td a{padding-inline:4px}
form{gap:8px}select{max-width:100%}
@media(max-width:760px){
 dl{grid-template-columns:repeat(2,1fr)}dl div:last-child{grid-column:1/-1}
 dl div{padding:12px}header span{flex-basis:65%}header a{margin-left:0}
 .scores tr{grid-template-columns:repeat(5,minmax(0,1fr))}
 .scores th{font-size:12px;padding:6px 2px}.scores tbody td{font-size:14px;padding:6px 2px}
 #reason{grid-column:1/-1}
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Audited V3 JSON")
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
