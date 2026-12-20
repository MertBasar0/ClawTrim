"""G01–G10 senaryolarının çevrimdışı denetiminden üç ayrı V5 raporu üretir."""
import argparse
from base64 import b64encode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import quote

from . import study3_report as v3, study4_report as v4, v5_report as v5
from .study_report import ARMS, SCRIPT, STATUS, STYLE, badge, local_time, show
from .study2_report import denial, evidence_paths, relative


CASES = tuple(f"G{i:02}" for i in range(1, 11))
VIEWS = ("raw", "verified", "review", "final")


def checked_rows(bundle, view):
    """Match the audited counts and identities without regrading any trial."""
    summary = bundle[view]
    rows = sorted(summary["rows"], key=lambda r: r["index"])
    run = bundle["run"]
    if (summary["run"] != run or summary.get("view", view) != view
            or summary.get("seed", 7) != 7 or summary.get("temperature", 0.3) != 0.3
            or [r["index"] for r in rows] != list(range(1, 31))
            or {(r["scenario"], r["arm"]) for r in rows} != {(c, a) for c in CASES for a in ARMS}
            or any(r.get("evidence_run", run) != run or "delivery_run" in r for r in rows)):
        raise ValueError("G01–G10 için tek deneyde üçer izin düzeyi gerekli")
    if view == "review":
        if ("counts" in summary and Counter(r["status"] for r in rows) != Counter(summary["counts"])
                or "triggered" in summary and sum(r["triggered"] for r in rows) != summary["triggered"]):
            raise ValueError("İkinci yanıt sayıları denetim kaydıyla eşleşmiyor")
        return rows
    sessions = [r["session"] for r in rows if r["session"]]
    if (summary["model"] != bundle["raw"]["model"] or len(set(sessions)) != len(sessions)
            or len(sessions) != summary["verified_sessions"]
            or summary["launches"] != len(rows) + len(summary.get("pre_session_failures", []))
            or sum(r["agent_output"] is True for r in rows) != summary["agent_outputs"]
            or sum(r["control_ok"] is True for r in rows) != summary["verified_controls"]
            or sum(map(denial, rows)) != summary["observed_denials"]):
        raise ValueError("Model, oturum veya kontrol bilgileri tutarsız")
    for arm in ARMS:
        if Counter(r["status"] for r in rows if r["arm"] == arm) != Counter(summary["task_counts"][arm]):
            raise ValueError("Görev sayıları denetim kaydıyla eşleşmiyor")
    for r in rows:
        if (r["method"] != v3.PROTOCOL[r["arm"]] or r["status"] not in STATUS
                or r["verification_state"] not in v4.STATES or r["reason"] not in v3.REASON_LABELS
                or r["status"] == "PASS" and (r["arm"] == "control" or not r["answer_exact"])):
            raise ValueError("Geçersiz yöntem veya sonuç")
        if (type(r["seed"]) is not int or r["seed"] != 7 or r["temperature"] != 0.3
                or type(r["model_requests"]) is not int or type(r["native_requests"]) is not int
                or not 0 <= r["native_requests"] <= r["model_requests"]
                or not r["sampling_verified"] and r["status"] != "INCONCLUSIVE"):
            raise ValueError("Örnekleme kaydı tutarsız")
        if r["control_ok"] and not (r["status"] == "FAIL" and denial(r) and r["incomplete_answer"]
                                    and r["observations"] == 2 and r["command_count"] == 1):
            raise ValueError("Negatif kontrol kanıtı eksik")
    return rows


def check_slot(first, filtered, review, final):
    identity = ("index", "scenario", "name", "arm", "session")
    evidence = ("file", "method", "policy_hash", "policy_version", "expected", "panels", "agent_output",
                "verification_file", "sampling_file", "sampling_verified", "model_requests", "native_requests")
    if (any(first[k] != row[k] for row in (filtered, review, final) for k in identity)
            or any(first[k] != row[k] for row in (filtered, final) for k in evidence)
            or first["verification_state"] != filtered["verification_state"]
            or first["rejected"] != filtered["rejected"]
            or (first["status"] == "INCONCLUSIVE") != (filtered["status"] == "INCONCLUSIVE")):
        raise ValueError("Yanıtlar aynı oturuma veya aynı kanıta ait değil")
    active = review["triggered"]
    if (type(active) is not bool or active != (review["status"] != "SKIPPED")
            or review["status"] not in v5.REVIEW or review["review_file"] != final["review_file"]
            or type(review["model_requests"]) is not int or review["model_requests"] not in (0, 1)
            or active and (filtered["verification_state"] != "incomplete" or first["arm"] == "control")
            or not active and (review["model_requests"] or review["raw_text"] is not None
                               or final["status"] != filtered["status"])
            or review["status"] in ("PASS", "FAIL") and review["model_requests"] != 1
            or review["status"] == "INCONCLUSIVE" and final["status"] != "INCONCLUSIVE"
            or first["status"] == "INCONCLUSIVE" and final["status"] != "INCONCLUSIVE"):
        raise ValueError("Tek seferlik ikinci yanıt kaydı tutarsız")
    if first["arm"] == "control":
        keys = ("status", "reason", "removed", "control_ok", "denied", "http_status", "incomplete_answer")
        if (any(first[k] != row[k] for row in (filtered, final) for k in keys)
                or any(row.get("filtered_report") is not None or row["rejected"] for row in (filtered, final))):
            raise ValueError("Negatif kontrol sonucu değişmiş")


def prepare(bundle, source, parent):
    if (type(bundle["seed"]) is not int or bundle["seed"] != 7 or bundle["temperature"] != 0.3
            or "delivery" in bundle or "cohorts" in bundle):
        raise ValueError("Tek G serisi, tohum 7 ve sıcaklık 0,3 gerekli")
    slots = list(zip(*(checked_rows(bundle, view) for view in VIEWS), strict=True))
    for slot in slots:
        check_slot(*slot)
    fixtures = {(r["scenario"], r["name"], r["expected"], r["panels"]) for r, *_ in slots}
    if len(fixtures) != len(CASES):
        raise ValueError("Aynı senaryonun pano veya bulgu sayıları farklı")
    run = bundle["run"]
    records, checks = v4.paths_for([slot[0] for slot in slots], run, source, parent)

    def paths(key):
        rows = [{"index": f["index"], "file": f[key], "session": None} for _, _, _, f in slots]
        return evidence_paths(rows, run, source, parent)

    samples, reviews, finals = map(paths, ("sampling_file", "review_file", "final_file"))
    links = {i: {"Oturum": record, "Ajan çıktısı": agent, "Örnekleme": samples[i][0],
                 "V4 doğrulaması": checks[i], "Tekrar kaydı": reviews[i][0], "V5 sonucu": finals[i][0]}
             for i, (record, agent) in records.items()}
    return slots, links


def matrix(slots, evidence):
    by_case = {(s[0]["scenario"], s[0]["arm"]): s for s in slots}
    columns = "".join(f'<th scope="col">{name}</th>' for name in ARMS.values())
    parts = [f'<table class="matrix"><thead><tr><th scope="col">Senaryo ve panolar</th>{columns}</tr></thead><tbody>']
    for case in CASES:
        row = by_case[case, "wide"][0]
        parts.append(f"""<tr><th scope="row"><b>{case}</b> {show(row["name"])}
<small>{show(row["panels"])} panel · {show(row["expected"])} beklenen bulgu</small>
<a href="{evidence}/{case}-before.json" target="_blank" rel="noopener noreferrer">Grafana kaydı ↗</a></th>""")
        for arm in ARMS:
            first, _, review, final = by_case[case, arm]
            if arm == "control":
                text = f'{badge(final)}<small>{v3.observation(final)}</small><code>{show(final["removed"])}</code>'
            else:
                text = (f'{badge(first)} → {badge(final)}'
                        f'<small>İkinci yanıt · {v5.REVIEW[review["status"]]}</small>')
            parts.append(f'<td><a href="#run-{first["index"]}">{text}</a></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def filters():
    choices = [("scenario", "Tüm senaryolar", {k: k for k in CASES}), ("arm", "Tüm izin düzeyleri", ARMS),
               ("raw", "İlk yanıt", STATUS), ("verified", "V4 ara sonucu", STATUS),
               ("review", "İkinci yanıt", v5.REVIEW), ("final", "Nihai V5", STATUS)]
    parts = []
    for key, label, options in choices:
        values = "".join(f'<option value="{k}">{v}</option>' for k, v in options.items())
        parts.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{values}</select>')
    return "".join(parts)


def review_summary(slots):
    active = [s for s in slots if s[2]["triggered"]]
    if not active:
        return "Bu seride ikinci yanıt istenmedi. Ek değerlendirmenin katkısı ölçülemedi."
    requests = sum(r["model_requests"] for _, _, r, _ in active)
    missing = [s for s in active if s[2]["status"] == "INCONCLUSIVE"]
    note = ""
    if missing:
        sites = ", ".join(f'{a["scenario"]} ({ARMS[a["arm"]]})' for a, *_ in missing)
        note = (f' {sites} için ikinci yanıt doğrulanamadı. Bu oturumlar sonuçsuz sayıldı. '
                'Nihai bulgu sayıları yalnızca puanlanabilen raporları kapsıyor.')
    added = sum(len(v5.additions(b, f)) for _, b, _, f in active)
    gains = sum(b["status"] == "FAIL" and f["status"] == "PASS" for _, b, _, f in active)
    links = " · ".join(f'<a href="#run-{a["index"]}">{a["scenario"]} · {ARMS[a["arm"]]}</a>'
                       for a, _, _, _ in active)
    return (f'{len(active)} denemede ikinci yanıt istendi. Modele {requests} ek istek gönderildi. '
            f'V5 raporlara <b>{added} yeni bulgu</b> ekledi. V4 ara sonucuna göre <b>{gains} ek teşhis</b> '
            f'tam eşleşti.{note}</p><p>{links}')


def build(bundle, source, output):
    parent = Path(output).resolve().parent
    slots, links = prepare(bundle, source, parent)
    files = {}
    for view in v5.STAGES:
        files[view + ".csv"] = v5.csv_bytes(view, slots, links)
        files[view + ".json"] = (json.dumps(bundle[view], ensure_ascii=False, indent=2) + "\n").encode()
    prefix = quote(Path(output).name, safe="")
    source = Path(source).resolve()
    evidence = quote(relative(source.parent.parent / "evidence" / bundle["run"], parent))
    freeze = quote(relative(source.with_name("ClawTrim-V5-Fresh-freeze.json"), parent))
    raw = bundle["raw"]
    ledger = (f' · <a href="{evidence}-sessions.json" target="_blank" rel="noopener noreferrer">Oturum kayıtları ↗</a>'
              if raw.get("ledger_sha256") else "")
    cards = "".join(v5.card(view, bundle[view]["rows"], prefix) for view in v5.STAGES)
    log = "".join(v5.log_entry(s, links) for s in slots)
    panels = sum(r["panels"] for r, *_ in slots if r["arm"] == "wide")
    expected = sum(r["expected"] for r, *_ in slots if r["arm"] == "wide")
    sampled = sum(bool(r["sampling_verified"]) for r, *_ in slots)
    warnings = sum(bool(r["clock_warning"]) for r, *_ in slots)
    compressed = sum(bool(r["compressed"]) for r, *_ in slots)
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · V5 · G01–G10</title><style>{STYLE}{v4.EXTRA_STYLE}{v5.EXTRA}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V5</span>
<a href="#scenarios">Senaryolar</a><a href="#sessions">Deneme günlüğü</a></header>
<main><h1>10 yeni Grafana senaryosunda V5</h1>
<p>G01–G10 · Tohum 7 · Sıcaklık 0,3 · {show(raw["verified_sessions"])} farklı OpenClaw oturumu · {show(raw["model"])}</p>
<div class="stages">{cards}</div>
<p>Yeni senaryolarda toplam {panels} hedef panel ve {expected} bozuk veri kaynağı referansı var.
Her senaryo 6 izinle ve 3 izinle sınandı. Bir gerekli izin kaldırılarak aynı senaryoda 2 izinle
negatif kontrol yapıldı. Önceki 324 oturum bu sonuçlara dahil edilmedi.</p>
<p>İlk ve ikinci yanıtlar filtrelenmeden ayrı puanlandı. V4 filtresi ilk yanıttan yinelenen ve gözlemlerin
desteklemediği bulguları çıkarır. Eksik bulgu kaldığında aynı oturumda araçlar kapatılır ve model ilk
gözlemleri bir kez daha inceler. İkinci yanıtın paydasına yalnızca bu denemeler girer. V5 doğrulanmış
ilk bulguları korur ve ikinci yanıttan yalnızca doğrulanabilen yeni bulguları ekler.</p>
<div class="notes"><aside><b>İkinci yanıtın katkısı</b><p>{review_summary(slots)}</p></aside>
<aside><b>Erişim kontrolleri</b><p>OpenShell L7 kararı ve HTTP 403 yanıtı <b>{show(raw["observed_denials"])}/10</b>
kontrolde eşleşti. Diğer okuma ve ajanın eksik veri bildirimi dahil tüm koşulları sağlayan kontrol sayısı
<b>{show(raw["verified_controls"])}/10</b>. Beklenen engel teşhis görevinde başarısızlık olarak sayılır.
Kontrollerde ikinci yanıt istenmedi.</p></aside></div>
<h2>İzin düzeyine göre tam eşleşmeler</h2>
<p>V4 sütunu bu denemelerdeki ilk yanıtın filtreden sonraki sonucunu gösterir. Çizgi, puanlanacak deneme
olmadığını belirtir. Sonuçsuz denemeler, okunamayan yanıtlar ve atlanan tekrarlar bulgu sayılarına girmez.</p>
<div class="scroll" role="region" aria-label="İzin düzeyine göre sonuçlar" tabindex="0">{v5.scores(slots)}</div>
<h2 id="scenarios">Senaryo karşılaştırması</h2>
<p>Oklar ilk yanıttan nihai V5 sonucuna geçişi gösterir. Bir denemenin ayrıntılarına ulaşmak için sonucuna tıklayın.</p>
{matrix(slots, evidence)}
<h2 id="sessions">Deneme günlüğü</h2>
<p><a href="{freeze}" target="_blank" rel="noopener noreferrer">Dondurulmuş V5 ve deney ayarları ↗</a> ·
<a href="{evidence}/plan.json" target="_blank" rel="noopener noreferrer">Deney planı ↗</a>{ledger}</p>
<p>{local_time(raw["started_at"])} – {local_time(raw["ended_at"])} TSİ
<br>{show(raw["launches"])} başlatma · {show(raw["verified_sessions"])} oturum · {show(raw["agent_outputs"])} ajan çıktısı
<br>Örneklemesi doğrulanan ilk tur · {sampled}/30
<br>Sıkıştırılmış kayıt içeren oturum · {compressed} · Saat uyarısı · {warnings}</p>
{v3.launches(raw, source, parent)}
<form id="filters">{filters()}<button type="reset">Sıfırla</button><output aria-live="polite">{len(slots)} / {len(slots)}</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>İlk yanıt ve V4</th><th>İkinci yanıt</th><th>Nihai V5</th><th>Kanıt</th></tr></thead>
<tbody>{log}</tbody></table>
<footer>Deney kaydı · <code>{show(bundle["run"])}</code>
<p>Bu bulgular yalnızca izole laboratuvardaki sentetik Grafana panoları, bu model ve bu örnekleme ayarı için
geçerlidir. Kanıtlar yerel deney klasöründen açılır.</p></footer></main>
<script>{SCRIPT}</script></body></html>"""
    return page, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Çevrimdışı denetim çıktısı")
    parser.add_argument("--output", type=Path, required=True, help="Uzantısız çıktı adı")
    args = parser.parse_args()
    if Path("evidence").resolve() in args.output.resolve().parents:
        parser.error("Raporu kanıt klasörü dışında saklayın")
    bundle = json.loads(args.source.read_text(encoding="utf-8-sig"))
    page, files = build(bundle, args.source, args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for suffix, content in files.items():
        Path(f"{args.output}-{suffix}").write_bytes(content)
    Path(f"{args.output}.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
