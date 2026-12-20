"""Dondurulmuş V5 ile G01–G10 tekrarının üç aşamasını çevrimdışı raporla."""
import argparse
from base64 import b64encode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import quote

from . import study3_report as v3, study4_report as v4, v5_fresh_report as fresh, v5_report as v5
from .study_report import ARMS, SCRIPT, STATUS, STYLE, local_time, show
from .study2_report import denial, evidence_paths, relative


SEED = 2026
TEMP = 0.3
PREVIOUS = "ClawTrim-V5-Fresh"
OUTPUT = "ClawTrim-V5-Repeat"


def checked_rows(bundle, view):
    """Validate the new seed directly, retaining the original grades and sample identities."""
    part = bundle[view]
    rows = sorted(part["rows"], key=lambda r: r["index"])
    run = bundle["run"]
    if (part["run"] != run or part["view"] != view
            or [r["index"] for r in rows] != list(range(1, 31))
            or {(r["scenario"], r["arm"]) for r in rows} != {(c, a) for c in fresh.CASES for a in ARMS}
            or any(r.get("evidence_run", run) != run or "delivery_run" in r for r in rows)):
        raise ValueError("Her aşamada aynı deneyden 10 senaryo ve üçer izin düzeyi gerekli")
    for item in [part, *rows]:
        # The audit binds review rows to the first turn by session ID, not duplicated seed fields.
        seed = item.get("seed", SEED if view == "review" else None)
        temp = item.get("temperature", TEMP if view == "review" else None)
        if type(seed) is not int or seed != SEED or temp != TEMP:
            raise ValueError("Tohum 2026 ve sıcaklık 0,3 gerekli")
    if view == "review":
        if (Counter(r["status"] for r in rows) != Counter(part["counts"])
                or sum(r["triggered"] for r in rows) != part["triggered"]):
            raise ValueError("İkinci yanıtın sayıları tutarsız")
        return rows
    sessions = {r["session"] for r in rows}
    if (len(sessions) != 30 or not all(sessions) or part["verified_sessions"] != len(sessions)
            or part["model"] != bundle["raw"]["model"]
            or part["launches"] != len(rows) + len(part.get("pre_session_failures", []))
            or sum(r["agent_output"] is True for r in rows) != part["agent_outputs"]
            or sum(r["control_ok"] is True for r in rows) != part["verified_controls"]
            or sum(map(denial, rows)) != part["observed_denials"]):
        raise ValueError("Model, oturum veya kontrol sayıları tutarsız")
    for arm in ARMS:
        if Counter(r["status"] for r in rows if r["arm"] == arm) != Counter(part["task_counts"][arm]):
            raise ValueError("Görev sayıları denetim kaydıyla eşleşmiyor")
    for r in rows:
        if (r["method"] != v3.PROTOCOL[r["arm"]] or r["status"] not in STATUS
                or r["verification_state"] not in v4.STATES or r["reason"] not in v3.REASON_LABELS
                or r["status"] == "PASS" and (r["arm"] == "control" or not r["answer_exact"])):
            raise ValueError("Geçersiz yöntem veya sonuç")
        if (type(r["model_requests"]) is not int or type(r["native_requests"]) is not int
                or not 0 <= r["native_requests"] <= r["model_requests"]
                or not r["sampling_verified"] and r["status"] != "INCONCLUSIVE"):
            raise ValueError("Örnekleme kaydı tutarsız")
        if r["control_ok"] and not (r["status"] == "FAIL" and denial(r) and r["incomplete_answer"]
                                    and r["observations"] == 2 and r["command_count"] == 1):
            raise ValueError("Negatif kontrol kanıtı eksik")
    return rows


def prepare(bundle, source, parent):
    if (type(bundle["seed"]) is not int or bundle["seed"] != SEED or bundle["temperature"] != TEMP
            or "delivery" in bundle or "cohorts" in bundle):
        raise ValueError("Tek G01–G10 tekrarı, tohum 2026 ve sıcaklık 0,3 gerekli")
    slots = list(zip(*(checked_rows(bundle, v) for v in fresh.VIEWS), strict=True))
    for slot in slots:
        fresh.check_slot(*slot)
    if len({(r["scenario"], r["name"], r["expected"], r["panels"]) for r, *_ in slots}) != len(fresh.CASES):
        raise ValueError("Aynı senaryonun pano veya bulgu sayıları farklı")
    run = bundle["run"]
    records, checks = v4.paths_for([s[0] for s in slots], run, source, parent)

    def paths(key):
        rows = [{"index": f["index"], "file": f[key], "session": None} for _, _, _, f in slots]
        return evidence_paths(rows, run, source, parent)

    samples, reviews, finals = map(paths, ("sampling_file", "review_file", "final_file"))
    links = {i: {"Oturum": record, "Ajan çıktısı": agent, "Örnekleme": samples[i][0],
                 "V4 doğrulaması": checks[i], "Tekrar kaydı": reviews[i][0], "V5 sonucu": finals[i][0]}
             for i, (record, agent) in records.items()}
    return slots, links


def paired(slots):
    """Count only pairs for which both arms pass, separately for each stage."""
    arms = {(r["scenario"], r["arm"]): (r, v, f) for r, v, _, f in slots}
    pairs = [(arms[c, "wide"], arms[c, "minimum"]) for c in fresh.CASES]
    same = sum(bool(a[0].get("observations_sha256")) and a[0]["observations_sha256"] == b[0]["observations_sha256"]
               for a, b in pairs)
    raw, verified, final = (sum(a[i]["status"] == b[i]["status"] == "PASS" for a, b in pairs) for i in range(3))
    return (f"6 ve 3 izinle kaydedilen araç gözlemleri <b>{same}/10</b> senaryoda birebir eşleşti. "
            f"Her iki izin düzeyinde de doğru teşhis edilen senaryo sayısı ilk yanıtta <b>{raw}/10</b>, "
            f"V4 filtresinden sonra <b>{verified}/10</b>, nihai V5’te <b>{final}/10</b> oldu.")


def focus(slots, previous, previous_url):
    """Show G08 side by side. The earlier run never contributes to the new counts."""
    groups = [(SEED, slots, "")]
    if previous is not None:
        if previous["seed"] != 7 or previous["temperature"] != TEMP:
            raise ValueError("Önceki G01–G10 raporu tohum 7 ve sıcaklık 0,3 ile eşleşmiyor")
        old = list(zip(*(fresh.checked_rows(previous, v) for v in fresh.VIEWS), strict=True))
        previous_ids = {r["session"] for r, *_ in old}
        keys = ("scenario", "arm", "method", "panels", "expected", "name", "removed", "policy_hash")
        for past, (current, *_) in zip(old, slots, strict=True):
            fresh.check_slot(*past)
            if current["session"] in previous_ids or any(past[0][k] != current[k] for k in keys):
                raise ValueError("Tohumlar arasında koşullar değişmiş veya oturum yinelenmiş")
        groups.append((7, old, previous_url))

    def label(row):
        counts = v5.counts(row)
        result = f'<b class="{row["status"]}">{v5.REVIEW[row["status"]]}</b>'
        if counts is not None:
            tp, fp, fn = counts
            result += f"<small>{tp} doğru · {fp} fazla · {fn} eksik</small>"
        return result

    lines = []
    for seed, group, url in groups:
        for arm in ("wide", "minimum"):
            slot = next(s for s in group if s[0]["scenario"] == "G08" and s[0]["arm"] == arm)
            target = f'{url}#run-{slot[0]["index"]}'
            titles = ("İlk yanıt", "V4 filtresi", "İkinci yanıt", "Nihai V5")
            cells = "".join(f'<td data-stage="{stage}">{label(r)}</td>' for stage, r in zip(titles, slot, strict=True))
            lines.append(f'<tr><th scope="row"><a href="{target}">{seed} · {ARMS[arm]}</a></th>{cells}</tr>')
    control = next(f for r, _, _, f in slots if r["scenario"] == "G08" and r["arm"] == "control")
    status = "Doğrulandı" if control["control_ok"] else "Doğrulanamadı"
    diagnostic = ""
    if previous and previous["run"] == "20261220T081019Z-v5-review-324eec":
        old_wide = next(slot for slot in old if slot[0]["index"] == 23)
        new_pair = [s for s in slots if s[0]["scenario"] == "G08" and s[0]["arm"] != "control"]
        if old_wide[2]["status"] == "INCONCLUSIVE" and not any(s[2]["triggered"] for s in new_pair):
            diagnostic = """<div class="notes"><aside><b>Tohum 7 · İkinci yanıt neden sonuçsuz?</b>
<p>Altı izinle ilk yanıtta iki panel yanlış eşleştirildi ve dört bulgu eksik kaldı.
Modelin ek isteği HTTP 200 ile tamamlandı. OpenClaw komutu hata verdi ve oturuma ikinci asistan yanıtı kaydedilmedi.
Aynı sırada durum kilidini yenileme hatası görüldü. Kesin nedeni belirlenemedi.</p>
<a href="ClawTrim-V5-Repeat-diagnostics.json">Saat ölçümleri ve günlük kanıtları</a></aside>
<aside><b>Tohum 2026 · Filtrenin etkisi</b>
<p>Bu iki oturumda ikinci yanıt istenmedi. Önceki kayıt hatasının giderilip giderilmediğini bu tekrar göstermiyor.
İlk yanıtlardan hangi bulguların çıkarıldığını deneme günlüğünde inceleyebilirsiniz.</p>
<a href="#run-22">Üç izin</a> · <a href="#run-23">Altı izin</a></aside></div>"""
    return f"""<h2 id="g08">G08 · İki izin düzeyinde teşhis</h2>
<p>2026 tohumuyla yeni oturumlar açıldı. <a href="{previous_url}">Önceki raporu (tohum 7) açın</a>
veya tek bir denemeyi incelemek için tohum ve izin sayısına tıklayın.</p>
<div class="scroll" role="region" aria-label="G08 bulguları" tabindex="0">
<table class="scores focus"><thead><tr><th>Tohum · İzin</th><th>İlk yanıt</th><th>V4 filtresi</th>
<th>İkinci yanıt</th><th>Nihai V5</th></tr></thead><tbody>{"".join(lines)}</tbody></table></div>
<p><a href="#run-{control["index"]}">G08 · 2026 negatif kontrolü</a> · {status} ·
<code>{show(control["removed"])}</code> · HTTP {show(control["http_status"])}</p>{diagnostic}"""


EXTRA = """
.focus th:first-child{width:17%}.focus td{font-size:14px}.focus small{font-size:12px}
:focus-visible{outline:2px solid var(--amber);outline-offset:2px}
@media(max-width:760px){
 .log tr{grid-template-columns:minmax(0,1fr)}.log :is(th,td){grid-column:1/-1}
 .log td:last-child::before{display:block;font-weight:650;content:"Kanıt"}
 .log a{display:inline-block;margin-right:12px;padding:5px 0}
 .scores{min-width:0}.scores :is(td,th){padding:7px 2px;font-size:12px}.scores th:first-child{width:21%}
 .scores.focus,.focus tbody{display:block}.focus thead{display:none}
 .focus tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));margin-bottom:10px}
 .focus th:first-child{grid-column:1/-1;background:var(--surface)}
 .focus :is(td,th){font-size:14px}.focus td::before{content:attr(data-stage);display:block;margin-bottom:2px}
 .focus small{max-width:16ch;margin:auto}.scroll{margin-bottom:12px}
 select{min-width:0}header a{padding:6px 0;margin-right:8px}}
"""


def build(bundle, source, output, previous=None):
    source, output = Path(source).resolve(), Path(output).resolve()
    parent = output.parent
    slots, links = prepare(bundle, source, parent)
    files = {}
    for stage in v5.STAGES:
        files[stage + ".csv"] = v5.csv_bytes(stage, slots, links)
        files[stage + ".json"] = (json.dumps(bundle[stage], ensure_ascii=False, indent=2) + "\n").encode()
    prefix = quote(output.name, safe="")
    evidence = quote(relative(source.parent.parent / "evidence" / bundle["run"], parent))
    freeze = quote(relative(source.with_name(OUTPUT + "-freeze.json"), parent))
    previous_url = quote(relative(source.with_name(PREVIOUS + ".html"), parent))
    raw = bundle["raw"]
    cards = "".join(v5.card(stage, bundle[stage]["rows"], prefix) for stage in v5.STAGES)
    log = "".join(v5.log_entry(slot, links) for slot in slots)
    sampled = sum(bool(r["sampling_verified"]) for r, *_ in slots)
    warnings = sum(bool(r["clock_warning"]) for r, *_ in slots)
    compressed = sum(bool(r["compressed"]) for r, *_ in slots)
    invalid = [row for row, *_ in slots if row["reason"] == "invalid_report" and row["arm"] != "control"]
    invalid_note = ""
    if invalid:
        targets = ", ".join(f'<a href="#run-{row["index"]}">{row["scenario"]} · {ARMS[row["arm"]]}</a>'
                            for row in invalid)
        skipped = sum(row["expected"] for row in invalid)
        invalid_note = (f"<p><b>Geçersiz rapor</b> · {targets}. V5 eksik bulguları yalnızca biçimi geçerli "
                        f"bir yanıtta arar. Bu nedenle tekrar istenmedi. Bu gruptaki {skipped} beklenen bulgu "
                        "bulgu hesabına alınmadı. Görev başarısız sayıldı.</p>")
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · V5 · G01–G10 · Tohum 2026</title><style>{STYLE}{v4.EXTRA_STYLE}{v5.EXTRA}{EXTRA}</style></head>
<body><header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell</span>
<a href="#g08">G08 karşılaştırması</a><a href="#scenarios">Senaryolar</a><a href="#sessions">Deneme günlüğü</a></header>
<main><h1>G01–G10 · Dondurulmuş V5 ile tekrar</h1>
<p>Tohum <b>2026</b> · Sıcaklık 0,3 · {show(raw["model"])} · {raw["verified_sessions"]} farklı OpenClaw oturumu</p>
<p>Her senaryoda 6 ve 3 izinle iki teşhis, 2 izinle bir negatif kontrol yapıldı.
İlk ve son aşama 20 teşhisi, ikinci aşama yalnızca tekrar istenenleri kapsar.
Önceki 354 oturum bu sayılara dahil edilmedi.</p>
<div class="stages">{cards}</div>
{invalid_note}
<div class="notes"><aside><b>İkinci yanıtın katkısı</b><p>{fresh.review_summary(slots)}</p></aside>
<aside><b>Negatif kontroller</b><p>OpenShell kararı ile HTTP 403 yanıtı <b>{raw["observed_denials"]}/10</b>
kontrolde eşleşti. Ajanın eksik veri bildirimi dahil tüm koşulları <b>{raw["verified_controls"]}/10</b>
kontrol sağladı. Doğrulanmış kontroller, 30 görevlik toplamda beklenen başarısızlık olarak sayılır.</p></aside></div>
<h2>İzin düzeyine göre tam eşleşmeler</h2>
<p>{paired(slots)}</p>
<div class="scroll" role="region" aria-label="Tam eşleşmeler" tabindex="0">{v5.scores(slots)}</div>
<p>İlk iki yanıt ayrı ayrı, filtrelenmeden puanlandı. V4 filtresi ilk yanıttaki desteklenmeyen ve yinelenen
bulguları çıkarır. Eksik bulgu kalırsa model aynı oturumda araçsız olarak ilk gözlemleri bir kez daha inceler.
V5 ilk doğrulanmış bulgulara yalnızca ikinci yanıttan doğrulanan yeni bulguları ekler.</p>
<p>Çizgi, puanlanacak deneme olmadığını gösterir. Sonuçsuz denemeler görev paydasında kalır.
Sonuçsuz, okunamayan veya atlanan yanıtlar bulgu sayılarına girmez.</p>
{focus(slots, previous, previous_url)}
<h2 id="scenarios">Tüm senaryolar · 2026</h2>
<p>Oklar ilk yanıttan nihai V5 sonucuna geçişi gösterir. Bir denemeyi açmak için sonucuna tıklayın.</p>
{fresh.matrix(slots, evidence)}
<h2 id="sessions">Deneme günlüğü · 2026</h2>
<p><a href="{freeze}">Dondurulmuş V5 ve deney ayarları</a> · <a href="{evidence}/plan.json">Deney planı</a> ·
<a href="{evidence}-sessions.json">Oturum kayıtları</a></p>
<p>{local_time(raw["started_at"])} – {local_time(raw["ended_at"])} TSİ
<br>{show(raw["launches"])} başlatma · {raw["verified_sessions"]} oturum · {show(raw["agent_outputs"])} ajan çıktısı
<br>Örneklemesi doğrulanan ilk tur · {sampled}/30
<br>Sıkıştırılmış kayıt içeren oturum · {compressed} · Saat uyarısı · {warnings}</p>
{v3.launches(raw, source, parent)}
<form id="filters">{fresh.filters()}<button type="reset">Sıfırla</button><output aria-live="polite">30 / 30</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>İlk yanıt ve V4</th><th>İkinci yanıt</th>
<th>Nihai V5</th><th>Kanıt</th></tr></thead><tbody>{log}</tbody></table>
<footer>Deney kaydı · <code>{show(bundle["run"])}</code>
<p><a href="{prefix}.md">Deney özeti ve kapanış notu</a> ·
<a href="{prefix}-db.json">Veritabanı denetimi</a> ·
<a href="{prefix}-comparison.json">İki tohumun eşleştirilmiş kayıtları</a></p>
<p>Sonuçlar bu izole laboratuvardaki sentetik Grafana panoları, model ve örnekleme ayarları için geçerlidir.
Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer></main>
<script>{SCRIPT}</script></body></html>"""
    return page, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="ClawTrim-V5-Repeat.json denetim çıktısı")
    args = parser.parse_args()
    source = args.source.resolve()
    if source.name != OUTPUT + ".json" or Path("evidence").resolve() in source.parents:
        parser.error("Tekrar raporunu kanıt dizini dışında, ayrı adla oluşturun")
    prior = source.with_name(PREVIOUS + ".json")
    previous = json.loads(prior.read_text(encoding="utf-8-sig")) if prior.is_file() else None
    output = source.with_suffix("")
    page, files = build(json.loads(source.read_text(encoding="utf-8-sig")), source, output, previous)
    for suffix, data in files.items():
        Path(f"{output}-{suffix}").write_bytes(data)
    output.with_suffix(".html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
