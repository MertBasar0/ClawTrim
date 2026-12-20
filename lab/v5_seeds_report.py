"""Render the two corrected V5 cohorts from their offline audit, without regrading."""
import argparse
from base64 import b64encode
from collections import Counter
import csv
from dataclasses import dataclass
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from urllib.parse import quote

from . import study3_report as v3, study4_report as v4, v5_report as v5
from .holdout_report import CASES
from .paired_report import totals
from .study_report import ARMS, SCRIPT, STATUS, STYLE, badge, local_time, show
from .study2_report import denial, evidence_paths, relative


SEEDS = (7, 2026)
TEMP = 0.3
VIEWS = ("raw", "verified", "review", "final")


@dataclass
class Series:
    bundle: dict
    slots: list
    links: dict
    evidence: str

    @property
    def seed(self):
        return self.bundle["seed"]


def check_slots(bundle):
    """Validate both seed values directly. The earlier single-series report assumes seed 7."""
    seed, run = bundle["seed"], bundle["run"]
    if type(seed) is not int or seed not in SEEDS or bundle["temperature"] != TEMP:
        raise ValueError("Unexpected seed or temperature")
    stages = []
    for view in VIEWS:
        summary = bundle[view]
        rows = sorted(summary["rows"], key=lambda r: r["index"])
        if (summary["run"] != run or summary.get("view", view) != view or summary.get("seed", seed) != seed
                or summary.get("temperature", TEMP) != TEMP
                or [r["index"] for r in rows] != list(range(1, 31))
                or {(r["scenario"], r["arm"]) for r in rows} != {(c, a) for c in CASES for a in ARMS}):
            raise ValueError("Expected one complete H01–H10 cohort per seed and view")
        stages.append(rows)
        if view == "review":
            if ("counts" in summary and Counter(r["status"] for r in rows) != Counter(summary["counts"])
                    or "triggered" in summary and sum(r["triggered"] for r in rows) != summary["triggered"]):
                raise ValueError("Review totals disagree with the log")
            continue
        if (summary["model"] != bundle["raw"]["model"]
                or summary["launches"] != len(rows) + len(summary.get("pre_session_failures", []))
                or sum(r["agent_output"] is True for r in rows) != summary["agent_outputs"]
                or sum(bool(r["session"]) for r in rows) != summary["verified_sessions"]
                or sum(r["control_ok"] is True for r in rows) != summary["verified_controls"]
                or sum(map(denial, rows)) != summary["observed_denials"]):
            raise ValueError("Model, session or control summary differs from the log")
        for arm in ARMS:
            if Counter(r["status"] for r in rows if r["arm"] == arm) != Counter(summary["task_counts"][arm]):
                raise ValueError("Task totals disagree with the log")
        for r in rows:
            if (type(r["seed"]) is not int or r["seed"] != seed or r["temperature"] != TEMP
                    or type(r["model_requests"]) is not int or type(r["native_requests"]) is not int
                    or not 0 <= r["native_requests"] <= r["model_requests"]
                    or not r["sampling_verified"] and r["status"] != "INCONCLUSIVE"):
                raise ValueError("Inconsistent first-turn sampling evidence")
            if (r["method"] != v3.PROTOCOL[r["arm"]] or r["status"] not in STATUS
                    or r["reason"] not in v3.REASON_LABELS or r["verification_state"] not in v4.STATES
                    or r["status"] == "PASS" and (r["arm"] == "control" or not r["answer_exact"])):
                raise ValueError("Invalid protocol or grade")
            if r["control_ok"] and not (r["status"] == "FAIL" and denial(r) and r["incomplete_answer"]
                                        and r["observations"] == 2 and r["command_count"] == 1):
                raise ValueError("Unverified negative control")
    slots = list(zip(*stages, strict=True))
    for a, b, x, f in slots:
        if any(any(r[k] != a[k] for k in ("index", "scenario", "arm", "name", "session")) for r in (b, x, f)):
            raise ValueError("Stages belong to different trials")
        fields = ("file", "agent_output", "policy_hash", "policy_version", "sampling_file", "sampling_verified",
                  "model_requests", "native_requests", "expected", "panels", "verification_file")
        if any(a[k] != b[k] or a[k] != f[k] for k in fields):
            raise ValueError("Trial evidence changed between stages")
        if (a["verification_state"] != b["verification_state"] or a["rejected"] != b["rejected"]
                or (a["status"] == "INCONCLUSIVE") != (b["status"] == "INCONCLUSIVE")):
            raise ValueError("The raw and V4 views use different verification evidence")
        if (x.get("seed", seed) != seed or x.get("temperature", TEMP) != TEMP
                or x["review_file"] != f["review_file"] or x["status"] not in v5.REVIEW
                or type(x["triggered"]) is not bool or x["triggered"] != (x["status"] != "SKIPPED")
                or type(x["model_requests"]) is not int or x["model_requests"] not in (0, 1)
                or not x["triggered"] and (x["model_requests"] or x["raw_text"] is not None)
                or x["triggered"] and (b["verification_state"] != "incomplete" or a["arm"] == "control")
                or x["status"] in ("PASS", "FAIL") and x["model_requests"] != 1):
            raise ValueError("Unexpected review evidence")
        if a["arm"] == "control":
            keys = ("status", "reason", "removed", "control_ok", "denied", "http_status", "incomplete_answer")
            if (any(a[k] != b[k] or a[k] != f[k] for k in keys)
                    or any(r.get("filtered_report") is not None or r["rejected"] for r in (b, f))):
                raise ValueError("Control changed between stages")
        if a["status"] == "INCONCLUSIVE" and any(r["status"] != "INCONCLUSIVE" for r in (b, f)):
            raise ValueError("Incomplete evidence cannot become a diagnosis")
        if not x["triggered"] and f["status"] != b["status"]:
            raise ValueError("Final grade changed without a review")
    return slots


def prepare(data, source, parent):
    bundles = sorted(data["cohorts"], key=lambda c: c["seed"])
    if (tuple(sorted(data["seeds"])) != SEEDS or data["temperature"] != TEMP
            or tuple(c["seed"] for c in bundles) != SEEDS or len({c["run"] for c in bundles}) != 2
            or len({c["raw"]["model"] for c in bundles}) != 1):
        raise ValueError("Expected two distinct cohorts of the same model at temperature 0.3")
    groups, seen = [], set()
    for bundle in bundles:
        slots = check_slots(bundle)
        run = bundle["run"]
        records, checks = v4.paths_for([s[0] for s in slots], run, source, parent)

        def other_files(key):
            return evidence_paths([{"index": f["index"], "file": f[key], "session": None}
                                   for _, _, _, f in slots], run, source, parent)

        sampling, reviews, finals = map(other_files, ("sampling_file", "review_file", "final_file"))
        links = {}
        for row, _, _, _ in slots:
            if row["session"]:
                if row["session"] in seen:
                    raise ValueError("Reused session")
                seen.add(row["session"])
            i = row["index"]
            record, agent = records[i]
            links[i] = {"Oturum": record, "Ajan çıktısı": agent, "Örnekleme": sampling[i][0],
                        "V4 doğrulaması": checks[i], "Tekrar kaydı": reviews[i][0], "V5 sonucu": finals[i][0]}
        evidence = quote(relative(Path(source).resolve().parent.parent / "evidence" / run, parent))
        groups.append(Series(bundle, slots, links, evidence))
    for left, right in zip(groups[0].slots, groups[1].slots, strict=True):
        if any(left[0][k] != right[0][k] for k in ("scenario", "arm", "method", "name", "panels",
                                                   "expected", "removed", "policy_hash")):
            raise ValueError("The seed cohorts use different trial conditions")
    return groups


def export(groups, stage):
    """CSV keeps the local trial number and seed. JSON retains each audit summary."""
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    summaries = []
    for group in groups:
        body = v5.csv_bytes(stage, group.slots, group.links).decode("utf-8-sig")
        records = csv.reader(StringIO(body, newline=""), delimiter=";")
        header = next(records)
        if not summaries:
            writer.writerow(header)
        writer.writerows(records)
        summaries.append({**group.bundle[stage], "seed": group.seed, "temperature": TEMP})
    payload = {"view": stage, "seeds": list(SEEDS), "temperature": TEMP, "cohorts": summaries}
    return stream.getvalue().encode("utf-8-sig"), (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode()


def ratio(rows):
    return f'{sum(r["status"] == "PASS" for r in rows)}/{len(rows)}' if rows else "—"


def scores(groups, slots):
    parts = ['<table class="scores"><thead><tr><th>Tohum</th><th>İlk yanıt</th><th>V4 ara sonucu</th>',
             '<th>İkinci yanıt</th><th>Nihai V5</th><th>Doğrulanan kontrol</th></tr></thead><tbody>']
    samples = [(str(g.seed), g.slots) for g in groups] + [("Toplam", slots)]
    for label, sample in samples:
        parts.append(f'<tr><th scope="row">{label}</th>')
        for i, rows in enumerate(zip(*sample)):
            diagnoses = [r for r in rows if r["arm"] != "control" and (i != 2 or r["triggered"])]
            arms = " · ".join(ratio([r for r in diagnoses if r["arm"] == arm]) for arm in ("wide", "minimum"))
            parts.append(f'<td>{ratio(diagnoses)}<small>{arms}</small></td>')
        controls = [s[0] for s in sample if s[0]["arm"] == "control"]
        parts.append(f'<td>{sum(r["control_ok"] is True for r in controls)}/{len(controls)}</td></tr>')
    return "".join(parts) + "</tbody></table>"


def anchor(row):
    return f'run-{row["seed"]}-{row["index"]}'


def matrix(groups):
    parts = ['<table class="matrix"><thead><tr><th scope="col">Senaryo ve tohum</th>']
    parts.extend(f'<th scope="col">{label}</th>' for label in ARMS.values())
    parts.append("</tr></thead><tbody>")
    for case in CASES:
        for group in groups:
            cells = {s[0]["arm"]: s for s in group.slots if s[0]["scenario"] == case}
            row = cells["wide"][0]
            parts.append(f"""<tr><th scope="row"><b>{case}</b> {show(row["name"])}
<small>Tohum {group.seed} · {show(row["panels"])} panel · {show(row["expected"])} beklenen bulgu</small>
<a href="{group.evidence}/{case}-before.json" target="_blank" rel="noopener noreferrer">Grafana kaydı ↗</a></th>""")
            for arm in ARMS:
                first, _, review, final = cells[arm]
                if arm == "control":
                    label = f'{badge(final)}<small>{v3.observation(final)}</small>'
                else:
                    label = (f'{badge(first)} → {badge(final)}'
                             f'<small>İkinci yanıt · {v5.REVIEW[review["status"]]}</small>')
                parts.append(f'<td><a href="#{anchor(first)}">{label}</a></td>')
            parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def log_entry(slot, links):
    first = slot[0]
    seed, index = first["seed"], first["index"]
    # Keep the single-cohort evidence details while making fragment links unique.
    return (v5.log_entry(slot, links)
            .replace(f'id="run-{index}"', f'id="{anchor(first)}" data-seed="{seed}"', 1)
            .replace(f"<b>#{index:02}</b>", f"<b>{seed} · #{index:02}</b>", 1))


def provenance(group, source, parent):
    raw = group.bundle["raw"]
    requests = sum(r["model_requests"] for r in raw["rows"])
    native = sum(r["native_requests"] for r in raw["rows"])
    reviews = sum(x["model_requests"] for _, _, x, _ in group.slots)
    sampled = sum(r["sampling_verified"] is True for r in raw["rows"])
    ledger = (f' · <a href="{group.evidence}-sessions.json" target="_blank" rel="noopener noreferrer">'
              'Oturum kayıtları ↗</a>') if raw.get("ledger_sha256") else ""
    return f"""<section><h3>Tohum {group.seed}</h3>
<p>{local_time(raw["started_at"])} – {local_time(raw["ended_at"])} TSİ
<br>{show(raw["launches"])} başlatma · {show(raw["verified_sessions"])} oturum
· {show(raw["agent_outputs"])} ajan çıktısı
<br>İlk turda {requests} model isteği, ikinci turda {reviews} ek istek.
İlk turdaki {native} istekte tohum ve sıcaklık OpenClaw’dan planlandığı gibi geldi.
Yerel aracı, kalan {requests - native} istekte bu iki ayarı uyguladı.
Örnekleme kaydı doğrulanan ilk tur sayısı {sampled}/30.</p>
<p><a href="{group.evidence}/plan.json" target="_blank" rel="noopener noreferrer">Deney planı ↗</a>{ledger}</p>
{v3.launches(raw, source, parent)}</section>"""


def detail_table(groups):
    parts = ['<details class="breakdown"><summary>Her tohum için görev ve bulgu sayılarını aç</summary>',
             '<div class="scroll"><table class="counts"><thead><tr><th>Tohum</th><th>Aşama</th><th>Başarılı</th>',
             '<th>Başarısız</th><th>Sonuçsuz</th><th>Doğru bulgu</th><th>Fazla</th><th>Eksik</th></tr></thead><tbody>']
    for group in groups:
        for view, label in zip(VIEWS, ("İlk yanıt", "V4 ara sonucu", "İkinci yanıt", "Nihai V5")):
            rows = [r for r in group.bundle[view]["rows"] if r["arm"] != "control" and r["status"] != "SKIPPED"]
            t = totals(rows)
            parts.append(f'<tr><th scope="row">{group.seed}</th><td>{label}</td>')
            for key in ("PASS", "FAIL", "INCONCLUSIVE", "tp", "fp", "fn"):
                value = t[key] if rows and (key in STATUS or t["scored"]) else "—"
                parts.append(f"<td>{value}</td>")
            parts.append("</tr>")
    parts.append("</tbody></table></div></details>")
    return "".join(parts)


EXTRA = """
.scores tbody tr:last-child{background:var(--surface);color:var(--mint)}
.scores td small{font-size:12px}.matrix tbody tr:nth-child(even){background:#0e131a}
.matrix tbody tr:nth-child(odd) :is(td,th){border-bottom:1px dashed var(--line)}
.breakdown{margin:16px 0}.counts{min-width:700px;text-align:center}
.counts th:first-child{width:11%}.counts th:nth-child(2){width:19%}
.notes h3{margin:0 0 8px}.notes section{border-top:1px solid var(--line);padding:14px 0}
@media(min-width:960px){form{grid-template-columns:repeat(5,minmax(0,1fr))}}
@media(max-width:760px){
 .counts{display:table}.counts thead{display:table-header-group}.counts tbody{display:table-row-group}
 .counts tr{display:table-row}.counts :is(td,th){border-bottom:1px solid var(--line)}
}
"""


def build(data, source, output):
    parent = Path(output).resolve().parent
    groups = prepare(data, source, parent)
    slots = [s for g in groups for s in g.slots]
    prefix = quote(Path(output).name, safe="")
    freeze = quote(relative(Path(source).resolve().with_name("ClawTrim-V5-Seeds-freeze.json"), parent))
    files = {}
    for stage in v5.STAGES:
        files[stage + ".csv"], files[stage + ".json"] = export(groups, stage)
    cards = "".join(v5.card(stage, [row for g in groups for row in g.bundle[stage]["rows"]], prefix)
                    for stage in v5.STAGES)
    reviews = [slot for slot in slots if slot[2]["triggered"]]
    reviewed = sum(x["model_requests"] for _, _, x, _ in reviews)
    added = sum(len(v5.additions(b, f)) for _, b, _, f in reviews)
    gains = sum(b["status"] == "FAIL" and f["status"] == "PASS" for _, b, _, f in reviews)
    links = " · ".join(f'<a href="#{anchor(r)}">{r["scenario"]} · {r["seed"]} · {ARMS[r["arm"]]}</a>'
                       for r, _, _, _ in reviews)
    effect = (f'{len(reviews)} oturumda ikinci yanıt istendi. Bu aşamada {reviewed} model isteği yapıldı. '
              f'İlk gözlemlerle doğrulanan <b>{added} yeni bulgu</b> raporlara eklendi. '
              f'V4 ara sonucuna göre <b>{gains} ek teşhis</b> tam eşleşti.</p><p>{links}' if reviews
              else 'İki seride de ikinci yanıt istenmedi. Bu deneyde ikinci yanıtın katkısı ölçülemedi.')
    sessions = sum(g.bundle["raw"]["verified_sessions"] for g in groups)
    denials = sum(g.bundle["raw"]["observed_denials"] for g in groups)
    controls = sum(g.bundle["raw"]["verified_controls"] for g in groups)
    model = groups[0].bundle["raw"]["model"]
    log = "".join(log_entry(s, group.links) for group in groups for s in group.slots)
    sources = "".join(provenance(g, source, parent) for g in groups)
    seed_filter = ('<select id="seed" aria-label="Tüm tohumlar"><option value="">Tüm tohumlar</option>'
                   + "".join(f'<option value="{n}">{n}</option>' for n in SEEDS) + '</select>')
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · V5 · İki model tohumu</title><style>{STYLE}{v4.EXTRA_STYLE}{v5.EXTRA}{EXTRA}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V5</span>
<a href="#scenarios">Senaryolar</a><a href="#sessions">Deneme günlüğü</a></header>
<main><h1>İki model tohumuyla Grafana teşhisleri</h1>
<p>H01–H10 · Tohumlar 7 ve 2026 · Sıcaklık 0,3 · {sessions} farklı OpenClaw oturumu · {show(model)}</p>
<div class="stages">{cards}</div>
<p>Her tohum için 10 senaryoda 6 izinle ve 3 izinle teşhis denendi. Aynı senaryolarda gerekli bir izin
kaldırılarak 2 izinle erişim kontrolü yapıldı. Önceki 264 oturum bu sayılara dahil edilmedi.</p>
<p>İlk ve ikinci yanıtlar filtrelemeden önce ayrı puanlandı. V4 filtresi ilk yanıttan yinelenen
veya gözlemlerin desteklemediği bulguları çıkarır. Yalnızca eksik bulgu kalınca aynı oturumda,
araç erişimi kapalıyken model ilk gözlemleri bir kez daha inceler. İkinci yanıtın başarı oranına
yalnızca bu denemeler girer. V5 ilk yanıttan doğrulanan bulguları korur ve ikinci yanıttan
sadece yeni, doğrulanmış bulguları ekler.</p>
<div class="notes"><aside><b>İkinci yanıtın katkısı</b><p>{effect}</p></aside>
<aside><b>Erişim kontrolleri</b><p>OpenShell L7 kararı ve HTTP 403 yanıtı
<b>{denials}/20</b> kontrolde eşleşti. Diğer okuma ve ajanın eksik veri bildirimi dahil tüm koşulları
sağlayan kontrol sayısı <b>{controls}/20</b>. Bu kontrollerde engel beklendiği gibi çalıştı ve teşhis
görevi başarısız sayıldı. Kontrollerde ikinci yanıt istenmedi.</p></aside></div>
<h2>Tohuma göre tam eşleşmeler</h2>
<p>Teşhis hücrelerinde toplamın altında sırasıyla 6 izin ve 3 izin sonuçları var. V4 ara sonucu, aynı oturumun
ilk yanıtına uygulanan filtreden gelir. Çizgi, değerlendirilecek yanıt olmadığını gösterir.</p>
<div class="scroll" role="region" aria-label="Tohum karşılaştırması" tabindex="0">{scores(groups, slots)}</div>
{detail_table(groups)}
<p>Bulgu sayıları yalnızca doğrulanabilir ve okunabilir teşhis listelerini kapsar.
Atlanan ikinci yanıtlar ve sonuçsuz denemeler bulgu hesabının dışında kalır.</p>
<h2 id="scenarios">Senaryo karşılaştırması</h2>
<p>Her pano çifti için iki tohum art arda gösteriliyor. Oklar ilk yanıttan nihai V5 sonucuna geçişi gösterir.
Oturumu incelemek için sonuca tıklayın.</p>
{matrix(groups)}
<h2 id="sessions">Deneme günlüğü</h2>
<a href="{freeze}" target="_blank" rel="noopener noreferrer">Dondurulmuş V5 sürümü ve deney ayarları ↗</a>
<div class="notes">{sources}</div>
<form id="filters">{seed_filter}{v5.filters()}<button type="reset">Sıfırla</button><output aria-live="polite">{len(slots)} / {len(slots)}</output></form>
<table class="log"><thead><tr><th>Tohum ve deneme</th><th>İlk yanıt ve V4</th><th>İkinci yanıt</th>
<th>Nihai V5</th><th>Kanıt</th></tr></thead><tbody>{log}</tbody></table>
<footer><p>Bu deney aynı 10 sentetik Grafana senaryosunun iki tekrarıdır.
Sonuçlar yalnızca bu model, bu örnekleme ayarları ve bu panolar için geçerlidir.
Kanıtlar yerel deney klasöründen açılır.</p></footer></main><script>{SCRIPT}</script></body></html>"""
    return page, files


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
