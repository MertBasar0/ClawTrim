"""Turkish offline report for the ten held-out Grafana scenarios."""
import argparse
from base64 import b64encode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import quote

from . import seed_report as seeded, study3_report as v3, study4_report as v4
from .study_report import ARMS, SCRIPT, STATUS, STYLE, badge, show
from .study2_report import denial, evidence_paths, relative


CASES = tuple(f"H{i:02}" for i in range(1, 11))
SEED, TEMPERATURE = 7, 0.3


def checked_rows(summary):
    """Validate H-series slots directly, without relabelling the original study."""
    rows = sorted(summary["rows"], key=lambda r: r["index"])
    if ([r["index"] for r in rows] != list(range(1, 31))
            or {(r["scenario"], r["arm"]) for r in rows} != {(c, a) for c in CASES for a in ARMS}):
        raise ValueError("Expected three policies per holdout case H01–H10")
    sessions = [r["session"] for r in rows if r["session"]]
    if len(sessions) != len(set(sessions)) or len(sessions) != summary["verified_sessions"]:
        raise ValueError("Session identity or total mismatch")
    for r in rows:
        if (r["method"] != v3.PROTOCOL[r["arm"]] or r["status"] not in STATUS
                or r["reason"] not in v3.REASON_LABELS or r["verification_state"] not in v4.STATES):
            raise ValueError("Invalid holdout method or grade")
        if (type(r["seed"]) is not int or r["seed"] != SEED or r["temperature"] != TEMPERATURE
                or type(r["model_requests"]) is not int or type(r["native_requests"]) is not int
                or not 0 <= r["native_requests"] <= r["model_requests"]):
            raise ValueError("Inconsistent holdout sampling evidence")
        if not r["sampling_verified"] and r["status"] != "INCONCLUSIVE":
            raise ValueError("Unverified sampling cannot establish a task grade")
        if r["status"] == "PASS" and (r["arm"] == "control" or not r["answer_exact"]):
            raise ValueError("Expected a verified exact diagnosis")
        if r["control_ok"] and not (r["status"] == "FAIL" and denial(r) and r["incomplete_answer"]
                                    and r["observations"] == 2 and r["command_count"] == 1):
            raise ValueError("Missing control evidence")
    for arm in ARMS:
        if Counter(r["status"] for r in rows if r["arm"] == arm) != Counter(summary["task_counts"][arm]):
            raise ValueError("Arm totals disagree with the log")
    if (sum(r["control_ok"] is True for r in rows) != summary["verified_controls"]
            or sum(map(denial, rows)) != summary["observed_denials"]):
        raise ValueError("Control totals disagree with the log")
    return rows


def prepare(bundle, source, parent):
    raw, verified = bundle["raw"], bundle["verified"]
    if raw["run"] != bundle["run"] or raw["run"] != verified["run"] or raw["model"] != verified["model"]:
        raise ValueError("Different experiments in the two views")
    before, after = checked_rows(raw), checked_rows(verified)
    fields = ("scenario", "name", "arm", "file", "session", "agent_output", "policy_hash", "expected",
              "verification_state", "verification_file", "rejected", "sampling_verified", "sampling_file",
              "model_requests", "native_requests", "evidence_run")
    for a, b in zip(before, after, strict=True):
        if any(a.get(k) != b.get(k) for k in fields):
            raise ValueError("Raw and filtered trials have different evidence")
        if a["arm"] == "control":
            keys = ("status", "reason", "control_ok", "removed", "denied", "http_status", "incomplete_answer")
            if b["rejected"] or b.get("filtered_report") is not None or any(a[k] != b[k] for k in keys):
                raise ValueError("Filtering changed a control")
        elif (a["status"] == "INCONCLUSIVE") != (b["status"] == "INCONCLUSIVE"):
            raise ValueError("Filtering cannot change evidence availability")
        elif a.get("comparison") and b.get("comparison"):
            if b["reported"] > a["reported"] or b["comparison"]["matched"] > a["comparison"]["matched"]:
                raise ValueError("Verification cannot add findings")
    paths, checks = v4.paths_for(before, raw["run"], source, parent)
    receipts = [{**r, "file": r["sampling_file"], "session": None} for r in before]
    samples = evidence_paths(receipts, raw["run"], source, parent)
    return {"bundle": {**bundle, "seed": SEED, "temperature": TEMPERATURE}, "raw": before, "verified": after,
            "paths": paths, "checks": checks, "samples": {n: path for n, (path, _) in samples.items()}}


def filters():
    choices = [
        ("scenario", "Tüm senaryolar", {k: k for k in CASES}), ("arm", "Tüm izin düzeyleri", ARMS),
        ("raw", "Ham sonuç", STATUS), ("verified", "Son sonuç", STATUS),
        ("state", "Tüm doğrulamalar", v4.STATES), ("change", "Tüm değişimler", seeded.CHANGES),
    ]
    selectors = []
    for key, label, options in choices:
        values = "".join(f'<option value="{k}">{v}</option>' for k, v in options.items())
        selectors.append(f'<select id="{key}" aria-label="{label}"><option value="">{label}</option>{values}</select>')
    return "".join(selectors)


def paired_passes(rows):
    successful = Counter(r["scenario"] for r in rows if r["status"] == "PASS")
    return sum(n == 2 for n in successful.values())


def matrix(pairs, evidence):
    cells = {(old["scenario"], old["arm"]): (old, new) for old, new in pairs}
    parts = ['<table class="matrix"><thead><tr><th scope="col">Senaryo ve panolar</th>']
    parts.extend(f'<th scope="col">{label}</th>' for label in ARMS.values())
    parts.append("</tr></thead><tbody>")
    for case in CASES:
        first = cells[case, "wide"][0]
        parts.append(f"""<tr><th scope="row"><b>{case}</b> {show(first["name"])}
<small>{show(first["panels"])} panel · {show(first["expected"])} beklenen bulgu</small>
<a href="{evidence}/{case}-before.json" target="_blank" rel="noopener noreferrer">Grafana kaydı ↗</a></th>""")
        for arm in ARMS:
            old, new = cells[case, arm]
            if arm == "control":
                result = f'{badge(new)}<small>{v3.observation(new)}</small><code>{show(new["removed"])}</code>'
            else:
                result = f'{badge(old)} → {badge(new)}<small>{seeded.CHANGES[seeded.outcome(old, new)]}</small>'
            parts.append(f'<td><a href="#{seeded.anchor(old)}">{result}</a></td>')
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table>"


def build(bundle, source, output):
    """Render the dashboard and four separate exports in memory."""
    parent = Path(output).resolve().parent
    group = prepare(bundle, source, parent)
    before, after = group["raw"], group["verified"]
    pairs = list(zip(before, after, strict=True))
    prefix = quote(Path(output).name, safe="")
    files = {}
    for stage in v4.STAGES:
        files[stage + ".csv"], _ = seeded.export([group], group["bundle"], stage)
        files[stage + ".json"] = (json.dumps(bundle[stage], ensure_ascii=False, indent=2) + "\n").encode()
    raw = bundle["raw"]
    evidence = quote(relative(Path(source).resolve().parent.parent / "evidence" / raw["run"], parent))
    freeze = quote(relative(Path(source).resolve().with_name(Path(source).stem + "-freeze.json"), parent))
    panels = sum(r["panels"] for r in before if r["arm"] == "wide")
    targets = sum(r["expected"] for r in before if r["arm"] == "wide")
    incomplete = sum(r["verification_state"] == "incomplete" for r in after)
    unavailable = sum(r["status"] == "INCONCLUSIVE" for r in after)
    unexpected = sum(seeded.outcome(a, b) == "unexpected" for a, b in pairs)
    impact = (seeded.impact(pairs) if any(b["rejected"] for b in after)
              else "<p>Doğrulayıcı bu seride hiçbir bulguyu çıkarmadı. Başarılı teşhis sayısı değişmedi.</p>")
    logs = "".join(seeded.detail(a, b, group) for a, b in pairs)
    digest = b64encode(sha256(SCRIPT.encode()).digest()).decode("ascii")
    page = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>ClawTrim · V4 · Yeni Grafana senaryoları</title><style>{STYLE}{v4.EXTRA_STYLE}{EXTRA}</style></head><body>
<header><strong>ClawTrim</strong> <span>OpenClaw × NVIDIA OpenShell · V4</span>
<a href="#scenarios">Senaryolar</a><a href="#sessions">Deneme günlüğü</a></header>
<main><h1>Yeni Grafana panolarında teşhis ve doğrulama</h1>
<p>H01–H10 · Seed 7 · Sıcaklık 0,3 · {show(raw["verified_sessions"])} farklı OpenClaw oturumu · {show(raw["model"])}</p>
<div class="duo">{v4.card("raw", before, prefix)}{v4.card("verified", after, prefix)}</div>
<p>İlk oturumdan önce <a href="{freeze}">V4 sürümünü sabitledik</a> ve
<a href="{evidence}/plan.json">deney planını kaydettik</a>.
Önceki seed 7 deneyindeki istemcileri, erişim politikalarını ve örnekleme ayarlarını koruduk.
Bu rapor yalnızca 10 yeni senaryoyu kapsıyor. Toplam {panels} hedef panelde {targets} hatalı veri kaynağı
referansı arandı. İki sütun aynı oturumların ham ve filtrelenmiş yanıtlarını gösterir.
V4, ajanın iki araç çıktısını kullanarak yinelenen veya desteklenmeyen bulguları çıkarır. Eksik bulguları ekleyemez.
İki aşamada da puanlama için ayrı bir Grafana kaydı kullanılır.</p>
<div class="notes"><aside><b>Filtre hangi hataları giderdi?</b>{impact}
<p>Hâlâ eksik bulgu içeren rapor sayısı <b>{incomplete}</b>.</p></aside>
<aside><b>Erişim kontrolleri</b>
<p>İstemcinin HTTP 403 yanıtıyla OpenShell L7 kararı <b>{raw["observed_denials"]}/10</b> kontrolde eşleşti.
İki okuma ve ajanın eksik veri bildirimi de doğrulandığında kontrol beklenen sonucu verir.</p>
<p>Her iki aşamada da <strong>{raw["verified_controls"]} doğrulanmış kontrol</strong> başarısız görev sayıldı.
Beklenmeyen kontrol yanıtı sayısı {unexpected}.</p></aside></div>
<h2>İzin düzeyine göre sonuçlar</h2>
<p>{seeded.transition("Ham yanıt", "Doğrulama sonrası")}. Hem 6 hem de 3 izinle tam eşleşen senaryo sayısı
<b>{seeded.transition(paired_passes(before), paired_passes(after))}</b>. Her izin düzeyinde 10 deneme planlandı.</p>
<div class="scroll" role="region" aria-label="İzin düzeyine göre karşılaştırma" tabindex="0">{v4.scores(before, after)}</div>
<p>Fazladan bulgular yanlış pozitifleri, eksik bulgular yanlış negatifleri gösterir.
Kanıtı doğrulanamayan <b>{unavailable} deneme</b> sonuçsuz kaldı. Sonuçsuz denemeler ve
okunamayan bulgu listeleri bulgu toplamlarına dahil edilmedi.</p>
<h2 id="scenarios">Senaryo karşılaştırması</h2>
<p>Pano adları, kimlikleri ve hatalı referansların dağılımı önceki serilerden farklıdır.
Aynı eksik veri kaynağına başvuran her panel ayrı bir bulgu sayılır.</p>
<p>Altı ve üç izinli teşhislerde V1’in iki ayrı komutu, iki izinli kontrollerde V2’nin birleşik komutu kullanıldı.
İzin ve istemci birlikte değiştiğinden kontrol sonuçları tek başına iznin etkisini göstermez.
Oturumu incelemek için bir sonuca tıklayın.</p>
{matrix(pairs, evidence)}
<h2 id="sessions">Deneme günlüğü</h2>
<form id="filters">{filters()}<button type="reset">Sıfırla</button><output aria-live="polite">{len(pairs)} / {len(pairs)}</output></form>
<table class="log"><thead><tr><th>Deneme</th><th>Ham yanıt</th><th>Doğrulama sonrası</th><th>İşlem</th><th>Kanıt</th></tr></thead>
<tbody>{logs}</tbody></table>
<footer>{seeded.provenance(group, source, parent)}
<p>Ölçümler izole laboratuvardaki sentetik Grafana panoları ve bu örnekleme ayarı için geçerlidir.
Çizgi, ilgili değerin bulunmadığını gösterir. Kanıt bağlantıları yerel deney klasörünü kullanır.</p></footer>
</main><script>{SCRIPT}</script></body></html>"""
    return page, files


EXTRA = """
.corrections li{margin-top:8px}.corrections ul{padding-left:16px}
.matrix code{font-size:11px;overflow-wrap:anywhere}
form{display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}
@media(max-width:760px){form{grid-template-columns:repeat(2,minmax(0,1fr))}}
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
