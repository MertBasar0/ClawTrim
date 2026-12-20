"""Offline rendering checks. Test rows include bad answers, missing data and controls."""
from collections import Counter
import csv
from html.parser import HTMLParser
from io import StringIO
from pathlib import Path
import unittest
from unittest.mock import patch

from lab.study import schedule
from lab.study_report import build


def sample():
    rows = []
    for job in schedule():
        i = job["index"]
        control = job["arm"] == "control"
        status, reason = {
            2: ("FAIL", "wrong_diagnosis"), 4: ("INCONCLUSIVE", "runtime_error"),
            5: ("FAIL", "invalid_report"), 6: ("FAIL", "unexpected_control_report"),
        }.get(i, ("FAIL", "expected_denial") if control else ("PASS", "exact"))
        rows.append({
            **job, "status": status, "reason": reason,
            "session": f"session-{i}" if i != 4 else None,
            "duration_ms": 1500 if i != 4 else None, "expected": 2, "panels": 6,
            "reported": None if control or i in (4, 5) else 2,
            "policy_hash": "0" * 64, "policy_version": i,
            "unchanged": None if i == 4 else True, "denied": job["removed"],
            "http_status": 403 if control else None, "file": f"record {i}.json",
            "control_ok": i != 6 if control else None,
        })
    return {
        "run": "test-study", "source_run": "test-policy", "model": "gpt-oss:20b",
        "verified_sessions": 29, "rows": rows,
        "started_at": "2026-12-19T22:02:03+00:00", "ended_at": "2026-12-19T22:30:04+00:00",
    }


class Structure(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.runs = [], []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            self.links.append(attrs["href"])
        if tag == "tr" and "data-status" in attrs:
            self.runs.append(attrs)


class ReportTests(unittest.TestCase):
    bundle = Path("evidence/test-study")
    output = Path("submit-local/deney sonucu")

    def test_keep_all_trials_and_distinguish_control_failure_from_bad_diagnosis(self):
        report = sample()
        report["rows"].reverse()
        page, data = build(report, self.bundle, self.output)
        self.assertTrue(data.startswith(b"\xef\xbb\xbf"))
        rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual([int(row["Sıra"]) for row in rows], list(range(1, 31)))
        self.assertEqual(Counter(row["Durum kodu"] for row in rows),
                         {"PASS": 17, "FAIL": 12, "INCONCLUSIVE": 1})
        self.assertEqual(sum(row["Kontrol doğrulandı"] == "Evet" for row in rows), 9)
        self.assertEqual(rows[1]["Kontrol doğrulandı"], "")
        self.assertEqual(rows[5]["Kontrol doğrulandı"], "Hayır")
        self.assertEqual(rows[2]["Görev sonucu"], "Başarısız")
        self.assertEqual(rows[3]["Oturum kimliği"], "")
        self.assertEqual(rows[3]["Grafana değişmedi"], "—")
        self.assertEqual(rows[3]["Raporlanan bulgu"], "")
        self.assertEqual(rows[2]["Kanıt dosyası"], "../evidence/test-study/record 3.json")
        self.assertIn("20.12.2026 01.02.03", page)
        self.assertIn("29 farklı OpenClaw oturumu", page)
        self.assertIn("tüm denetimleri geçen senaryo sayısı <b>8 / 10</b>", page)
        self.assertIn("10 kontrol denemesinin 10 tanesinde", page)
        self.assertIn("9 doğrulanmış kontrol", page)
        self.assertEqual(page.count("Beklenen ret · 403"), 9)
        tree = Structure()
        tree.feed(page)
        self.assertIn("deney%20sonucu.csv", tree.links)
        self.assertTrue(all("://" not in link for link in tree.links))
        self.assertEqual(len(tree.runs), 30)
        for n, item in enumerate(tree.runs, 1):
            self.assertEqual(item["id"], f"run-{n}")
            self.assertEqual(item["data-status"], rows[n - 1]["Durum kodu"])
            self.assertIn("#" + item["id"], tree.links)
            self.assertIn(f"../evidence/test-study/record%20{n}.json", tree.links)

    def test_reject_duplicate_arm_or_path_outside_bundle(self):
        for field, value in [("arm", "minimum"), ("file", "../somewhere")]:
            report = sample()
            report["rows"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                build(report, self.bundle, self.output)

    def test_supplement_keeps_initial_grades_visible(self):
        report = sample()
        report["transcript_sha256"] = "a" * 64
        recovered = report["rows"][12]
        recovered["postcheck"] = {k: recovered[k] for k in (
            "status", "reason", "reported", "denied", "http_status", "control_ok")}
        recovered.update(status="INCONCLUSIVE", reason="incomplete_evidence", reported=None,
                         command_count=2)
        stop = report["rows"][14]
        stop.update(status="INCONCLUSIVE", reason="incomplete_evidence", control_ok=None,
                    supplemental=True, command_count=1)
        page, data = build(report, self.bundle, self.output)
        rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual(rows[12]["Durum kodu"], "INCONCLUSIVE")
        self.assertEqual(rows[12]["Ek denetim durum kodu"], "PASS")
        self.assertEqual(rows[12]["Ek denetim bulgu sayısı"], "2")
        self.assertEqual(rows[14]["Ek denetim durum kodu"], "INCONCLUSIVE")
        self.assertEqual(rows[14]["HTTP"], "403")
        self.assertIn("403 · 1/2 komut", page)
        self.assertIn("17 başarılı, 11 başarısız, 2 sonuçsuz", page)
        self.assertIn("Ek denetim · Başarılı", page)

    def test_escape_text_and_formula_like_cells(self):
        report = sample()
        report["rows"][0]["name"] = "=<script>unexpected()</script>"
        page, data = build(report, self.bundle, self.output)
        self.assertNotIn("<script>unexpected()", page)
        self.assertIn("&lt;script&gt;unexpected()", page)
        self.assertIn("'=<script>unexpected()", data.decode("utf-8-sig"))

    def test_diagnostics_and_links_to_available_agent_outputs(self):
        report = sample()
        report["rows"][1]["errors"] = ["Missing findings: 1"]
        report["rows"][3]["evidence_error"] = "No <trace>"
        with patch.object(Path, "is_file", lambda p: p.name == "record 2-agent.json"):
            page, data = build(report, self.bundle, self.output)
        self.assertIn("No &lt;trace&gt;", page)
        self.assertIn("Missing findings: 1", page)
        self.assertIn('../evidence/test-study/record%202-agent.json', page)
        rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual(rows[1]["Ajan çıktısı"], "../evidence/test-study/record 2-agent.json")
        self.assertEqual(rows[1]["Doğrulayıcı kaydı"], "Missing findings: 1")
        self.assertEqual(rows[3]["Doğrulayıcı kaydı"], "No <trace>")
        self.assertEqual(rows[3]["Ajan çıktısı"], "")
