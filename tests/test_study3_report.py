"""V3 report checks with synthetic rows and mock writes only."""
import csv
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.study import schedule
from lab.study3_report import build, prepare, main


def sample():
    rows = []
    for job in schedule():
        n, control = job["index"], job["arm"] == "control"
        status, reason = {
            1: ("FAIL", "wrong_diagnosis"),
            2: ("INCONCLUSIVE", "incomplete_evidence"),
            3: ("FAIL", "unexpected_control_report"),
            4: ("FAIL", "invalid_report"),
            6: ("INCONCLUSIVE", "incomplete_evidence"),
        }.get(n, ("FAIL", "expected_denial") if control else ("PASS", "exact"))
        item = {"dashboard_uid": "board", "panel": f"panel-{n}", "datasource_uid": "source"}
        extra = [item] if n in (1, 2) else []
        compare = None if control or n == 4 else {"matched": 2, "extra": extra, "missing": []}
        rows.append({
            **job, "method": "V2" if control else "V1", "status": status, "reason": reason,
            "session": f"sid-{n}", "file": f"row {n}.json", "duration_ms": 1250,
            "policy_version": n, "policy_hash": f"{n:064x}", "unchanged": True,
            "command_count": 1 if control else 2, "observations": 1 if n == 6 else 2,
            "compressed": 3 if n == 5 else 0, "clock_warning": n in (2, 5),
            "panels": 4, "expected": 2, "reported": 2 + len(extra) if compare else None,
            "comparison": compare, "answer_exact": status == "PASS",
            "control_ok": True if control and n not in (3, 6) else False if n == 3 else None,
            "http_status": 403 if control else None, "denied": job["removed"],
            "incomplete_answer": control and n != 3, "evidence_error": "No <trace>" if n == 2 else "",
        })
    return {
        "run": "study-v3", "started_at": "2026-12-20T02:10:23+00:00",
        "ended_at": "2026-12-20T02:45:12+00:00", "model": "gpt-oss:20b",
        "verified_sessions": 30, "launches": 30, "rows": rows, "verified_controls": 8,
        "observed_denials": 10,
        "task_counts": {
            "wide": {"PASS": 9, "FAIL": 1, "INCONCLUSIVE": 0},
            "minimum": {"PASS": 8, "FAIL": 1, "INCONCLUSIVE": 1},
            "control": {"PASS": 0, "FAIL": 9, "INCONCLUSIVE": 1},
        },
    }


class Study3ReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-30-V3.json")
    output = Path("submit-local/ClawTrim-30-V3")

    def test_validated_diagnoses_and_verified_controls_are_distinct(self):
        page, _ = build(sample(), self.source, self.output)
        self.assertIn("30 görev · 17 başarılı · 11 başarısız · 2 sonuçsuz", page)
        self.assertIn("8 doğrulanmış kontrol", page)
        self.assertIn("1 hatalı teşhis ve 1 geçersiz rapor", page)
        self.assertIn("Beklenmeyen kontrol yanıtı sayısı 1", page)
        self.assertIn("kararı <b>10/10</b> kez eşleşti", page)
        self.assertIn("6 izin</th><td>10/10</td><td>20</td><td>1</td><td>0</td>", page)
        self.assertIn("3 izin</th><td>8/10</td><td>16</td><td>0</td><td>0</td>", page)
        self.assertIn("panel-1", page)
        self.assertNotIn("panel-2", page)
        self.assertIn("No &lt;trace&gt;", page)
        self.assertIn("2/2 komut · 2/2 gözlem", page)
        self.assertIn("1/1 komut · 1/2 gözlem", page)

    def test_filter_options_and_each_local_source(self):
        data = sample()
        data["rows"].reverse()
        page, _ = build(data, self.source, self.output)
        self.assertIn('href="ClawTrim-30-V3.csv"', page)
        self.assertIn('href="ClawTrim-30-V3.json"', page)
        self.assertEqual(page.count('<tr id="run-'), 30)
        self.assertNotIn("://", page)
        for key in ("scenario", "arm", "method", "status", "reason"):
            self.assertIn(f'<select id="{key}"', page)
        for r in data["rows"]:
            n = r["index"]
            self.assertIn(f'href="#run-{n}"', page)
            self.assertIn(f'<option value="{r["reason"]}">', page)
            self.assertIn(f'data-method="{r["method"]}"', page)
            self.assertIn(f'data-reason="{r["reason"]}"', page)
            self.assertIn(f'href="../evidence/study-v3/row%20{n}.json"', page)
            self.assertIn(f'href="../evidence/study-v3/row%20{n}-agent.json"', page)

    def test_csv_preserves_unverified_and_malformed_without_inventing_findings(self):
        _, raw = build(sample(), self.source, self.output)
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        rows = list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual([int(r["Sıra"]) for r in rows], list(range(1, 31)))
        self.assertEqual(rows[0]["Yöntem"], "V1")
        self.assertEqual(rows[0]["Fazladan bulgu (FP)"], "1")
        self.assertEqual(rows[1]["Durum kodu"], "INCONCLUSIVE")
        self.assertEqual(rows[2]["Kontrol doğrulandı"], "Hayır")
        self.assertEqual(rows[4]["Saat uyarısı"], "Evet")
        self.assertEqual(rows[4]["Sıkıştırılmış olay"], "3")
        self.assertEqual(rows[4]["Fazladan bulgu (FP)"], "0")
        self.assertEqual(rows[5]["HTTP"], "403")
        self.assertEqual(rows[5]["Durum kodu"], "INCONCLUSIVE")
        self.assertEqual(rows[8]["Yöntem"], "V2")
        self.assertEqual(rows[8]["Durum kodu"], "FAIL")
        self.assertEqual(rows[8]["Kontrol doğrulandı"], "Evet")
        for i in (1, 2, 3, 5, 8):
            self.assertEqual(rows[i]["Bulgu hesabına dahil"], "Hayır")
            self.assertEqual(rows[i]["Doğru bulgu (TP)"], "")
            self.assertEqual(rows[i]["Fazladan bulgu (FP)"], "")
            self.assertEqual(rows[i]["Eksik bulgu (FN)"], "")

    def test_failed_launch_is_linked_without_an_extra_session(self):
        data = sample()
        data["launches"] = 31
        data["pre_session_failures"] = [{
            "index": 3, "scenario": "S01", "method": "V2", "arm": "control",
            "reason": "No <session>", "file": "first-launch.json",
        }]
        page, raw = build(data, self.source, self.output)
        self.assertIn("31 başlatma · 30 farklı OpenClaw oturumu", page)
        self.assertIn('href="../evidence/study-v3/first-launch.json"', page)
        self.assertNotIn("first-launch-agent.json", page)
        self.assertIn("No &lt;session&gt;", page)
        self.assertEqual(len(raw.splitlines()), 31)

    def test_absent_sessions_do_not_create_counts_or_agent_links(self):
        data = sample()
        data.update(verified_sessions=0, observed_denials=0, verified_controls=0)
        for row in data["rows"]:
            row.update(status="INCONCLUSIVE", reason="runtime_error", control_ok=None, denied=None,
                       http_status=None, session=None, duration_ms=None, observations=0, command_count=0)
        for arm in data["task_counts"]:
            data["task_counts"][arm] = {"INCONCLUSIVE": 10}
        page, raw = build(data, self.source, self.output)
        self.assertIn("0 farklı OpenClaw oturumu", page)
        self.assertIn("0 başarılı · 0 başarısız · 30 sonuçsuz", page)
        self.assertEqual(page.count("<td>0/10</td><td>—</td><td>—</td><td>—</td>"), 2)
        self.assertNotIn("-agent.json", page)
        self.assertNotIn(b"-agent.json", raw)

    def test_reject_wrong_method_invalid_controls_or_duplicate_slots(self):
        for i, key, value in ((0, "method", "V2"), (2, "method", "V1"),
                              (8, "observations", 1), (8, "reason", "wrong_diagnosis"),
                              (0, "index", 2), (4, "answer_exact", False)):
            data = sample()
            data["rows"][i][key] = value
            with self.subTest(i=i, field=key), self.assertRaises(ValueError):
                prepare(data)

    def test_cli_emits_only_html_and_csv_with_safe_text(self):
        data = sample()
        data["rows"][0]["name"] = "=<script>bad()</script>"
        argv = ["study3_report", str(self.source), "--output", str(self.output)]
        with (patch.object(sys, "argv", argv),
              patch.object(Path, "read_text", return_value=json.dumps(data)),
              patch.object(Path, "mkdir"), patch.object(Path, "write_bytes", autospec=True) as binary,
              patch.object(Path, "write_text", autospec=True) as text):
            main()
        self.assertEqual(text.call_count, 1)
        self.assertEqual(binary.call_count, 1)
        self.assertEqual(text.call_args.args[0], self.output.with_suffix(".html"))
        self.assertIn("&lt;script&gt;bad()", text.call_args.args[1])
        self.assertEqual(binary.call_args.args[0], self.output.with_suffix(".csv"))
        self.assertIn(b"'=<script>bad()", binary.call_args.args[1])
