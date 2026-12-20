"""Synthetic V2 audit rows. The renderer tests make no network, model or lab calls."""
import csv
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.study import schedule
from lab.study2_report import build, main


def sample():
    rows = []
    for job in schedule():
        n = job["index"]
        control = job["arm"] == "control"
        status, reason = {
            1: ("FAIL", "wrong_diagnosis"),
            2: ("INCONCLUSIVE", "incomplete_evidence"),
            3: ("INCONCLUSIVE", "incomplete_evidence"),
            4: ("INCONCLUSIVE", "runtime_error"),
        }.get(n, ("FAIL", "expected_denial") if control else ("PASS", "exact"))
        rows.append({
            **job, "status": status, "reason": reason, "session": f"sid-{n}" if n != 4 else None,
            "policy_version": n, "policy_hash": f"{n:064x}", "duration_ms": 500 if n != 4 else None,
            "panels": 4, "expected": 2, "reported": None if control or n == 4 else 2,
            "file": f"case-{n}.json", "unchanged": True, "denied": job["removed"],
            "http_status": 403 if control else None, "control_ok": True if control and n != 3 else None,
            "answer_exact": not control and n not in (1, 4), "incomplete_answer": control,
            "command_count": int(n != 4), "observations": {3: 1, 4: 0}.get(n, 2),
            "errors": ["Missing findings: 1"] if n == 1 else [], "clock_warning": n in (2, 5),
            "compressed": 2 if n == 6 else 0,
        })
    rows[1]["evidence_error"] = "Decision outside session"
    return {
        "run": "test-study-v2", "source_run": "reference", "model": "gpt-oss:20b",
        "started_at": "2026-12-20T03:12:00+00:00", "ended_at": "2026-12-20T03:27:00+00:00",
        "rows": rows, "verified_sessions": 29, "verified_controls": 9, "observed_denials": 10,
        "task_counts": {
            "wide": {"PASS": 9, "FAIL": 1, "INCONCLUSIVE": 0},
            "minimum": {"PASS": 8, "FAIL": 0, "INCONCLUSIVE": 2},
            "control": {"PASS": 0, "FAIL": 9, "INCONCLUSIVE": 1},
        },
    }


class Study2ReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-30-V2.json")
    output = Path("submit-local/ClawTrim-30-V2")

    def test_all_sessions_linked_and_both_v1_assessments_kept(self):
        data = sample()
        data["rows"].reverse()
        page, _ = build(data, self.source, self.output)
        self.assertIn("18 tam eşleşen yanıt", page)
        self.assertIn("17 doğrulanmış başarı", page)
        self.assertIn("29 farklı OpenClaw oturumu", page)
        self.assertIn("Tek komut ve iki gözlem kaydı · 28/30", page)
        self.assertIn("Saat uyarısı · 2", page)
        self.assertIn("V1 · İlk denetim</b><span>15</span><span>3</span><span>12</span>", page)
        self.assertIn("V1 · Ek denetim</b><span>19</span><span>4</span><span>7</span>", page)
        self.assertIn("V2 · Yeni oturumlar</b><span>17</span><span>10</span><span>3</span>", page)
        self.assertIn('href="ClawTrim-30-V2.csv"', page)
        self.assertIn('href="ClawTrim-30-V2.json"', page)
        for key in ("arm", "status", "scenario"):
            self.assertIn(f'<select id="{key}"', page)
        self.assertEqual(page.count('<tr id="run-'), 30)
        for n in range(1, 31):
            self.assertIn(f'href="#run-{n}"', page)
            stem = f'../evidence/test-study-v2/case-{n}'
            self.assertIn(f'href="{stem}.json"', page)
            self.assertEqual(f'href="{stem}-agent.json"' in page, n != 4)
        self.assertNotIn("://", page)

    def test_csv_keeps_diagnostics_separate_from_audited_status(self):
        _, raw = build(sample(), self.source, self.output)
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        records = list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual([int(r["Sıra"]) for r in records], list(range(1, 31)))
        self.assertEqual(records[0]["Doğrulayıcı kaydı"], "Missing findings: 1")
        self.assertEqual(records[1]["Doğrulayıcı kaydı"], "Decision outside session")
        self.assertEqual(records[1]["Saat uyarısı"], "Evet")
        self.assertEqual(records[4]["Saat uyarısı"], "Evet")
        self.assertEqual(records[1]["Teşhis tam eşleşti"], "Evet")
        self.assertEqual(records[1]["Durum kodu"], "INCONCLUSIVE")
        self.assertEqual(records[4]["Durum kodu"], "PASS")
        self.assertEqual(records[2]["HTTP"], "403")
        self.assertEqual(records[2]["Gözlem sayısı"], "1")
        self.assertEqual(records[2]["Durum kodu"], "INCONCLUSIVE")
        self.assertEqual(records[3]["Ajan çıktısı"], "")
        self.assertEqual(records[3]["Çalışan komut"], "0")
        self.assertEqual(records[5]["Sıkıştırılmış olay"], "2")
        self.assertEqual(records[5]["Kontrol doğrulandı"], "Evet")
        self.assertEqual(records[5]["Durum kodu"], "FAIL")

    def test_reject_wrong_totals_or_labels_and_unsafe_paths(self):
        for field, bad in [("arm", "minimum"), ("index", 2), ("file", "../unsafe.json"),
                           ("control_ok", True), ("status", "PASS")]:
            data = sample()
            data["rows"][0][field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                build(data, self.source, self.output)
        data = sample()
        data["rows"][2]["control_ok"] = True
        data["verified_controls"] = 10
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)

    def test_cli_renders_only_html_and_csv_from_input(self):
        data = sample()
        data["rows"][0]["name"] = "=<script>unexpected()</script>"
        argv = ["study2_report", str(self.source), "--output", str(self.output)]
        with (patch.object(sys, "argv", argv),
              patch.object(Path, "read_text", return_value=json.dumps(data)),
              patch.object(Path, "mkdir"), patch.object(Path, "write_bytes", autospec=True) as binary,
              patch.object(Path, "write_text", autospec=True) as text):
            main()
        self.assertEqual(text.call_count, 1)
        self.assertEqual(binary.call_count, 1)
        self.assertEqual(text.call_args.args[0], self.output.with_suffix(".html"))
        self.assertIn("&lt;script&gt;unexpected()", text.call_args.args[1])
        self.assertEqual(binary.call_args.args[0], self.output.with_suffix(".csv"))
        self.assertIn(b"'=<script>unexpected()", binary.call_args.args[1])

    def test_original_attempt_evidence_and_extra_session_stay_distinct(self):
        data = sample()
        data.update(launches=31, pre_session_failures=[data["rows"][5].copy()])
        data["rows"][5].update(evidence_run="separate-run", launch_index=31)
        page, raw = build(data, self.source, self.output)
        self.assertIn("ClawTrim-30-V2-ilk-plan.html", page)
        self.assertIn("../evidence/test-study-v2/case-6.json", page)
        self.assertIn("../evidence/separate-run/case-6-agent.json", page)
        row = list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))[5]
        self.assertEqual((row["Başlatma sırası"], row["Deney kaydı"]), ("31", "separate-run"))
        data["rows"][5]["evidence_run"] = "../unsafe"
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)
