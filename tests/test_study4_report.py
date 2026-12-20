"""Synthetic V4 data only. The CLI test captures writes without creating exports."""
from copy import deepcopy
import csv
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.study import schedule
from lab.study4_report import build, main, prepare


def sample():
    rows = []
    for job in schedule():
        n = job["index"]
        control = job["arm"] == "control"
        status, reason, state = {
            1: ("FAIL", "wrong_diagnosis", "verified"),
            2: ("FAIL", "wrong_diagnosis", "incomplete"),
            4: ("FAIL", "invalid_report", "invalid"),
            5: ("INCONCLUSIVE", "runtime_error", "unavailable"),
        }.get(n, ("FAIL", "expected_denial", "control") if control else ("PASS", "exact", "verified"))
        remove = {1: ["source_present", "duplicate"], 2: ["unobserved"]}.get(n, [])
        rejected = [{"reason": code, "finding": {
            "dashboard_uid": "dashboard", "panel": f"Panel <{i}>", "datasource_uid": "source",
        }} for i, code in enumerate(remove)]
        missing = [{"dashboard_uid": "dashboard", "panel": "Missing", "datasource_uid": "absent"}] if n == 2 else []
        compare = None if control or n in (4, 5) else {
            "matched": 2 - len(missing), "extra": [item["finding"] for item in rejected], "missing": missing,
        }
        rows.append({
            **job, "method": "V2" if control else "V1", "status": status, "reason": reason,
            "verification_state": state, "rejected": rejected, "verification_file": f"row {n}-verification.json",
            "agent_output": n != 5, "session": f"sid-{n}", "file": f"row {n}.json", "duration_ms": 1400,
            "policy_version": n, "policy_hash": f"{n:064x}", "unchanged": True,
            "command_count": 1 if control else 2, "observations": 2 if n != 5 else 0,
            "compressed": 0, "clock_warning": False, "panels": 4, "expected": 2,
            "reported": compare["matched"] + len(rejected) if compare else None, "comparison": compare,
            "answer_exact": status == "PASS", "control_ok": True if control else None,
            "http_status": 403 if control else None, "denied": job["removed"], "incomplete_answer": control,
            "evidence_error": "No <agent>" if n == 5 else "",
        })
    raw = {
        "run": "study-v4", "started_at": "2026-12-20T02:10:23+00:00",
        "ended_at": "2026-12-20T02:45:12+00:00", "model": "gpt-oss:20b",
        "verified_sessions": 30, "launches": 30, "rows": rows, "verified_controls": 10,
        "observed_denials": 10, "agent_outputs": 29,
        "task_counts": {
            "wide": {"PASS": 8, "FAIL": 1, "INCONCLUSIVE": 1},
            "minimum": {"PASS": 8, "FAIL": 2, "INCONCLUSIVE": 0},
            "control": {"PASS": 0, "FAIL": 10, "INCONCLUSIVE": 0},
        },
    }
    verified = deepcopy(raw)
    for r in verified["rows"][:2]:
        r["reported"] -= len(r["rejected"])
        r["comparison"]["extra"] = []
    verified["rows"][0].update(status="PASS", reason="exact", answer_exact=True)
    verified["task_counts"]["wide"].update(PASS=9, FAIL=0)
    return {"run": raw["run"], "raw": raw, "verified": verified}


class Study4ReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-30-V4.json")
    output = Path("submit-local/ClawTrim-30-V4")

    def test_comparison_keeps_controls_and_missing_findings(self):
        page, _ = build(sample(), self.source, self.output)
        self.assertIn("16<span> / 20 başarılı teşhis", page)
        self.assertIn("17<span> / 20 başarılı teşhis", page)
        self.assertIn("13 başarısız", page)
        self.assertIn("12 başarısız", page)
        self.assertIn("2 rapordan <b>3 bulgu", page)
        self.assertIn("Eksik bulgu kalan rapor sayısı <b>1", page)
        self.assertIn("10/10</b> kontrolde eşleşti", page)
        self.assertIn("Panel &lt;0&gt;", page)
        self.assertNotIn("Panel <0>", page)
        self.assertIn("No &lt;agent&gt;", page)

    def test_full_data_and_exports_have_the_same_identities(self):
        data = sample()
        data["verified"]["rows"].reverse()
        original = deepcopy(data)
        page, files = build(data, self.source, self.output)
        self.assertEqual(data, original)
        self.assertEqual(set(files), {"raw.csv", "verified.csv", "raw.json", "verified.json"})
        for name in files:
            self.assertIn(f'href="ClawTrim-30-V4-{name}"', page)
        for stage in ("raw", "verified"):
            self.assertEqual(json.loads(files[stage + ".json"]), data[stage])
            content = files[stage + ".csv"]
            self.assertTrue(content.startswith(b"\xef\xbb\xbf"))
            rows = list(csv.DictReader(StringIO(content.decode("utf-8-sig")), delimiter=";"))
            self.assertEqual([r["Oturum kimliği"] for r in rows], [f"sid-{i}" for i in range(1, 31)])
            self.assertEqual(rows[0]["Durum kodu"], "FAIL" if stage == "raw" else "PASS")
            self.assertEqual(rows[0]["Fazladan bulgu (FP)"], "2" if stage == "raw" else "0")
            self.assertEqual(rows[0]["Yinelenen bulgu"], "1")
            self.assertEqual(rows[1]["Eksik bulgu (FN)"], "1")
            self.assertEqual(rows[1]["Doğrulama kodu"], "incomplete")
            self.assertEqual(rows[2]["Durum kodu"], "FAIL")
            self.assertEqual(rows[2]["Kontrol doğrulandı"], "Evet")
            self.assertEqual(rows[3]["Doğru bulgu (TP)"], "")
            self.assertEqual(rows[4]["Durum kodu"], "INCONCLUSIVE")
            self.assertEqual(rows[4]["Ajan çıktısı"], "")
            self.assertEqual(rows[4]["Doğrulama dosyası"], "../evidence/study-v4/row 5-verification.json")

    def test_filters_and_all_available_evidence(self):
        page, _ = build(sample(), self.source, self.output)
        self.assertEqual(page.count('<tr id="run-'), 30)
        self.assertIn('data-raw="FAIL" data-verified="PASS" data-state="verified"', page)
        self.assertIn('data-raw="FAIL" data-verified="FAIL" data-state="incomplete"', page)
        self.assertNotIn("://", page)
        for key in ("scenario", "arm", "raw", "verified", "state"):
            self.assertIn(f'<select id="{key}"', page)
        for n in range(1, 31):
            self.assertIn(f'href="#run-{n}"', page)
            stem = f'../evidence/study-v4/row%20{n}'
            self.assertIn(f'href="{stem}.json"', page)
            self.assertIn(f'href="{stem}-verification.json"', page)
            self.assertEqual(f'href="{stem}-agent.json"' in page, n != 5)

    def test_reject_mismatched_evidence_added_claims_and_control_changes(self):
        for i, key, value in ((0, "session", "unrelated"), (0, "reported", 5),
                              (0, "verification_file", "another.json"), (2, "removed", "different"),
                              (2, "incomplete_answer", False), (0, "agent_output", False),
                              (2, "filtered_report", {"findings": []})):
            data = sample()
            data["verified"]["rows"][i][key] = value
            with self.subTest(i=i, key=key), self.assertRaises(ValueError):
                prepare(data)
        data = sample()
        for stage in ("raw", "verified"):
            data[stage]["rows"][0]["verification_file"] = "../escape.json"
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)

    def test_inline_reports_keep_untrusted_text_literal_and_controls_empty(self):
        data = sample()
        data["raw"]["ledger_sha256"] = "0" * 64
        data["raw"]["rows"][0]["raw_text"] = "</pre><script>not_code()</script>"
        data["verified"]["rows"][0]["filtered_report"] = {"findings": [{"panel": "<tag>"}]}
        page, files = build(data, self.source, self.output)
        self.assertNotIn("<script>not_code()", page)
        self.assertIn("&lt;script&gt;not_code()", page)
        self.assertIn("&lt;tag&gt;", page)
        self.assertIn('href="../evidence/study-v4-sessions.json"', page)
        self.assertEqual(page.count("Doğrulayıcı teşhis üretmedi."), 10)
        self.assertEqual(page.count("<summary>Filtrelenmiş rapor</summary>"), 1)
        self.assertEqual(json.loads(files["raw.json"]), data["raw"])

    def test_cli_writes_five_local_files(self):
        argv = ["study4_report", str(self.source), "--output", str(self.output)]
        with (patch.object(sys, "argv", argv),
              patch.object(Path, "read_text", return_value=json.dumps(sample())),
              patch.object(Path, "mkdir"), patch.object(Path, "write_bytes", autospec=True) as binary,
              patch.object(Path, "write_text", autospec=True) as text):
            main()
        self.assertEqual(text.call_count, 1)
        self.assertEqual(text.call_args.args[0], self.output.with_suffix(".html"))
        self.assertEqual(binary.call_count, 4)
        self.assertEqual({call.args[0] for call in binary.call_args_list}, {
            Path(f"{self.output}-{stage}.{ext}") for stage in ("raw", "verified") for ext in ("csv", "json")
        })
