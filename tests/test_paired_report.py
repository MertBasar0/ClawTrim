"""Check paired reports offline, including unverified answers with plausible findings."""
import csv
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.paired_report import SCENARIOS, build, group_rows, main, totals


def sample():
    rows = []
    for case in SCENARIOS:
        for arm in ("wide", "minimum"):
            for method in ("V1", "V2"):
                n = len(rows) + 1
                status, reason = {
                    1: ("FAIL", "wrong_diagnosis"),
                    3: ("FAIL", "invalid_report"),
                    4: ("FAIL", "wrong_diagnosis"),
                    5: ("INCONCLUSIVE", "incomplete_evidence"),
                    8: ("INCONCLUSIVE", "incomplete_evidence"),
                }.get(n, ("PASS", "exact"))
                item = {"dashboard_uid": "dash", "panel": f"panel-{n}", "datasource_uid": "src"}
                comp = {"matched": 1 if n == 4 else 2, "extra": [item] * {1: 1, 4: 2, 5: 4}.get(n, 0),
                        "missing": [item] if n == 4 else []}
                rows.append({
                    "index": n, "method": method, "arm": arm, "name": "API / Web", "scenario": case,
                    "status": status, "reason": reason, "file": f"ab {n}.json", "session": f"sid-{n}",
                    "policy_version": n, "policy_hash": f"{n:064x}", "duration_ms": 1500,
                    "panels": 6, "expected": 2, "comparison": comp if n != 3 else None,
                    "reported": comp["matched"] + len(comp["extra"]) if n != 3 else None,
                    "answer_exact": status == "PASS" or n == 8, "unchanged": True,
                    "command_count": 2 if method == "V1" else 1, "observations": 2,
                    "clock_warning": n in (5, 7), "compressed": 3 if n == 4 else 0,
                    "evidence_error": "No <trace>" if status == "INCONCLUSIVE" else "",
                })
    rows[-1]["evidence_run"] = "second-launch"
    return {
        "run": "ab", "model": "gpt-oss:20b", "verified_sessions": 24,
        "started_at": "2026-12-20T02:01:02+00:00", "ended_at": "2026-12-20T03:04:05+00:00",
        "rows": rows,
    }


class PairedReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-AB.json")
    output = Path("submit-local/ClawTrim-AB")

    def test_task_counts_and_finding_denominators(self):
        rows, pairs = group_rows(sample())
        self.assertEqual(len(pairs), 12)
        self.assertEqual(totals([r for r in rows if r["method"] == "V1"]),
                         dict(PASS=9, FAIL=2, INCONCLUSIVE=1, scored=10, tp=20, fp=1, fn=0))
        self.assertEqual(totals([r for r in rows if r["method"] == "V2"]),
                         dict(PASS=10, FAIL=1, INCONCLUSIVE=1, scored=11, tp=21, fp=2, fn=1))

    def test_pair_links_filters_and_secondary_evidence(self):
        data = sample()
        data["rows"].reverse()
        page, _ = build(data, self.source, self.output)
        self.assertIn("İki yöntem de başarılı</dt><dd>8", page)
        self.assertIn("Eksik karşılaştırma</dt><dd>2", page)
        self.assertIn('V1 · Toplam</th><td class="PASS">9/12', page)
        self.assertIn('V2 · Toplam</th><td class="PASS">10/12', page)
        self.assertIn("V1 · 3 izin", page)
        self.assertIn("V2 · 6 izin", page)
        self.assertIn("No &lt;trace&gt;", page)
        self.assertNotIn("panel-5", page)
        self.assertEqual(page.count('<tr id="run-'), 24)
        for key in ("method", "scenario", "arm", "status"):
            self.assertIn(f'<select id="{key}"', page)
        self.assertNotIn("://", page)
        for r in data["rows"]:
            n = r["index"]
            self.assertIn(f'href="#run-{n}"', page)
            self.assertIn(f'id="run-{n}" data-method="{r["method"]}"', page)
            stem = f'../evidence/{r.get("evidence_run", "ab")}/ab%20{n}'
            self.assertIn(f'href="{stem}.json"', page)
            self.assertIn(f'href="{stem}-agent.json"', page)

    def test_csv_excludes_unverified_and_unreadable_comparisons_only(self):
        _, raw = build(sample(), self.source, self.output)
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        rows = list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual([int(r["Sıra"]) for r in rows], list(range(1, 25)))
        self.assertEqual(rows[0]["Fazladan bulgu (FP)"], "1")
        self.assertEqual(rows[1]["Eksik bulgu (FN)"], "0")
        self.assertEqual(rows[2]["Görev sonucu"], "Başarısız")
        self.assertEqual(rows[3]["Fazladan bulgu (FP)"], "2")
        self.assertEqual(rows[3]["Eksik bulgu (FN)"], "1")
        self.assertEqual(rows[3]["Sıkıştırılmış olay"], "3")
        self.assertEqual(rows[4]["Saat uyarısı"], "Evet")
        for idx in (2, 4, 7):
            self.assertEqual(rows[idx]["Bulgu hesabına dahil"], "Hayır")
            self.assertEqual(rows[idx]["Doğru bulgu (TP)"], "")
            self.assertEqual(rows[idx]["Fazladan bulgu (FP)"], "")
            self.assertEqual(rows[idx]["Eksik bulgu (FN)"], "")
        self.assertEqual(rows[7]["Durum kodu"], "INCONCLUSIVE")
        self.assertEqual(rows[7]["Doğrulanmış tam eşleşme"], "—")
        self.assertEqual(rows[23]["Ajan çıktısı"], "../evidence/second-launch/ab 24-agent.json")

    def test_reject_malformed_groups_and_paths(self):
        for key, value in [("index", 2), ("method", "V2"), ("arm", "control"), ("expected", 6),
                           ("scenario", "S02"), ("file", "../no.json"), ("evidence_run", "../outside")]:
            data = sample()
            data["rows"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                build(data, self.source, self.output)

    def test_pre_session_failures_remain_separate_from_the_24_trials(self):
        data = sample()
        data["launches"] = 25
        data["pre_session_failures"] = [{
            "index": 24, "method": "V2", "arm": "minimum", "scenario": "S10",
            "file": "initial-attempt.json", "reason": "No <session>",
        }]
        page, raw = build(data, self.source, self.output)
        self.assertIn("25 başlatma · 24 oturum", page)
        self.assertIn('href="../evidence/ab/initial-attempt.json"', page)
        self.assertIn("No &lt;session&gt;", page)
        self.assertNotIn("initial-attempt-agent.json", page)
        self.assertIn('href="../evidence/second-launch/ab%2024-agent.json"', page)
        self.assertEqual(page.count('<tr id="run-'), 24)
        self.assertEqual(len(raw.splitlines()), 25)

    def test_cli_escapes_input_and_emits_only_csv_and_html(self):
        data = sample()
        data["rows"][0]["name"] = data["rows"][1]["name"] = "=<script>bad()</script>"
        argv = ["paired_report", str(self.source), "--output", str(self.output)]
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
