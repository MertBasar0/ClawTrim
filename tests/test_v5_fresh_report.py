"""Synthetic G-series reports. Neither generate trials nor touch live evidence."""
from base64 import b64encode
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

from lab.v5_fresh_report import VIEWS, build, main

if __package__:
    from .test_v5_report import records, sample as synthetic
else:
    from test_v5_report import records, sample as synthetic


def sample():
    data = synthetic()
    data.update(run="new-study", seed=7, temperature=0.3)
    for stage in VIEWS:
        summary = data[stage]
        summary.update(run=data["run"], view=stage)
        if stage != "review":
            summary.update(seed=7, temperature=0.3)
        for row in summary["rows"]:
            row["scenario"] = f'G{(row["index"] + 2) // 3:02}'
            row["name"] = f'{row["scenario"]} <pair>'
            row["session"] = f'fresh-{row["index"]}'
    return data


class FreshTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-V5-Fresh.json")
    output = source.with_suffix("")

    def render(self, data):
        return build(data, self.source, self.output)

    def test_triggered_review_scored_separately_from_union_and_controls(self):
        page, files = self.render(sample())
        self.assertIn("16<span> / 20 tam eşleşme", page)
        self.assertIn("0<span> / 1 tam eşleşme", page)
        self.assertIn("18<span> / 20 tam eşleşme", page)
        self.assertIn("10 kontrol ve 19 teşhis için ikinci yanıt istenmedi", page)
        self.assertIn("1 yeni bulgu", page)
        self.assertIn("1 ek teşhis", page)
        self.assertIn("New &lt;panel&gt;", page)
        self.assertIn("G10 &lt;pair&gt;", page)
        self.assertNotIn("<script>injected()", page)
        second = records(files, "review")
        self.assertEqual(second[1]["Durum kodu"], "FAIL")
        self.assertTrue(second[1]["Yanıt içeriği"].startswith("'="))
        self.assertEqual(second[1]["Fazladan bulgu (FP)"], "1")
        self.assertEqual(second[1]["Nihai V5"], "PASS")
        self.assertEqual(second[1]["Nihai rapora eklenen bulgu"], "1")
        self.assertEqual(second[2]["Durum kodu"], "SKIPPED")
        self.assertEqual(second[2]["Doğru bulgu (TP)"], "")
        self.assertEqual(records(files, "final")[2]["Kontrol doğrulandı"], "Evet")
        self.assertEqual(records(files, "final")[2]["Durum kodu"], "FAIL")

    def test_no_review_has_no_implied_success_rate(self):
        data = sample()
        data["review"]["rows"][1].update(triggered=False, status="SKIPPED", reason="not_eligible",
                                         raw_text=None, comparison=None, model_requests=0)
        data["final"]["rows"][1].update(data["verified"]["rows"][1])
        data["final"]["task_counts"] = data["verified"]["task_counts"]
        page, files = self.render(data)
        self.assertNotIn("/ 0 tam eşleşme", page)
        self.assertIn("Bu seride ikinci yanıt istenmedi", page)
        self.assertEqual(page.count('data-review="SKIPPED"'), 30)
        self.assertEqual({r["Durum kodu"] for r in records(files, "review")}, {"SKIPPED"})

    def test_unconfirmed_review_remains_in_denominator(self):
        data = sample()
        data["review"]["rows"][1].update(status="INCONCLUSIVE", reason="incomplete_evidence",
                                         model_requests=0, raw_text=None)
        data["final"]["rows"][1].update(status="INCONCLUSIVE", reason="incomplete_evidence",
                                        verification_state="unavailable", filtered_report=None,
                                        comparison=None, answer_exact=False)
        data["final"]["task_counts"]["minimum"].update(PASS=8, INCONCLUSIVE=1)
        page, files = self.render(data)
        self.assertIn("0<span> / 1 tam eşleşme", page)
        self.assertIn("0 yeni bulgu", page)
        self.assertIn("0 ek teşhis", page)
        self.assertIn('data-review="INCONCLUSIVE"', page)
        self.assertIn("ikinci yanıt doğrulanamadı", page)
        self.assertIn("Nihai bulgu sayıları yalnızca puanlanabilen raporları kapsıyor", page)
        self.assertEqual(records(files, "review")[1]["Eksik bulgu (FN)"], "")
        self.assertEqual(records(files, "final")[1]["Nihai rapora eklenen bulgu"], "")

    def test_csv_sorted_and_json_matches_full_stage_without_mutation(self):
        data = sample()
        for view in VIEWS:
            data[view]["rows"].reverse()
        original = deepcopy(data)
        _, files = self.render(data)
        self.assertEqual(original, data)
        self.assertEqual(len(files), 6)
        for view in ("raw", "review", "final"):
            self.assertEqual(json.loads(files[view + ".json"]), data[view])
            self.assertTrue(files[view + ".csv"].startswith(b"\xef\xbb\xbf"))
            rows = records(files, view)
            self.assertEqual([int(r["Sıra"]) for r in rows], list(range(1, 31)))
            self.assertEqual([r["Senaryo"] for r in rows], [f"G{n//3+1:02}" for n in range(30)])
            self.assertEqual(len({r["Oturum kimliği"] for r in rows}), 30)
            self.assertEqual({r["Seed"] for r in rows}, {"7"})
            self.assertEqual({r["Sıcaklık"] for r in rows}, {"0,3"})
            self.assertEqual(rows[4]["Ajan çıktısı"], "")
            self.assertEqual(rows[0]["Tekrar kaydı"], "../evidence/new-study/trial 1-review.json")

    def test_local_navigation_filters_and_separate_launch_gaps(self):
        data = sample()
        raw = data["raw"]
        raw.update(launches=31, pre_session_failures=[dict(raw["rows"][0], reason="runtime_error", file="gap.json")])
        page, files = self.render(data)
        root = "../evidence/new-study"
        self.assertIn("31 başlatma · 30 oturum", page)
        self.assertIn('href="ClawTrim-V5-Fresh-freeze.json"', page)
        self.assertIn(f'href="{root}/gap.json"', page)
        self.assertIn(f'href="{root}-sessions.json"', page)
        self.assertIn(f'href="{root}/plan.json"', page)
        self.assertIn("Önceki 324 oturum", page)
        self.assertNotIn("H01", page)
        self.assertNotIn("://", page)
        script, = re.findall(r"<script>(.*?)</script>", page, flags=re.S)
        digest = b64encode(sha256(script.encode()).digest()).decode("ascii")
        self.assertIn(f"script-src 'sha256-{digest}'", page)
        ids = Counter(re.findall(r'\bid="([^"]+)"', page))
        self.assertTrue(all(n == 1 for n in ids.values()))
        self.assertFalse(set(re.findall(r'href="#([^"]+)"', page)) - ids.keys())
        self.assertEqual(page.count('<tr id="run-'), 30)
        for key in ("scenario", "arm", "raw", "verified", "review", "final"):
            self.assertIn(f'<select id="{key}"', page)
        for name in files:
            self.assertIn(f'href="ClawTrim-V5-Fresh-{name}"', page)
        for i in range(1, 11):
            self.assertIn(f'<option value="G{i:02}">', page)
            self.assertIn(f'href="{root}/G{i:02}-before.json"', page)
        for n in range(1, 31):
            self.assertIn(f'href="#run-{n}"', page)
            for stem in (f"trial%20{n}-review", f"trial%20{n}-final", f"row%20{n}",
                         f"row%20{n}-verification", f"test%20{n}-sampling"):
                self.assertIn(f'href="{root}/{stem}.json"', page)
            self.assertEqual(f'href="{root}/row%20{n}-agent.json"' in page, n != 5)

    def test_reject_changed_evidence_and_unsafe_links(self):
        for stage, index, key, value in (
                ("raw", 0, "sampling_verified", False), ("verified", 1, "seed", 2026),
                ("review", 1, "triggered", False), ("review", 1, "model_requests", 2),
                ("final", 1, "session", "elsewhere"), ("final", 4, "final_file", "../other.json"),
                ("raw", 2, "denied", None), ("final", 1, "delivery_run", "old"),
                ("raw", 0, "evidence_run", "old"), ("review", 2, "scenario", "H01"),
                ("verified", 0, "file", "other.json"), ("raw", 0, "temperature", 0)):
            data = sample()
            data[stage]["rows"][index][key] = value
            with self.subTest(stage=stage, key=key), self.assertRaises(ValueError):
                self.render(data)

    def test_reject_duplicate_sessions_incomplete_rows_or_changed_totals(self):
        for view in VIEWS:
            data = sample()
            data[view]["rows"].pop()
            with self.assertRaises(ValueError):
                self.render(data)
        data = sample()
        for view in VIEWS:
            data[view]["rows"][0]["session"] = "fresh-2"
        with self.assertRaises(ValueError):
            self.render(data)
        data = sample()
        data["review"]["triggered"] = 2
        with self.assertRaises(ValueError):
            self.render(data)
        data = sample()
        data["final"]["task_counts"]["minimum"]["PASS"] = 10
        with self.assertRaises(ValueError):
            self.render(data)

    def test_cli_writes_only_three_stage_pairs_and_html(self):
        argv = ["v5_fresh_report", str(self.source), "--output", str(self.output)]
        with (patch.object(sys, "argv", argv),
              patch.object(Path, "read_text", return_value=json.dumps(sample())),
              patch.object(Path, "mkdir"), patch.object(Path, "write_bytes", autospec=True) as binary,
              patch.object(Path, "write_text", autospec=True) as text):
            main()
        self.assertEqual(text.call_count, 1)
        self.assertEqual(text.call_args.args[0], self.output.with_suffix(".html"))
        self.assertEqual(binary.call_count, 6)
        self.assertEqual({call.args[0] for call in binary.call_args_list}, {
            Path(f"{self.output}-{view}.{ext}") for view in ("raw", "review", "final") for ext in ("json", "csv")
        })
