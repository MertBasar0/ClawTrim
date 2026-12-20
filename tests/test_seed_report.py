"""Synthetic two-cohort dashboard checks. No OpenClaw or filesystem writes."""
from copy import deepcopy
import csv
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.seed_report import build, main

if __package__:
    from .test_study4_report import sample as v4_sample
else:
    from test_study4_report import sample as v4_sample


def sample():
    cohorts = []
    for seed in (7, 2026):
        bundle = v4_sample()
        bundle.update(seed=seed, temperature=0.3, run=f"seed-{seed}")
        for stage in ("raw", "verified"):
            summary = bundle[stage]
            summary["run"] = bundle["run"]
            summary["ledger_sha256"] = "0" * 64
            for r in summary["rows"]:
                r.update(seed=seed, temperature=0.3, session=f"{seed}-{r['index']}",
                         sampling_file=f"test {r['index']}-sampling.json", model_requests=3,
                         native_requests=2, sampling_verified=r["index"] != 5)
        cohorts.append(bundle)
    return {"seeds": [7, 2026], "temperature": 0.3, "cohorts": cohorts}


class SeedReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-V4-Seeds.json")
    output = Path("submit-local/ClawTrim-V4-Seeds")

    def test_tallies_and_outcomes_preserve_both_views_of_each_session(self):
        page, _ = build(sample(), self.source, self.output)
        self.assertIn("32<span> / 40 başarılı teşhis", page)
        self.assertIn("34<span> / 40 başarılı teşhis", page)
        self.assertIn("60 farklı OpenClaw oturumu", page)
        self.assertEqual(page.count("Örnekleme kaydı doğrulanan deneme · 29/30"), 2)
        self.assertIn("2 ek teşhis", page)
        self.assertIn("4 rapordan 6 bulgu", page)
        self.assertIn("20/20</b> kontrolde eşleşti", page)
        self.assertIn("2 deneme</b> sonuçsuz", page)
        self.assertIn("hâlâ eksik bulgu içeren rapor sayısı <b>2", page)
        self.assertEqual(page.count('data-change="fixed"'), 2)
        self.assertEqual(page.count('data-change="remaining"'), 4)
        self.assertEqual(page.count('data-change="control"'), 20)
        self.assertEqual(page.count('data-change="inconclusive"'), 2)
        self.assertIn("Panel &lt;0&gt;", page)

    def test_filter_keys_links_and_anchor_ids(self):
        page, files = build(sample(), self.source, self.output)
        self.assertEqual(page.count('<tr id="run-'), 60)
        self.assertNotIn("://", page)
        for name in files:
            self.assertIn(f'href="ClawTrim-V4-Seeds-{name}"', page)
        for key in ("seed", "scenario", "arm", "raw", "verified", "state", "change"):
            self.assertIn(f'<select id="{key}"', page)
        for seed in (7, 2026):
            self.assertIn(f'../evidence/seed-{seed}-sessions.json', page)
            for n in range(1, 31):
                self.assertIn(f'id="run-{seed}-{n}" data-seed="{seed}"', page)
                self.assertIn(f'href="#run-{seed}-{n}"', page)
                root = f"../evidence/seed-{seed}"
                self.assertIn(f'href="{root}/row%20{n}.json"', page)
                self.assertIn(f'href="{root}/row%20{n}-verification.json"', page)
                self.assertIn(f'href="{root}/test%20{n}-sampling.json"', page)
                self.assertEqual(f'href="{root}/row%20{n}-agent.json"' in page, n != 5)

    def test_no_removed_findings_does_not_imply_a_grade_improvement(self):
        data = sample()
        for cohort in data["cohorts"]:
            cohort["raw"] = deepcopy(cohort["verified"])
            for stage in ("raw", "verified"):
                for r in cohort[stage]["rows"]:
                    r["rejected"] = []
        page, _ = build(data, self.source, self.output)
        self.assertIn("Başarılı teşhis sayısı değişmedi", page)
        self.assertNotIn('data-change="fixed"', page)
        self.assertNotIn('class="corrections"', page)

    def test_csv_and_json_exports_are_ordered_and_complete(self):
        data = sample()
        data["cohorts"].reverse()
        data["cohorts"][1]["verified"]["rows"].reverse()
        original = deepcopy(data)
        _, files = build(data, self.source, self.output)
        self.assertEqual(original, data)
        self.assertEqual(set(files), {"raw.csv", "verified.csv", "raw.json", "verified.json"})
        for stage in ("raw", "verified"):
            payload = json.loads(files[stage + ".json"])
            self.assertEqual(payload["seeds"], [7, 2026])
            self.assertEqual(payload["view"], stage)
            self.assertEqual(payload["temperature"], 0.3)
            self.assertEqual(len(payload["cohorts"]), 2)
            for actual, expected in zip(payload["cohorts"], reversed(original["cohorts"])):
                self.assertEqual(actual["seed"], expected["seed"])
                self.assertEqual(actual["rows"], expected[stage]["rows"])
            raw = files[stage + ".csv"]
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
            rows = list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))
            self.assertEqual(len(rows), 60)
            self.assertEqual([r["Seed"] for r in rows], ["7"] * 30 + ["2026"] * 30)
            self.assertEqual(len({r["Oturum kimliği"] for r in rows}), 60)
            self.assertEqual(rows[0]["Sıcaklık"], "0,3")
            self.assertEqual(rows[0]["Model isteği"], "3")
            self.assertEqual(rows[0]["İlk ayarları eşleşen istek"], "2")
            self.assertEqual(rows[4]["Örnekleme doğrulandı"], "Hayır")
            self.assertEqual(rows[0]["Durum kodu"], "FAIL" if stage == "raw" else "PASS")
            self.assertEqual(rows[1]["Eksik bulgu (FN)"], "1")
            self.assertEqual(rows[2]["Durum kodu"], "FAIL")
            self.assertEqual(rows[4]["Ajan çıktısı"], "")
            self.assertEqual(rows[30]["Örnekleme dosyası"], "../evidence/seed-2026/test 1-sampling.json")

    def test_reject_sampling_mismatch_unsafe_path_and_reused_sessions(self):
        for field, value in (("temperature", 0), ("seed", 42), ("model_requests", -1),
                             ("sampling_file", "../bad.json"), ("session", "7-1")):
            data = sample()
            for stage in ("raw", "verified"):
                data["cohorts"][1][stage]["rows"][0][field] = value
            with self.subTest(key=field), self.assertRaises(ValueError):
                build(data, self.source, self.output)
        data = sample()
        data["cohorts"][0]["verified"]["rows"][0]["model_requests"] += 1
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)
        data = sample()
        data["seeds"].append(42)
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)

    def test_cli_emits_only_the_five_local_files(self):
        argv = ["seed_report", str(self.source), "--output", str(self.output)]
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
