"""Exercise the single H-series dashboard with synthetic records and mock writes."""
from copy import deepcopy
import csv
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.holdout_report import build, main

if __package__:
    from .test_seed_report import sample as seeded_sample
else:
    from test_seed_report import sample as seeded_sample


def sample():
    cohort = seeded_sample()["cohorts"][0]
    data = {"run": "holdout", "raw": cohort["raw"], "verified": cohort["verified"]}
    for stage in ("raw", "verified"):
        data[stage]["run"] = data["run"]
        for r in data[stage]["rows"]:
            r["scenario"] = "H" + r["scenario"][1:]
            r["name"] = f'New boards for {r["scenario"]}'
    return data


class HoldoutReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-V4-Holdout.json")
    output = Path("submit-local/ClawTrim-V4-Holdout")

    def test_dashboard_separates_grades_controls_and_incomplete_reports(self):
        page, _ = build(sample(), self.source, self.output)
        self.assertIn("H01–H10 · Seed 7 · Sıcaklık 0,3", page)
        self.assertIn("16<span> / 20 başarılı teşhis", page)
        self.assertIn("17<span> / 20 başarılı teşhis", page)
        self.assertIn("10 doğrulanmış kontrol", page)
        self.assertIn("1 deneme</b> sonuçsuz", page)
        self.assertIn("1 ek teşhis", page)
        self.assertIn("Hâlâ eksik bulgu içeren rapor sayısı <b>1", page)
        self.assertIn("Örnekleme kaydı doğrulanan deneme · 29/30", page)
        self.assertIn("Panel &lt;0&gt;", page)
        self.assertEqual(page.count('data-change="fixed"'), 1)
        self.assertEqual(page.count('data-change="remaining"'), 2)
        self.assertEqual(page.count('data-change="inconclusive"'), 1)
        self.assertEqual(page.count('data-change="control"'), 10)

    def test_filters_and_raw_agent_verification_sampling_links(self):
        page, files = build(sample(), self.source, self.output)
        self.assertIn('href="../evidence/holdout-sessions.json"', page)
        self.assertIn('href="../evidence/holdout/plan.json"', page)
        self.assertIn('href="ClawTrim-V4-Holdout-freeze.json"', page)
        self.assertNotIn("://", page)
        self.assertEqual(page.count('<tr id="run-'), 30)
        for suffix in files:
            self.assertIn(f'href="ClawTrim-V4-Holdout-{suffix}"', page)
        for name in ("arm", "scenario", "raw", "verified", "state", "change"):
            self.assertIn(f'<select id="{name}"', page)
        for n in range(1, 11):
            self.assertIn(f'<option value="H{n:02}">', page)
            self.assertIn(f'href="../evidence/holdout/H{n:02}-before.json"', page)
            self.assertNotIn(f'<option value="S{n:02}">', page)
        for n in range(1, 31):
            self.assertIn(f'id="run-7-{n}"', page)
            self.assertIn(f'href="#run-7-{n}"', page)
            root = f'../evidence/holdout/row%20{n}'
            self.assertIn(f'href="{root}.json"', page)
            self.assertIn(f'href="{root}-verification.json"', page)
            self.assertIn(f'href="../evidence/holdout/test%20{n}-sampling.json"', page)
            self.assertEqual(f'href="{root}-agent.json"' in page, n != 5)

    def test_csv_ordered_by_slot_json_preserves_exact_source_summaries(self):
        data = sample()
        data["verified"]["rows"].reverse()
        original = deepcopy(data)
        _, files = build(data, self.source, self.output)
        self.assertEqual(original, data)
        self.assertEqual(set(files), {"raw.csv", "raw.json", "verified.csv", "verified.json"})
        for stage in ("raw", "verified"):
            self.assertEqual(json.loads(files[stage + ".json"]), data[stage])
            raw = files[stage + ".csv"]
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
            rows = list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))
            self.assertEqual([int(r["Sıra"]) for r in rows], list(range(1, 31)))
            self.assertEqual([r["Senaryo"] for r in rows], [f"H{i//3+1:02}" for i in range(30)])
            self.assertEqual({r["Seed"] for r in rows}, {"7"})
            self.assertEqual({r["Sıcaklık"] for r in rows}, {"0,3"})
            self.assertEqual(rows[0]["Durum kodu"], "FAIL" if stage == "raw" else "PASS")
            self.assertEqual(rows[0]["Fazladan bulgu (FP)"], "2" if stage == "raw" else "0")
            self.assertEqual(rows[1]["Eksik bulgu (FN)"], "1")
            self.assertEqual(rows[2]["Kontrol doğrulandı"], "Evet")
            self.assertEqual(rows[4]["Örnekleme doğrulandı"], "Hayır")
            self.assertEqual(rows[4]["Örnekleme dosyası"], "../evidence/holdout/test 5-sampling.json")
            self.assertEqual(rows[4]["Ajan çıktısı"], "")

    def test_reject_previous_series_wrong_sampling_or_unpaired_trials(self):
        for key, value in (("scenario", "S01"), ("temperature", 0), ("seed", 2026), ("index", 2),
                           ("sampling_file", "../hidden.json"), ("session", "7-2"), ("sampling_verified", False),
                           ("native_requests", 4), ("arm", "control")):
            data = sample()
            for stage in ("raw", "verified"):
                data[stage]["rows"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                build(data, self.source, self.output)
        data = sample()
        data["verified"]["rows"][0]["session"] = "different"
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)

    def test_no_corrections_has_single_cohort_wording(self):
        data = sample()
        data["raw"] = deepcopy(data["verified"])
        for stage in ("raw", "verified"):
            for row in data[stage]["rows"]:
                row["rejected"] = []
        page, _ = build(data, self.source, self.output)
        self.assertIn("Başarılı teşhis sayısı değişmedi.", page)
        self.assertNotIn("iki seride", page)
        self.assertNotIn('data-change="fixed"', page)

    def test_cli_emits_only_the_five_requested_local_files(self):
        argv = ["holdout_report", str(self.source), "--output", str(self.output)]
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
