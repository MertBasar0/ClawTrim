"""Synthetic two-seed V5 evidence only. The CLI test captures every write in memory."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.v5_seeds_report import build, main

if __package__:
    from .test_v5_report import records, sample as single
else:
    from test_v5_report import records, sample as single


def sample():
    cohorts = []
    for seed in (7, 2026):
        bundle = single()
        bundle.update(seed=seed, temperature=0.3, run=f"seed-{seed}")
        for view in ("raw", "verified", "review", "final"):
            summary = bundle[view]
            summary["run"] = bundle["run"]
            if view != "review":
                summary.update(seed=seed, temperature=0.3)
            for row in summary["rows"]:
                row["session"] = f'{seed}-{row["index"]}'
                if view != "review":
                    row.update(seed=seed, temperature=0.3)
        cohorts.append(bundle)
    return {"seeds": [7, 2026], "temperature": 0.3, "cohorts": cohorts}


def skip_review(bundle):
    bundle["review"]["rows"][1].update(triggered=False, status="SKIPPED", reason="not_eligible",
                                       raw_text=None, comparison=None, model_requests=0)
    bundle["final"]["rows"][1].update(bundle["verified"]["rows"][1])
    bundle["final"]["task_counts"] = deepcopy(bundle["verified"]["task_counts"])


class V5SeedsReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-V5-Seeds.json")
    output = Path("submit-local/ClawTrim-V5-Seeds")

    def test_distinct_denominators_and_supported_additions(self):
        page, files = build(sample(), self.source, self.output)
        self.assertIn("32<span> / 40 tam eşleşme", page)
        self.assertIn("0<span> / 2 tam eşleşme", page)
        self.assertIn("36<span> / 40 tam eşleşme", page)
        self.assertIn("20 kontrol ve 38 teşhis için ikinci yanıt istenmedi", page)
        self.assertIn("2 yeni bulgu", page)
        self.assertIn("2 ek teşhis", page)
        self.assertIn("New &lt;panel&gt;", page)
        self.assertIn("&lt;script&gt;injected()", page)
        self.assertNotIn("<script>injected()", page)
        self.assertEqual(page.count('data-review="SKIPPED"'), 58)
        self.assertEqual(page.count('data-review="FAIL"'), 2)
        self.assertEqual(page.count("<td>17/20<small>"), 2)
        self.assertIn("<td>34/40<small>", page)
        self.assertIn("<td>20/20</td>", page)
        for row in records(files, "review")[1::30]:
            self.assertEqual(row["Durum kodu"], "FAIL")
            self.assertEqual(row["Fazladan bulgu (FP)"], "1")
            self.assertEqual(row["Nihai V5"], "PASS")
            self.assertEqual(row["Nihai rapora eklenen bulgu"], "1")
            self.assertTrue(row["Yanıt içeriği"].startswith("'="))
        self.assertEqual(records(files, "review")[2]["Doğru bulgu (TP)"], "")
        self.assertEqual(records(files, "final")[32]["Kontrol doğrulandı"], "Evet")

    def test_one_or_both_seeds_without_reviews(self):
        data = sample()
        skip_review(data["cohorts"][1])
        page, _ = build(data, self.source, self.output)
        self.assertIn("0<span> / 1 tam eşleşme", page)
        self.assertIn("35<span> / 40 tam eşleşme", page)
        self.assertIn("<td>—<small>— · —</small></td>", page)
        skip_review(data["cohorts"][0])
        page, files = build(data, self.source, self.output)
        self.assertNotIn("/ 0 tam eşleşme", page)
        self.assertIn("İki seride de ikinci yanıt istenmedi", page)
        self.assertEqual(page.count('data-review="SKIPPED"'), 60)
        self.assertEqual(len(records(files, "review")), 60)
        self.assertEqual({r["Durum kodu"] for r in records(files, "review")}, {"SKIPPED"})

    def test_inconclusive_review_counted_without_findings(self):
        data = sample()
        cohort = data["cohorts"][0]
        cohort["review"]["rows"][1].update(status="INCONCLUSIVE", reason="incomplete_evidence",
                                           model_requests=0, raw_text=None)
        cohort["final"]["rows"][1].update(status="INCONCLUSIVE", reason="incomplete_evidence",
                                          verification_state="unavailable", filtered_report=None,
                                          comparison=None, answer_exact=False)
        cohort["final"]["task_counts"]["minimum"].update(PASS=8, INCONCLUSIVE=1)
        page, files = build(data, self.source, self.output)
        self.assertIn("0<span> / 2 tam eşleşme", page)
        self.assertIn("1 yeni bulgu", page)
        self.assertIn("1 ek teşhis", page)
        self.assertIn('data-review="INCONCLUSIVE"', page)
        self.assertEqual(records(files, "review")[1]["Fazladan bulgu (FP)"], "")
        self.assertEqual(records(files, "final")[1]["Nihai rapora eklenen bulgu"], "")

    def test_navigation_provenance_and_pre_session_failures(self):
        data = sample()
        raw = data["cohorts"][1]["raw"]
        raw.update(launches=31, pre_session_failures=[
            dict(raw["rows"][0], reason="runtime_error", file="empty.json")])
        page, files = build(data, self.source, self.output)
        self.assertIn('href="../evidence/seed-2026/empty.json"', page)
        self.assertNotIn('href="../evidence/seed-7/empty.json"', page)
        self.assertIn("31 başlatma · 30 oturum", page)
        self.assertNotIn("://", page)
        self.assertEqual(page.count('<tr id="run-'), 60)
        for name in files:
            self.assertIn(f'href="ClawTrim-V5-Seeds-{name}"', page)
        for key in ("seed", "scenario", "arm", "raw", "verified", "review", "final"):
            self.assertIn(f'<select id="{key}"', page)
        for seed in (7, 2026):
            root = f"../evidence/seed-{seed}"
            self.assertIn(f'href="{root}-sessions.json"', page)
            self.assertIn(f'href="{root}/plan.json"', page)
            for i in range(1, 11):
                self.assertIn(f'href="{root}/H{i:02}-before.json"', page)
            for n in range(1, 31):
                self.assertIn(f'id="run-{seed}-{n}" data-seed="{seed}"', page)
                self.assertIn(f'href="#run-{seed}-{n}"', page)
                for stem in (f"trial%20{n}-review", f"trial%20{n}-final", f"row%20{n}",
                             f"row%20{n}-verification", f"test%20{n}-sampling"):
                    self.assertIn(f'href="{root}/{stem}.json"', page)
                self.assertEqual(f'href="{root}/row%20{n}-agent.json"' in page, n != 5)

    def test_stage_json_preserves_rows_and_csv_sorted_by_seed_and_slot(self):
        data = sample()
        data["cohorts"][0]["review"]["rows"].reverse()
        data["cohorts"][1]["final"]["rows"].reverse()
        data["cohorts"].reverse()
        original = deepcopy(data)
        _, files = build(data, self.source, self.output)
        self.assertEqual(data, original)
        self.assertEqual(len(files), 6)
        for stage in ("raw", "review", "final"):
            expected = [{**group[stage], "seed": group["seed"], "temperature": 0.3}
                        for group in reversed(data["cohorts"])]
            self.assertEqual(json.loads(files[stage + ".json"]), {
                "seeds": [7, 2026], "temperature": 0.3, "view": stage, "cohorts": expected})
            self.assertTrue(files[stage + ".csv"].startswith(b"\xef\xbb\xbf"))
            rows = records(files, stage)
            self.assertEqual([int(r["Sıra"]) for r in rows], list(range(1, 31)) * 2)
            self.assertEqual([int(r["Seed"]) for r in rows], [7] * 30 + [2026] * 30)
            self.assertEqual(len({r["Oturum kimliği"] for r in rows}), 60)
            self.assertEqual(rows[4]["Ajan çıktısı"], "")
            self.assertEqual(rows[30]["Örnekleme"], "../evidence/seed-2026/test 1-sampling.json")
            self.assertEqual(rows[30]["V4 doğrulaması"], "../evidence/seed-2026/row 1-verification.json")

    def test_reject_cross_seed_drift_control_changes_or_unsafe_paths(self):
        for view, i, key, value in (
                ("review", 1, "triggered", False), ("review", 1, "model_requests", 2),
                ("review", 1, "session", "7-2"), ("verified", 1, "seed", 7),
                ("raw", 0, "scenario", "S01"), ("raw", 0, "sampling_verified", False),
                ("raw", 0, "temperature", 0), ("final", 2, "denied", None),
                ("final", 4, "final_file", "../other.json")):
            data = sample()
            data["cohorts"][1][view]["rows"][i][key] = value
            with self.subTest(view=view, key=key), self.assertRaises(ValueError):
                build(data, self.source, self.output)
        for key, value in (("session", "7-2"), ("name", "Different fixture")):
            data = sample()
            for view in ("raw", "verified", "review", "final"):
                data["cohorts"][1][view]["rows"][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                build(data, self.source, self.output)

    def test_reject_missing_slots_and_inconsistent_review_totals(self):
        for view in ("raw", "verified", "review", "final"):
            data = sample()
            data["cohorts"][0][view]["rows"].pop()
            with self.subTest(view=view), self.assertRaises(ValueError):
                build(data, self.source, self.output)
        data = sample()
        data["cohorts"][0]["review"]["triggered"] = 2
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)

    def test_cli_writes_only_three_stage_pairs_and_one_page(self):
        argv = ["v5_seeds_report", str(self.source), "--output", str(self.output)]
        with (patch.object(sys, "argv", argv),
              patch.object(Path, "read_text", return_value=json.dumps(sample())),
              patch.object(Path, "mkdir"), patch.object(Path, "write_bytes", autospec=True) as binary,
              patch.object(Path, "write_text", autospec=True) as text):
            main()
        self.assertEqual(text.call_count, 1)
        self.assertEqual(text.call_args.args[0], self.output.with_suffix(".html"))
        self.assertEqual(binary.call_count, 6)
        self.assertEqual({call.args[0] for call in binary.call_args_list}, {
            Path(f"{self.output}-{stage}.{ext}") for stage in ("raw", "review", "final") for ext in ("csv", "json")
        })
