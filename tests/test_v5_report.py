"""Synthetic V5 review accounting, including a failed second answer that contributes a valid finding."""
from copy import deepcopy
import csv
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from lab.v5_report import build, main

if __package__:
    from .test_holdout_report import sample as holdout_sample
else:
    from test_holdout_report import sample as holdout_sample


def sample():
    bundle = holdout_sample()
    bundle["run"] = "v5"
    for stage in ("raw", "verified"):
        bundle[stage]["run"] = bundle["run"]
    final = bundle["final"] = deepcopy(bundle["verified"])
    bundle["review"] = {"run": bundle["run"], "rows": []}
    for row in final["rows"]:
        n = row["index"]
        row.update(final_file=f"trial {n}-final.json", review_file=f"trial {n}-review.json")
        reason = ("control" if row["arm"] == "control" else
                  "not_eligible" if n in (4, 5) else "not_needed")
        reply = {k: row[k] for k in ("index", "scenario", "arm", "name", "session", "review_file")}
        reply.update(triggered=False, status="SKIPPED", reason=reason, raw_text=None,
                     model_requests=0, comparison=None)
        if n == 2:
            old = {"dashboard_uid": "board", "panel": "Old", "datasource_uid": "src"}
            new = {"dashboard_uid": "board", "panel": "New <panel>", "datasource_uid": "src"}
            bundle["verified"]["rows"][1]["filtered_report"] = {"findings": [old]}
            reply.update(triggered=True, status="FAIL", reason="wrong_diagnosis", model_requests=1,
                         raw_text="=<script>injected()</script>",
                         comparison={"matched": 2, "extra": [old], "missing": []})
            row.update(status="PASS", reason="exact", answer_exact=True, verification_state="verified",
                       comparison={"matched": 2, "extra": [], "missing": []},
                       filtered_report={"findings": [old, new]}, reported=2)
        bundle["review"]["rows"].append(reply)
    final["task_counts"]["minimum"].update(PASS=9, FAIL=1)
    return bundle


def records(files, stage):
    raw = files[stage + ".csv"]
    return list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))


class V5ReportTests(unittest.TestCase):
    source = Path("submit-local/ClawTrim-V5.json")
    output = Path("submit-local/ClawTrim-V5")

    def test_review_is_graded_before_filtering_and_only_when_triggered(self):
        page, files = build(sample(), self.source, self.output)
        self.assertIn("16<span> / 20 tam eşleşme", page)
        self.assertIn("0<span> / 1 tam eşleşme", page)
        self.assertIn("18<span> / 20 tam eşleşme", page)
        self.assertIn("10 kontrol ve 19 teşhis için ikinci yanıt istenmedi", page)
        self.assertIn("1 yeni bulgu", page)
        self.assertIn("New &lt;panel&gt;", page)
        self.assertEqual(page.count('data-review="SKIPPED"'), 29)
        self.assertIn('data-review="FAIL"', page)
        self.assertNotIn("<script>injected()", page)
        self.assertIn("&lt;script&gt;injected()", page)
        reviews = records(files, "review")
        self.assertEqual(reviews[1]["Fazladan bulgu (FP)"], "1")
        self.assertEqual(reviews[1]["Durum kodu"], "FAIL")
        self.assertEqual(reviews[1]["Nihai V5"], "PASS")
        self.assertTrue(reviews[1]["Yanıt içeriği"].startswith("'="))
        self.assertEqual(reviews[2]["Durum kodu"], "SKIPPED")
        self.assertEqual(reviews[2]["Doğru bulgu (TP)"], "")
        self.assertEqual(reviews[2]["Kontrol doğrulandı"], "")
        self.assertEqual(records(files, "final")[2]["Kontrol doğrulandı"], "Evet")
        self.assertEqual(records(files, "final")[1]["Fazladan bulgu (FP)"], "0")

    def test_unverified_review_counts_as_an_attempt_and_not_a_scored_list(self):
        data = sample()
        data["review"]["rows"][1].update(status="INCONCLUSIVE", reason="incomplete_evidence")
        data["final"]["rows"][1].update(status="INCONCLUSIVE", reason="incomplete_evidence",
                                        verification_state="unavailable", filtered_report=None,
                                        comparison=None, answer_exact=False)
        data["final"]["task_counts"]["minimum"].update(PASS=8, INCONCLUSIVE=2)
        page, files = build(data, self.source, self.output)
        self.assertIn("0<span> / 1 tam eşleşme", page)
        self.assertIn('data-review="INCONCLUSIVE"', page)
        self.assertEqual(records(files, "review")[1]["Fazladan bulgu (FP)"], "")
        self.assertEqual(records(files, "final")[1]["Nihai rapora eklenen bulgu"], "")

    def test_no_reviews_has_no_implied_denominator(self):
        data = sample()
        data["review"]["rows"][1].update(triggered=False, status="SKIPPED", reason="not_eligible",
                                         raw_text=None, comparison=None, model_requests=0)
        data["final"]["rows"][1].update(data["verified"]["rows"][1])
        data["final"]["task_counts"] = data["verified"]["task_counts"]
        page, files = build(data, self.source, self.output)
        self.assertIn("10 kontrol ve 20 teşhis için ikinci yanıt istenmedi", page)
        self.assertNotIn("/ 0 tam eşleşme", page)
        self.assertEqual(page.count('data-review="SKIPPED"'), 30)
        self.assertEqual(len(records(files, "review")), 30)

    def test_links_filters_json_identity_and_csv_order(self):
        data = sample()
        data["review"]["rows"].reverse()
        data["final"]["rows"].reverse()
        original = deepcopy(data)
        page, files = build(data, self.source, self.output)
        self.assertEqual(original, data)
        self.assertEqual(len(files), 6)
        self.assertEqual(page.count('<tr id="run-'), 30)
        for stage in ("raw", "review", "final"):
            self.assertEqual(json.loads(files[stage + ".json"]), data[stage])
            self.assertTrue(files[stage + ".csv"].startswith(b"\xef\xbb\xbf"))
            self.assertEqual([int(r["Sıra"]) for r in records(files, stage)], list(range(1, 31)))
        for name in files:
            self.assertIn(f'href="ClawTrim-V5-{name}"', page)
        for key in ("scenario", "arm", "raw", "verified", "review", "final"):
            self.assertIn(f'<select id="{key}"', page)
        for n in range(1, 31):
            self.assertIn(f'href="#run-{n}"', page)
            root = "../evidence/v5"
            for stem in (f"trial%20{n}-review", f"trial%20{n}-final", f"row%20{n}",
                         f"row%20{n}-verification", f"test%20{n}-sampling"):
                self.assertIn(f'href="{root}/{stem}.json"', page)
            self.assertEqual(f'href="{root}/row%20{n}-agent.json"' in page, n != 5)

    def test_reject_bad_identity_trigger_path_and_control_metadata(self):
        for stage, i, field, value in (("review", 0, "session", "other"), ("review", 1, "triggered", False),
                                        ("final", 2, "denied", None), ("final", 4, "final_file", "../other.json")):
            data = sample()
            data[stage]["rows"][i][field] = value
            with self.subTest(stage=stage, key=field), self.assertRaises(ValueError):
                build(data, self.source, self.output)
        data = sample()
        data["review"]["rows"][2].update(triggered=True, status="FAIL", reason="invalid_report")
        with self.assertRaises(ValueError):
            build(data, self.source, self.output)

    def test_cli_emits_only_three_pairs_and_one_html(self):
        argv = ["v5_report", str(self.source), "--output", str(self.output)]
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
