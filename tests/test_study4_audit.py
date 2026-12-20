"""Integration tests for the raw/filtered score boundary. No local lab or database needed."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from lab import study4, study4_audit
from lab.experiment import save
from test_study3 import trial
from test_study2_audit import IP


def evaluate(before, record, meta):
    out = study4.verification(record, meta, IP, before["task"]["query"])
    return study4_audit.grades(before, record, meta, IP, out)


class DualReview(unittest.TestCase):
    def test_recovery_does_not_change_raw_answer_or_command_evidence(self):
        before, record, meta = trial(2)
        known = record["exec"]["result"]["panels"][0]
        meta["final"] = json.dumps({"findings": [known] + before["expected"]["findings"] * 2})
        saved = deepcopy((before, record, meta))
        raw, verified = evaluate(before, record, meta)
        self.assertEqual((raw["status"], verified["status"]), ("FAIL", "PASS"))
        self.assertEqual(raw["raw_text"], meta["final"])
        self.assertEqual(sha256(meta["final"].encode()).hexdigest(), verified["raw_sha256"])
        self.assertEqual(len(raw["comparison"]["extra"]), 2)
        self.assertEqual(verified["filtered_report"], before["expected"])
        self.assertEqual([r["reason"] for r in verified["rejected"]], ["source_present", "duplicate"])
        self.assertEqual((before, record, meta), saved)

    def test_incomplete_report_never_receives_credit(self):
        before, record, meta = trial(1)
        meta["final"] = '{"findings":[]}'
        raw, verified = evaluate(before, record, meta)
        self.assertEqual(raw["status"], verified["status"])
        self.assertEqual(verified["status"], "FAIL")
        self.assertEqual(verified["missing"], before["expected"]["findings"])
        self.assertEqual(verified["filtered_report"], {"findings": []})

    def test_control_uses_native_denial_and_never_supplies_a_report(self):
        for slot in (3, 6, 9):
            before, record, meta = trial(slot)
            raw, verified = evaluate(before, record, meta)
            self.assertEqual(raw["status"], "FAIL")
            self.assertTrue(verified["control_ok"])
            self.assertEqual(verified["verification_state"], "control")
            self.assertIsNone(verified["filtered_report"])
            mode = "sources" if slot == 3 else "panels"
            record["exec"]["result"][mode]["http_status"] = 404
            raw, verified = evaluate(before, record, meta)
            self.assertEqual((raw["status"], verified["status"]), ("INCONCLUSIVE", "INCONCLUSIVE"))
            self.assertIsNone(verified["control_ok"])

    def test_verifier_cannot_upgrade_incomplete_evidence(self):
        for failure in ("incomplete", "clock", "runtime", "invalid_permit", "denied"):
            with self.subTest(failure=failure):
                before, record, meta = trial(1)
                if failure == "incomplete":
                    record["exec"]["result"]["panels"].pop(0)
                elif failure == "clock":
                    record["clock"]["anomaly"] = False
                elif failure == "runtime":
                    record["errors"].append(["agent", "CalledProcessError"])
                elif failure == "invalid_permit":
                    record["fresh_load"] = False
                else:
                    record["exec"]["result"]["sources"] = {"http_status": 403}
                raw, verified = evaluate(before, record, meta)
                self.assertEqual((raw["status"], verified["status"]), ("INCONCLUSIVE", "INCONCLUSIVE"))
                self.assertIsNone(verified["filtered_report"])
                self.assertEqual(verified["verification_state"], "unavailable")

    def test_invented_correction_cannot_pass_even_when_it_matches_reference(self):
        before, record, meta = trial(1)
        meta["final"] = '{"findings":[]}'
        result = study4.verification(record, meta, IP, before["task"]["query"])
        result.update(report=before["expected"], state="verified", missing=[])
        with self.assertRaisesRegex(RuntimeError, "Unaccounted finding"):
            study4_audit.grades(before, record, meta, IP, result)

    def test_duplicate_json_fields_are_not_valid_diagnoses(self):
        before, record, meta = trial(1)
        meta["final"] = '{"findings":[],' + meta["final"][1:]
        raw, verified = evaluate(before, record, meta)
        self.assertEqual((raw["status"], verified["status"]), ("FAIL", "FAIL"))
        self.assertEqual(raw["reason"], "invalid_report")
        self.assertIsNone(verified["filtered_report"])

    def test_modified_output_is_detected_before_evaluation(self):
        before, record, meta = trial(1)
        result = study4.verification(record, meta, IP, before["task"]["query"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "decision.json"
            save(path, result)
            self.assertEqual(study4_audit.check_output(before, record, meta, IP, path), result)
            path.write_bytes(path.read_bytes() + b" ")
            with self.assertRaisesRegex(RuntimeError, "Verification evidence altered"):
                study4_audit.check_output(before, record, meta, IP, path)
