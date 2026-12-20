"""Synthetic checks for the prospective two-seed protocol. No real lab access."""
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import v5_seeds as study, v5_seeds_audit as audit
from lab.experiment import save
from lab.study import sha


class Freeze(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(TemporaryDirectory()))
        self.parent = home / "evidence"
        self.parent.mkdir()
        self.lock = home / "submit-local" / (study.OUTPUT + "-freeze.json")
        self.lock.parent.mkdir()
        self.code = home / "subject.py"
        self.code.write_text("# original\n")
        self.enterContext(patch.object(study, "HERE", home))
        self.enterContext(patch.object(study.v5_run, "CODE", (self.code.name,)))
        self.record = dict(reference=study.REFERENCE, originals_sha256=study.ORIGINALS,
                           seeds=[7, 2026], temperature=0.3, criteria=study.v5.RULES,
                           guard="v5_delivery.ReviewRequest", slots=study.holdout_cases.schedule(),
                           code={self.code.name: sha(self.code)})

    def freeze(self, **changes):
        save(self.lock, {**self.record, **changes})
        return patch.object(study, "FREEZE", sha(self.lock))

    def test_code_and_record_are_pinned(self):
        with self.freeze():
            self.assertEqual(study.frozen(self.parent), self.record)
            self.code.write_text("# modified\n")
            with self.assertRaisesRegex(RuntimeError, "Frozen V5 drift"):
                study.frozen(self.parent)
            self.lock.write_text("{}")
            with self.assertRaisesRegex(RuntimeError, "Freeze record changed"):
                study.frozen(self.parent)

    def test_contract_requires_h_series_and_corrected_gate(self):
        for change in (dict(guard="v5_review.SingleRequest"), dict(seeds=[7, 7]), dict(temperature=0),
                       dict(slots=self.record["slots"][1:]), dict(code={}), dict(originals_sha256="")):
            with self.subTest(change=next(iter(change))), self.freeze(**change):
                with self.assertRaisesRegex(RuntimeError, "Frozen V5 drift"):
                    study.frozen(self.parent)

    def test_old_gate_rejected_before_accessing_lab(self):
        with self.freeze():
            with self.assertRaisesRegex(RuntimeError, "Corrected review gate"):
                study.prepare(None, self.parent / "prospective", {}, {}, 7, study.REFERENCE)


class Sequence(unittest.TestCase):
    def test_ledger_and_corrected_review_receipt(self):
        row = {"status": "FAIL", "raw_sha256": "a"*64}
        entry = {"first_sha256": row["raw_sha256"]}
        receipt = {"triggered": True, "requests": [{"system_updates": 1}]}
        audit.check_lineage(row, entry, receipt)
        for bad in (None, {"first_sha256": None}, {"first_sha256": "b"*64}):
            with self.assertRaisesRegex(RuntimeError, "first answer"):
                audit.check_lineage(row, bad, receipt)
        for bad in ([{}], [{"system_updates": True}], [{"system_updates": -1}], receipt["requests"] * 2):
            with self.assertRaisesRegex(RuntimeError, "review gate"):
                audit.check_lineage(row, entry, {**receipt, "requests": bad})
        audit.check_lineage({"status": "INCONCLUSIVE"}, None, {"triggered": False, "requests": []})

    def test_restoration_and_gate_even_if_second_series_fails(self):
        home = Path(self.enterContext(TemporaryDirectory()))
        file = home / "agent.json"
        file.write_bytes(b"original\n")
        lock = {"config_file_sha256": sha(file)}
        gate = study.v5_review.SingleRequest
        prepare = study.v5.prepare
        calls = []

        def run(parent, prior, seen, reference, seed, previous, events):
            self.assertIs(study.v5_review.SingleRequest, study.v5_delivery.ReviewRequest)
            self.assertIs(study.v5.prepare, study.prepare)
            self.assertEqual(file.read_bytes(), b"original\n")
            calls.append((seed, previous, set(seen)))
            file.write_bytes(b"temporary")
            if seed == 2026:
                raise RuntimeError("synthetic interruption")
            return parent / "first", {"new"}

        with patch.object(study.agent, "LAB", home), patch.object(study, "frozen", return_value=lock), \
                patch.object(study, "originals", return_value=({}, {"old"}, {})), \
                patch.object(study.seed_transport, "observe", side_effect=lambda seed: nullcontext([])), \
                patch.object(study.v5, "cohort", side_effect=run), patch("builtins.print"):
            with self.assertRaisesRegex(RuntimeError, "synthetic interruption"):
                study.main()
        self.assertEqual(calls, [(7, study.REFERENCE, {"old"}), (2026, "first", {"old", "new"})])
        self.assertEqual(file.read_bytes(), b"original\n")
        self.assertIs(study.v5_review.SingleRequest, gate)
        self.assertIs(study.v5.prepare, prepare)

    def test_offline_cohorts_distinct_and_ordered(self):
        for paths in (["a"], ["a", "a"], ["a", "other/b"]):
            with self.assertRaisesRegex(RuntimeError, "independent"):
                audit.audit(*paths)
        calls = []

        def collect(root, seed, baseline, prior, ids, reference):
            calls.append((seed, baseline.name, set(ids)))
            return {"raw": {"rows": [{"session": root.name}]}}

        with patch.object(study, "originals", return_value=({}, {"old"}, {})), \
                patch.object(audit, "cohort", side_effect=collect):
            data = audit.audit("runs/first", "runs/second")
        self.assertEqual(calls, [(7, study.REFERENCE, {"old"}), (2026, "first", {"old", "first"})])
        self.assertEqual(data["seeds"], [7, 2026])
