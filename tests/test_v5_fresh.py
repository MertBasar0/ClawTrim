"""Isolation, preservation and pre-dispatch limits for the G-series wrapper."""
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import v5_fresh as study, v5_fresh_audit as audit
from lab.study import sha


class FreshStudy(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.file = self.root / "agent.json"
        self.file.write_bytes(b"original")
        self.seed = study.SEED
        self.lock = {"config_file_sha256": sha(self.file)}
        self.enterContext(patch.object(study.agent, "LAB", self.root))
        self.enterContext(patch.object(study, "originals", return_value=({}, {"existing"}, {})))
        self.enterContext(patch.object(study, "frozen", return_value=self.lock))
        self.enterContext(patch.object(study.seed_transport, "observe", return_value=nullcontext([])))
        self.enterContext(patch.object(Path, "home", return_value=self.root / "home"))

    def test_unchanged_gate_single_run_and_cleanup_on_error(self):
        base = study.v5.holdout_cases, study.v5.prepare, study.v5.check_history, study.v5.frozen
        gate = study.v5_review.SingleRequest

        def capture(parent, prior, history, reference, seed, previous, events):
            self.assertEqual(history, {"existing"})
            self.assertEqual((seed, previous), (7, study.PREVIOUS))
            self.assertIs(study.v5.holdout_cases, study.suite)
            self.assertIs(study.v5_review.SingleRequest, study.v5_delivery.ReviewRequest)
            self.assertIs(study.v5.check_history, study.check_history)
            self.file.write_bytes(b"temporary")
            raise RuntimeError("test interruption")

        with patch.object(study.v5, "cohort", side_effect=capture) as run:
            with self.assertRaisesRegex(RuntimeError, "test interruption"):
                study.main()
            run.assert_called_once()
        self.assertEqual(self.file.read_bytes(), b"original")
        self.assertIs(study.v5_review.SingleRequest, gate)
        self.assertEqual(base, (study.v5.holdout_cases, study.v5.prepare, study.v5.check_history, study.v5.frozen))

    def test_prevent_historical_session_reuse(self):
        with patch.object(study.v5, "cohort", return_value=(self.root, {"existing"})):
            with self.assertRaisesRegex(RuntimeError, "new sessions"):
                study.main()

    def test_refuse_non_lab_home_and_configuration_drift(self):
        with patch.object(study.v5, "cohort") as run:
            with patch.object(Path, "home", return_value=self.root):
                with self.assertRaisesRegex(RuntimeError, "Isolated"):
                    study.main()
            self.file.write_bytes(b"modified")
            with self.assertRaisesRegex(RuntimeError, "Isolated"):
                study.main()
            run.assert_not_called()

    def test_only_corrected_review_gate_allowed(self):
        with self.assertRaisesRegex(RuntimeError, "Unexpected cohort or gate"):
            study.prepare(None, self.root, {}, {}, 7, study.PREVIOUS)

    def test_reject_extra_file_before_scoring(self):
        (self.root / "SHA256SUMS").write_text("")
        with self.assertRaisesRegex(RuntimeError, "Manifest mismatch"):
            audit.audit(self.root)
