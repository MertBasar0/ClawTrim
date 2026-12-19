"""Check policy publication and cleanup without running the live lab."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stdout
from io import StringIO
from unittest.mock import patch

from lab import experiment


class ExperimentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.enterContext(chdir(temp.name))
        self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(patch.object(sys, "argv", ["lab.experiment"]))
        self.box = self.enterContext(patch.object(experiment, "Sandbox")).return_value
        self.run_all = self.enterContext(patch.object(experiment.Experiment, "run"))
        self.box.applied_yaml = b"exact tested content\n"
        self.run_all.return_value = {"status": "VERIFIED", "minimum": ["x"]}

    def output(self):
        path, = Path("evidence").iterdir()
        return path

    def test_failed_held_out_turn_restores_zero_grants_without_export(self):
        self.run_all.side_effect = RuntimeError("incomplete")
        self.box.apply.return_value = {"status": "effective"}
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            experiment.main()
        self.box.apply.assert_called_once_with(())
        result = self.output()
        self.assertFalse((result / "verified-policy.yaml").exists())
        self.assertEqual(json.loads((result / "summary.json").read_text())["status"], "INCONCLUSIVE")

    def test_cleanup_error_prevents_export(self):
        self.box.apply.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            experiment.main()
        self.assertFalse((self.output() / "verified-policy.yaml").exists())

    def test_export_is_identical_to_winning_input(self):
        def cleanup(grants):
            self.assertEqual(grants, ())
            self.box.applied_yaml = b"no grants"
            return {"status": "effective"}
        self.box.apply.side_effect = cleanup
        experiment.main()
        result = self.output()
        self.assertEqual((result / "verified-policy.yaml").read_bytes(), b"exact tested content\n")
        self.assertIn("verified-policy.yaml", (result / "SHA256SUMS").read_text())


if __name__ == "__main__":
    unittest.main()
