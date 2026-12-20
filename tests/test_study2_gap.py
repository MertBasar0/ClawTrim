"""Only a launch without an OpenClaw session may be completed separately."""
from pathlib import Path
import unittest
from unittest.mock import patch

from lab import study, study2_gap


class CohortTests(unittest.TestCase):
    def test_do_not_repeat_real_failures_or_inconclusives(self):
        rows = [{"session": str(j["index"]), "reason": "wrong_diagnosis", "status": "FAIL"}
                for j in study.schedule()]
        rows[0].update(status="INCONCLUSIVE", reason="incomplete_evidence")
        self.assertEqual(study2_gap.absent(Path("."), {"rows": rows}), [])
        rows[5].update(session=None, reason="runtime_error", status="INCONCLUSIVE",
                       file="launch.json", unchanged=True)
        with patch.object(study2_gap, "read", return_value={"supervisor": [], "runtime_verified": True}):
            self.assertEqual(study2_gap.absent(Path("."), {"rows": rows}), [study.schedule()[5]])
        recorded = {"supervisor": [], "runtime_verified": True, "exec": {"seq": [8, 9]}}
        with patch.object(study2_gap, "read", return_value=recorded), self.assertRaises(RuntimeError):
            study2_gap.absent(Path("."), {"rows": rows})
