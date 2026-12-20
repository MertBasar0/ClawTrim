"""A missing CLI output never authorizes replaying a real lab session."""
from pathlib import Path
import unittest
from unittest.mock import patch

from lab import study3_audit
from test_study3_report import sample


class NoReplay(unittest.TestCase):
    def setUp(self):
        self.summary = sample()
        self.missing = self.summary["rows"][17]
        self.missing.update(session=None, agent_output=False, status="INCONCLUSIVE")
        self.summary["verified_sessions"] = 29
        self.record = {"job": {"index": 18}, "attempt": 1, "supervisor": ["CONFIG:LOADED"],
                       "start": {"wall_ns": 10_000_000}, "end": {"wall_ns": 20_000_000},
                       "errors": [["agent", "CalledProcessError"]]}
        self.entries = [{"session": "existing", "start_ms": 1}]
        self.enterContext(patch.object(study3_audit, "read", side_effect=self.read))

    def read(self, path):
        if path.name.endswith("-sessions.json"):
            return {"entries": self.entries}
        self.assertEqual(path.name, self.missing["file"])
        return self.record

    def selection(self):
        return study3_audit.empty_slots(Path("evidence/demo"), self.summary)

    def test_only_no_session_gap_included(self):
        self.summary["rows"][1].update(agent_output=False, session="interrupted", status="INCONCLUSIVE")
        self.assertEqual(self.selection(), [{"index": 18}])

    def test_any_session_in_window_blocks_launch(self):
        self.entries.append({"session": "other", "start_ms": 15})
        with self.assertRaises(RuntimeError):
            self.selection()

    def test_unassigned_l7_turn_blocks_launch(self):
        self.record["supervisor"].append(
            "[policy:grafana engine:l7-mcp] decision=allow rule_methods=tools/call tools=list_datasources x")
        with self.assertRaises(RuntimeError):
            self.selection()

    def test_no_third_launch(self):
        self.record["attempt"] = 2
        with self.assertRaises(RuntimeError):
            self.selection()
