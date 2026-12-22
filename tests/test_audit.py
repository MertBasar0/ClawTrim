"""Offline regression checks on disposable copies of a captured agent run."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from lab.audit import audit


BUNDLE = Path(__file__).resolve().parents[1] / "evidence" / "20261219T001501Z-agent-5ac01e"


class AuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = shutil.copytree(BUNDLE, Path(temp.name) / "run")

    def rehash(self):
        manifest = self.root / "SHA256SUMS"
        manifest.write_text("".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in sorted(self.root.iterdir(), key=lambda p: p.name) if p.is_file() and p != manifest
        ), encoding="utf-8", newline="\n")

    def test_captured_run(self):
        result = audit(self.root)
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["agent_sessions"], 3)
        self.assertEqual(result["subsets"], {"PASS": 8, "FAIL": 56})
        self.assertEqual(result["minimum"], [
            "get_dashboard_panel_queries", "list_datasources", "search_dashboards",
        ])

    def test_changed_report_rejected_before_and_after_rehash(self):
        path = self.root / "minimum-B-agent.json"
        agent = json.loads(path.read_bytes())
        agent["final"] = '{"findings":[]}'
        path.write_text(json.dumps(agent))
        with self.assertRaisesRegex(RuntimeError, "Manifest mismatch"):
            audit(self.root)
        self.rehash()
        with self.assertRaisesRegex(RuntimeError, "Agent report failed"):
            audit(self.root)

    def test_missing_supervisor_denial_rejected_after_rehash(self):
        path = self.root / "holdout-guard.json"
        guard = json.loads(path.read_bytes())
        self.assertIn("tools=create_folder", guard["supervisor"].pop())
        path.write_text(json.dumps(guard))
        self.rehash()
        with self.assertRaisesRegex(RuntimeError, "Supervisor evidence mismatch"):
            audit(self.root)

    def test_missing_search_trial_rejected_after_rehash(self):
        path = self.root / "search.json"
        search = json.loads(path.read_bytes())
        del search["trials"][1]
        path.write_text(json.dumps(search))
        self.rehash()
        with self.assertRaisesRegex(RuntimeError, "Search cannot be reproduced"):
            audit(self.root)

    def test_reject_non_numeric_policy_index_before_read(self):
        path = self.root / "search.json"
        data = json.loads(path.read_bytes())
        data["trials"][2]["trial"] = "03"
        path.write_text(json.dumps(data))
        self.rehash()
        with self.assertRaisesRegex(RuntimeError, "Search cannot be reproduced"):
            audit(self.root)
