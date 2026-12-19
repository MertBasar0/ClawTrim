"""Showcase orchestration and provisional events without running a sandbox."""
from collections import Counter
from contextlib import chdir, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from lab import experiment as exp


class ShowcaseTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.stdout = self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(patch.object(sys, "argv", ["lab.experiment", "--showcase"]))
        self.sandbox = self.enterContext(patch.object(exp, "Sandbox"))
        self.sandbox.return_value.applied_yaml = b"example"
        self.sandbox.return_value.apply.return_value = {"status": "effective"}
        self.audit = self.enterContext(patch("lab.audit.audit"))
        self.demo = self.enterContext(patch.object(exp.Experiment, "demo"))
        run = self.enterContext(patch.object(exp.Experiment, "run"))
        run.return_value = self.demo.return_value = {"status": "VERIFIED", "minimum": ["x"]}

    def events(self):
        lines = self.stdout.getvalue().splitlines()
        for line in lines:
            self.assertTrue(line.startswith("CTEVENT "))
        return [json.loads(line.removeprefix("CTEVENT ")) for line in lines]

    def test_both_runs_audited_before_done_and_demo_uses_fresh_bundle(self):
        def audit(path):
            self.assertTrue((path / "SHA256SUMS").exists())
            self.assertEqual(self.events()[-1]["type"], "begin")
        self.audit.side_effect = audit
        exp.main()
        self.assertEqual(self.sandbox.call_count, 2)
        self.assertEqual(self.audit.call_count, 2)
        rows = self.events()
        self.assertEqual([(r["type"], r["mode"]) for r in rows],
                         [("begin", "search"), ("done", "search"), ("begin", "demo"), ("done", "demo")])
        self.demo.assert_called_once_with(Path("evidence") / rows[0]["run"])

    def test_failed_search_audit_stops_before_done_or_demo(self):
        self.audit.side_effect = RuntimeError("private details")
        with self.assertRaises(RuntimeError):
            exp.main()
        self.assertEqual([e["type"] for e in self.events()], ["begin"])
        self.demo.assert_not_called()

    def test_monitor_skips_stale_lines_and_preserves_repeated_calls(self):
        box = self.sandbox.return_value
        experiment = exp.Experiment(box, Path("demo"), showcase=True)
        line = ("[policy:grafana engine:l7-mcp] decision=allow rule_methods=tools/call "
                "tools=get_dashboard_panel_queries private=ignored")
        stale = "previous " + line
        box.logs.return_value = [stale, line]
        stop = Mock()
        stop.wait.side_effect = [False, True]
        seen = Counter()
        experiment.monitor("demo-A", {stale}, stop, seen)
        self.assertEqual(len(self.events()), 1)
        experiment.publish_calls("demo-A", [line, line], seen)
        self.assertEqual(self.events(), [{"type": "mcp", "stage": "demo-A",
                                         "tool": "get_dashboard_panel_queries", "decision": "allow"}] * 2)
