"""Test transcript correlation without running a model or touching the user's state."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from lab import agent
from lab.experiment import check_observations


class TranscriptTests(unittest.TestCase):
    def test_demo_distinguishes_http_decision_from_command_failure(self):
        message = agent.prompt("172.19.0.3", "CT", demo=True)
        self.assertIn("successful measurement", message)
        self.assertNotIn("If a command failed", message)
        self.assertIn("one word from the decision field", message)
        self.assertNotIn("one word", agent.prompt("172.19.0.3", "CT", demo=True, version=2))
        self.assertIn("If a command failed", agent.prompt("172.19.0.3", "CT", demo=True, version=1))
        with self.assertRaises(ValueError):
            agent.prompt("172.19.0.3", "CT", demo=True, version=99)

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        lab = Path(d.name)
        path = lab / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
        path.parent.mkdir(parents=True)
        self.db = sqlite3.connect(path)
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE transcript_events(session_id, seq, message_role, event_json)")
        env = patch.object(agent, "LAB", lab)
        env.start()
        self.addCleanup(env.stop)
        self.events = []
        for i, mode in enumerate(("panels", "sources")):
            call = {"type": "toolCall", "id": str(i), "name": "exec",
                    "arguments": {"command": f"python3 -I /sandbox/ct.py 172.19.0.3 {mode} CT",
                                  "host": "sandbox"}}
            self.events.extend([
                ("assistant", {"content": [call]}),
                ("toolResult", {"toolName": "exec", "toolCallId": str(i),
                                "details": {"status": "completed", "exitCode": 0},
                                "content": [{"text": json.dumps([mode])}]}),
            ])

    def check(self, session="s", demo=False):
        self.db.execute("DELETE FROM transcript_events")
        for i, (role, message) in enumerate(self.events):
            self.db.execute("INSERT INTO transcript_events VALUES(?, ?, ?, ?)",
                            ("s", i, role, json.dumps({"message": message})))
        self.db.commit()
        return agent.observations(session, "172.19.0.3", "CT", demo=demo)

    def test_demo_requires_separate_write_call_and_result(self):
        with self.assertRaises(ValueError):
            self.check(demo=True)
        write = {"type": "toolCall", "id": "2", "name": "exec",
                 "arguments": {"command": "python3 -I /sandbox/ct.py 172.19.0.3 write CT",
                               "host": "sandbox"}}
        self.events.extend([
            ("assistant", {"content": [write]}),
            ("toolResult", {"toolName": "exec", "toolCallId": "2",
                            "details": {"status": "completed", "exitCode": 0},
                            "content": [{"text": '{"decision":"deny"}'}]}),
        ])
        raw, commands = self.check(demo=True)
        self.assertEqual(raw["write"], {"decision": "deny"})
        self.assertEqual(commands[2]["id"], "2")
        with self.assertRaises(ValueError):
            self.check()

    def test_verify_two_matching_exec_results(self):
        observed, commands = self.check()
        self.assertEqual(observed, {"panels": ["panels"], "sources": ["sources"]})
        self.assertEqual([c["id"] for c in commands], ["0", "1"])

    def test_reject_missing_or_cross_session_data(self):
        with self.assertRaises(ValueError):
            self.check("other")
        self.events.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_command_drift_or_wrong_host(self):
        args = self.events[0][1]["content"][0]["arguments"]
        for change in ({"host": "auto"}, {"env": {"x": "1"}}, {"command": "id"}, {"elevated": True}):
            with patch.dict(args, change), self.assertRaises(ValueError):
                self.check()

    def test_mismatched_or_failed_result(self):
        result = self.events[-1][1]
        for change in ({"toolCallId": "0"}, {"details": {"status": "completed", "exitCode": 1}}):
            with patch.dict(result, change), self.assertRaises(ValueError):
                self.check()

    def test_require_every_panel_and_source(self):
        task = {"dashboard_uids": ["web"]}
        state = {"dashboards": {"web": {"panels": [{"title": "ok", "datasource": {"uid": "A"}}]}},
                 "datasources": [{"uid": "A"}]}
        raw = {"panels": [{"dashboard_uid": "web", "panel": "ok", "datasource_uid": "A"}],
               "sources": ["A"]}
        check_observations(task, state, raw)
        for key in raw:
            for invalid in ([], raw[key] * 2):
                with patch.dict(raw, {key: invalid}), self.assertRaises(RuntimeError):
                    check_observations(task, state, raw)


if __name__ == "__main__":
    unittest.main()
