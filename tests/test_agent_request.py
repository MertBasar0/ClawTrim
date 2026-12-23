"""Check the operator extract without importing Unix-only live lab modules."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab import agent_request
from lab.single_projection import encode


class OperatorRequestTests(unittest.TestCase):
    def test_offline_and_archive_modes(self):
        with patch.object(agent_request, "project", side_effect=AssertionError("unexpected private access")):
            data = agent_request.check()
        self.assertEqual(data["run"], agent_request.RUN[-8:])
        self.assertEqual([row["status"] for row in data["probes"]], [403, 403, 200, 403, 403])
        with patch.object(agent_request, "project", return_value=data):
            self.assertEqual(data, agent_request.check(audit_local=True))
        with patch.object(agent_request, "project", return_value={}), self.assertRaisesRegex(RuntimeError, "transcript"):
            agent_request.check(audit_local=True)

    def test_digest_rejects_changed_explanation_without_overwriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = agent_request.check()
            data["request"]["reason"] = "A different reason that also fits the allowed format."
            path = Path(tmp) / "docs/agent-request.json"
            path.parent.mkdir()
            path.write_bytes(encode(data))
            with self.assertRaisesRegex(RuntimeError, "digest"):
                agent_request.check(Path(tmp))
            self.assertEqual(path.read_bytes(), encode(data))

    def test_scope_and_redaction(self):
        data = agent_request.check()
        for target, changes in (
            ("decision", {"source": "dashboard-test"}), ("decision", {"uses": True}),
            ("decision", {"ttl": 120}), ("decision", {"request_call": "private"}),
            ("request", {"tool": "other"}), ("request", {"ttl": 90}),
            ("request", {"dashboard": data["probes"][1]["uid"]}),
            ("request", {"reason": "short"}), ("request", {"prompt": "private"}),
            (0, {"status": 200}), (1, {"uid": data["request"]["dashboard"]}),
            (2, {"hits": 0}), (3, {"layer": "openshell"}), (4, {"write": 200}),
            (None, {"denied_tool": "other"}), (None, {"session": "private"}),
        ):
            with self.subTest(target=target, changes=changes), self.assertRaises((RuntimeError, ValueError)):
                copy = deepcopy(data)
                if isinstance(target, int):
                    copy["probes"][target].update(changes)
                elif target:
                    copy[target].update(changes)
                else:
                    copy.update(changes)
                agent_request.validate(copy)
