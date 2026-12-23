"""Check the public operator grant pair on systems without a live lab."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import operator_unused as projection


ROOT = Path(__file__).resolve().parents[1]


class OperatorUnusedTests(unittest.TestCase):
    def setUp(self):
        self.data = projection.public_data(ROOT)
        self.exit, self.expiry = self.data["cases"]

    def test_two_operator_approvals_cover_distinct_unspent_grants(self):
        self.assertEqual(self.data["mode"], "dashboard")
        self.assertEqual([c["run"] for c in self.data["cases"]], ["d0d72b64", "3ae0d207"])
        for case in self.data["cases"]:
            approval = case["request"]
            self.assertEqual((approval["source"], approval["decision"], approval["uses"]),
                             ("dashboard", "approved", 1))
            self.assertEqual((case["execs"], case["diagnosis"], case["cleanup"]["grants"]), (8, [3, 3], 0))
            self.assertIs(case["gate"]["spent"], False)
            self.assertEqual(case["host"]["status"], 403)
            self.assertEqual([p["reason"] for p in case["probes"]], ["policy_denied", "wrong-uid", "policy_denied"])
            for probe in case["probes"]:
                self.assertEqual((probe["read"]["status"], probe["write"]["status"]), (403, 403))
                self.assertEqual(probe["before"], probe["after"])
        self.assertEqual(self.exit["agent"]["watcherExitMs"], self.exit["receipt"]["revoke_at_ms"])
        self.assertLess(self.exit["gate"]["closedMs"], 90000)
        self.assertIsNone(self.expiry["agent"]["watcherExitMs"])
        self.assertGreaterEqual(self.expiry["gate"]["closedMs"], 45000)
        receipt = self.expiry["receipt"]
        self.assertGreater(self.expiry["agent"]["releaseMs"], receipt["revoke_at_ms"] + receipt["rollback_ms"])

    def reject(self, *changes):
        for path, replacement in changes:
            with self.subTest(path=path, replacement=replacement), self.assertRaises(RuntimeError):
                data = deepcopy(self.data)
                record = data
                for k in path[:-1]:
                    record = record[k]
                record[path[-1]] = replacement
                # Validate independently of the digest pin.
                projection.validate(data)

    def test_cannot_substitute_scripted_approval_or_reuse_runs(self):
        self.reject(
            (("mode",), "dashboard-test"),
            (("cases",), [self.exit]),
            (("cases",), [self.expiry, self.exit]),
            (("cases", 0, "id"), "unused-exit"),
            (("cases", 1, "run"), self.exit["run"]),
            (("cases", 1, "uid"), self.exit["other"]),
            (("cases", 0, "request", "source"), "scripted-test"),
            (("cases", 1, "request", "source"), "dashboard-test"),
            (("cases", 0, "request", "decision"), "declined"),
            (("cases", 0, "request", "uses"), True),
            (("cases", 1, "request", "ttl"), 90),
            (("cases", 1, "request", "decided"), self.expiry["request"]["requested"]),
            (("cases", 0, "execs"), 8.0),
            (("cases", 1, "diagnosis"), [3, 2]),
            (("cases", 0, "diagnosis"), [3.0, 3]),
        )

    def test_requires_the_correct_trigger_and_a_waiting_agent(self):
        self.reject(
            (("cases", 0, "agent", "watcherExitMs"), None),
            (("cases", 0, "agent", "watcherExitMs"), self.exit["agent"]["exitMs"]),
            (("cases", 1, "agent", "watcherExitMs"), self.expiry["gate"]["deadlineMs"]),
            (("cases", 0, "agent", "readyMs"), self.exit["agent"]["exitMs"]),
            (("cases", 1, "agent", "readyMs"), float("nan")),
            (("cases", 1, "agent", "boundMs"), self.expiry["agent"]["readyMs"]),
            (("cases", 0, "agent", "boundMs"), self.exit["gate"]["events"][0]["atMs"]),
            (("cases", 1, "agent", "releaseMs"), self.expiry["gate"]["deadlineMs"]),
            (("cases", 0, "receipt", "reason"), "expired"),
            (("cases", 1, "receipt", "revoke_at_ms"), 44999.9),
            (("cases", 1, "receipt", "rollback_ms"), 100),
            (("cases", 0, "gate", "closedMs"), self.exit["gate"]["deadlineMs"]),
        )

    def test_independent_probes_restore_and_cleanup_are_required(self):
        self.reject(
            (("cases", 0, "gate", "spent"), True),
            (("cases", 1, "gate", "events", 0, "result"), "allow"),
            (("cases", 0, "receipt", "restored_hash"), self.exit["receipt"]["policy_hash"]),
            (("cases", 0, "host", "status"), 200),
            (("cases", 1, "host", "checkedMs"), self.expiry["agent"]["exitMs"]),
            (("cases", 0, "probes", 1, "read", "decision"), "deny"),
            (("cases", 0, "probes", 1, "layer"), "openshell"),
            (("cases", 1, "probes", 2, "uid"), self.expiry["other"]),
            (("cases", 1, "probes", 2, "after"), self.expiry["probes"][0]["before"] + 1),
            (("cases", 1, "probes", 2, "write", "status"), 200),
            (("cases", 0, "cleanup", "grants"), False),
            (("cases", 1, "cleanup", "grants"), 1),
        )

    def test_redaction_and_pinned_extract_do_not_require_the_lab(self):
        raw = projection.encode(self.data)
        self.assertNotRegex(raw.decode("utf-8"), r"session|sandbox|challenge|prompt|instance|archive|token|"
                            r"agent:|oc-|ct-grant\.|https?://|/home/|/tmp/|\b(?:\d{1,3}\.){3}\d{1,3}\b")
        self.reject((("cases", 1, "agent", "pid"), 10), (("cases", 0, "request", "challenge"), "private"))
        with TemporaryDirectory() as tmp, patch.object(projection, "project", return_value=self.data) as private:
            root = Path(tmp)
            path = root / "docs/operator-unused.json"
            path.parent.mkdir()
            path.write_bytes(raw)
            self.assertEqual(projection.public_data(root), self.data)
            private.assert_not_called()
            self.assertEqual(projection.public_data(root, audit_local=True), self.data)
            private.assert_called_once_with(root)
            private.return_value = self.data | {"cases": [self.exit]}
            with self.assertRaisesRegex(RuntimeError, "Private operator"):
                projection.public_data(root, audit_local=True)
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
                projection.public_data(root)
            self.assertEqual(path.read_bytes(), raw + b"\n")
