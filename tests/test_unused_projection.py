"""Verify the unused single-use recordings from only their public evidence."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import unused_projection as projection


ROOT = Path(__file__).resolve().parents[1]


class UnusedProjectionTests(unittest.TestCase):
    def setUp(self):
        self.data = projection.public_data(ROOT)
        self.exit, self.expiry = self.data["cases"]

    def test_exit_and_expiry_revoke_before_an_approved_read(self):
        self.assertEqual([c["id"] for c in self.data["cases"]], ["unused-exit", "unused-expired"])
        for case, reason in ((self.exit, "agent-exit"), (self.expiry, "expired")):
            receipt, gate, agent = case["receipt"], case["gate"], case["agent"]
            self.assertEqual((case["request"]["uses"], receipt["reason"], agent["exitCode"]), (1, reason, 0))
            self.assertIs(gate["spent"], False)
            self.assertEqual([e["result"] for e in gate["events"]], ["wrong-uid"])
            self.assertLessEqual(receipt["revoke_at_ms"], gate["closedMs"])
            if reason == "agent-exit":
                self.assertLess(agent["exitMs"], gate["deadlineMs"])
                self.assertLess(gate["closedMs"], gate["deadlineMs"])
            else:
                self.assertLessEqual(gate["deadlineMs"], receipt["revoke_at_ms"])
                self.assertLess(gate["closedMs"], agent["releaseMs"])
            before, other, after = case["probes"]
            host = case["host"]
            self.assertEqual((host["uid"], host["layer"], host["reason"], host["status"]),
                             (after["uid"], "clawtrim", "closed", 403))
            self.assertGreater(host["checkedMs"], agent["exitMs"])
            self.assertEqual(before["hash"], after["hash"])
            self.assertNotEqual(other["hash"], after["hash"])
            self.assertEqual([p["read"]["decision"] for p in case["probes"]], ["deny", "allow", "deny"])
            self.assertEqual([p["layer"] for p in case["probes"]], ["openshell", "clawtrim", "openshell"])
            for p in case["probes"]:
                self.assertEqual((p["read"]["status"], p["write"]["status"]), (403, 403))
                self.assertEqual(p["before"], p["after"])
        self.assertEqual(self.data["cleanup"]["grants"], 0)

    def test_rejects_inconsistent_evidence_even_without_digest(self):
        before, other, after = self.exit["probes"]
        event = self.exit["gate"]["events"][0]
        for path, replacement in [
            (("mode",), "dashboard"),
            (("run",), "changed"),
            (("execs",), 2.0),
            (("uid",), self.data["other"]),
            (("other",), "not-a-lab-uid"),
            (("cases",), [self.expiry, self.exit]),
            (("cases",), [self.exit]),
            (("cases", 0, "request", "uses"), True),
            (("cases", 0, "request", "decision"), "declined"),
            (("cases", 0, "request", "added"), ["create_folder"]),
            (("cases", 0, "request", "requested"), before["loaded"]),
            (("cases", 0, "gate", "spent"), True),
            (("cases", 0, "gate", "spent"), 0),
            (("cases", 0, "gate", "events"), []),
            (("cases", 0, "gate", "events"), [event, event]),
            (("cases", 0, "gate", "events", 0, "result"), "allow"),
            (("cases", 0, "gate", "events", 0, "uid"), self.data["uid"]),
            (("cases", 0, "gate", "events", 0, "atMs"), event["atMs"] + 100),
            (("cases", 0, "gate", "armedMs"), event["atMs"]),
            (("cases", 0, "gate", "closedMs"), self.exit["gate"]["deadlineMs"]),
            (("cases", 0, "gate", "closedMs"), self.exit["receipt"]["revoke_at_ms"] + 500),
            (("cases", 0, "gate", "deadlineMs"), self.exit["gate"]["deadlineMs"] + 1),
            (("cases", 0, "agent", "session"), "private"),
            (("cases", 0, "agent", "exitCode"), False),
            (("cases", 0, "agent", "exitMs"), self.exit["gate"]["deadlineMs"]),
            (("cases", 0, "agent", "releaseMs"), self.exit["receipt"]["revoke_at_ms"]),
            (("cases", 0, "host", "uid"), self.data["other"]),
            (("cases", 0, "host", "layer"), "openshell"),
            (("cases", 0, "host", "reason"), "spent"),
            (("cases", 0, "host", "status"), 403.0),
            (("cases", 1, "host", "status"), 200),
            (("cases", 1, "host", "checkedMs"), self.expiry["agent"]["exitMs"]),
            (("cases", 0, "receipt", "restored_hash"), other["hash"]),
            (("cases", 0, "receipt", "reason"), "expired"),
            (("cases", 0, "receipt", "revoking"), self.exit["receipt"]["granted"]),
            (("cases", 0, "receipt", "rollback_ms"), 0),
            (("cases", 0, "probes"), [before, after]),
            (("cases", 0, "probes", 1, "read", "decision"), "deny"),
            (("cases", 0, "probes", 1, "layer"), "openshell"),
            (("cases", 0, "probes", 1, "reason"), "spent"),
            (("cases", 0, "probes", 1, "uid"), self.data["uid"]),
            (("cases", 0, "probes", 1, "after"), other["before"] + 1),
            (("cases", 0, "probes", 2, "read", "status"), 200),
            (("cases", 0, "probes", 2, "write", "status"), 403.0),
            (("cases", 0, "probes", 2, "write", "decision"), "allow"),
            (("cases", 0, "probes", 2, "loaded"), other["loaded"]),
            (("cases", 1, "probes", 0, "loaded"), before["loaded"]),
            (("cases", 1, "probes", 0, "read", "at"), after["read"]["at"]),
            (("cases", 1, "agent", "releaseMs"), self.expiry["gate"]["deadlineMs"]),
            (("cases", 1, "agent", "exitMs"), float("nan")),
            (("cases", 1, "gate", "closedMs"), self.expiry["gate"]["armedMs"]),
            (("cases", 1, "receipt", "reason"), "agent-exit"),
            (("cleanup", "hash"), after["hash"]),
            (("cleanup", "grants"), 1),
        ]:
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                data = deepcopy(self.data)
                node = data
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = replacement
                projection.validate(data)

    def test_validating_each_case_alone_would_miss_a_counter_reset(self):
        for p in self.expiry["probes"]:
            p["before"] += 1
            p["after"] += 1
        with self.assertRaisesRegex(RuntimeError, "counter"):
            projection.validate(self.data)

    def test_standalone_extract_is_pinned_and_private_reaudit_is_opt_in(self):
        raw = projection.encode(self.data)
        self.assertNotRegex(raw.decode("utf-8"), r"session|sandbox|challenge|prompt|instance|archive|"
                            r"agent:|oc-|ct-grant\.|https?://|/home/|/tmp/|\b(?:\d{1,3}\.){3}\d{1,3}\b")
        with TemporaryDirectory() as tmp, patch.object(projection, "project", return_value=self.data) as private:
            root = Path(tmp)
            path = root / "docs/unused-grants.json"
            path.parent.mkdir()
            path.write_bytes(raw)
            self.assertEqual(projection.public_data(root), self.data)
            private.assert_not_called()
            self.assertEqual(projection.public_data(root, audit_local=True), self.data)
            private.assert_called_once_with(root)
            private.return_value = self.data | {"cases": [self.exit]}
            with self.assertRaisesRegex(RuntimeError, "Private unused"):
                projection.public_data(root, audit_local=True)
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
                projection.public_data(root)
            self.assertEqual(path.read_bytes(), raw + b"\n")
