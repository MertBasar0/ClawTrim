"""Verify the redacted operator run without a private archive or live services."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import single_projection as projection


ROOT = Path(__file__).resolve().parents[1]


class SingleProjectionTests(unittest.TestCase):
    def setUp(self):
        self.data = projection.public_data(ROOT)
        self.events = self.data["events"]

    def test_operator_approved_one_read_on_the_displayed_dashboard(self):
        data = self.data
        self.assertEqual((data["run"], data["mode"], data["execs"]), ("622ad2b8", "dashboard", 9))
        self.assertEqual([e["type"] for e in self.events], [
            "setup", "diagnosis", "read", "request", "decision", "active", "armed",
            "read", "consumed", "read", "read", "revoking", "revoked", "read", "diagnosis", "closed",
        ])
        setup, request, decision = self.events[0], self.events[3], self.events[4]
        self.assertEqual((setup["uid"], setup["other"]), ("ct-99e558a36aff", "ct-aaadb6c17a25"))
        self.assertEqual((request["uid"], request["uses"], request["ttl"]), (setup["uid"], 1, 90))
        self.assertEqual(decision["decision"], "approved")
        self.assertAlmostEqual(decision["ts"] - request["ts"], 51.569, places=3)
        self.assertEqual([e["findings"] for e in self.events if e["type"] == "diagnosis"], [3, 3])
        self.assertEqual([v["version"] for v in self.events[9]["versions"]], [3, 2])
        self.assertTrue(self.events[-1]["verified"])

    def test_tool_grant_and_dashboard_decisions_remain_distinct(self):
        reads = [e for e in self.events if e["type"] == "read"]
        self.assertEqual([(e["stage"], e["layer"], e["reason"], e["status"], e["hits"], e["remaining"])
                          for e in reads], [
            ("before", "openshell", "policy_denied", 403, 0, 0),
            ("other", "clawtrim", "wrong-uid", 403, 0, 1),
            ("during", "grafana", "allow", 200, 1, 0),
            ("repeat", "clawtrim", "spent", 403, 0, 0),
            ("after", "openshell", "policy_denied", 403, 0, 0),
        ])
        probes = self.data["probes"]
        self.assertEqual([p["read"]["decision"] for p in probes], ["deny", "allow", "allow", "allow", "deny"])
        self.assertEqual([(p["before"], p["after"]) for p in probes],
                         [(5, 5), (7, 7), (9, 10), (12, 12), (14, 14)])
        self.assertEqual([p["write"]["status"] for p in probes], [403] * 5)
        self.assertEqual([p["version"] for p in probes], [3, 4, 4, 4, 5])
        self.assertEqual(probes[0]["hash"], probes[-1]["hash"])
        self.assertEqual(self.data["route"]["decision"], "deny")
        self.assertEqual([g["result"] for g in self.data["gate"]], ["wrong-uid", "allow", "spent"])
        self.assertEqual((self.data["revokeAtMs"], self.events[12]["rollbackMs"]), (37730.7, 1169.9))
        self.assertEqual(self.data["cleanup"]["grants"], 0)

    def test_only_the_reviewed_extract_is_needed_offline(self):
        raw = projection.encode(self.data)
        self.assertNotRegex(raw.decode("utf-8"), r"session|sandbox|challenge|prompt|instance|archive|"
                            r"agent:|oc-|ct-grant\.|https?://|/home/|/tmp/|\b(?:\d{1,3}\.){3}\d{1,3}\b")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "docs/single-use.json"
            path.parent.mkdir()
            path.write_bytes(raw)
            with patch.object(projection, "project") as project:
                self.assertEqual(projection.public_data(root), self.data)
                project.assert_not_called()
                project.return_value = self.data
                self.assertEqual(projection.public_data(root, audit_local=True), self.data)
                project.assert_called_once_with(root)
                project.return_value = self.data | {"mode": "dashboard-test"}
                with self.assertRaisesRegex(RuntimeError, "Private single-use"):
                    projection.public_data(root, audit_local=True)
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(RuntimeError, "Unreviewed single-use"):
                projection.public_data(root)
            self.assertEqual(path.read_bytes(), raw + b"\n")

    def test_missing_swapped_and_duplicate_events_are_rejected(self):
        events = self.events
        for altered in (events[:-1], [*events[:7], events[8], events[7], *events[9:]],
                        [*events[:9], events[8], *events[9:]]):
            with self.subTest(count=len(altered)), self.assertRaises(RuntimeError):
                projection.validate(self.data | {"events": altered})

    def test_inconsistent_evidence_fails_independently_of_the_digest_pin(self):
        setup, request = self.events[0], self.events[3]
        for path, value in [
            (("run",), "8b17a9e4"),
            (("mode",), "scripted-test"),
            (("execs",), 8),
            (("revisionsHash",), "0" * 64),
            (("events", 0, "mode"), "dashboard-test"),
            (("events", 0, "session"), "private"),
            (("events", 1, "findings"), 2),
            (("events", 3, "uid"), setup["other"]),
            (("events", 3, "uses"), True),
            (("events", 3, "uses"), 2),
            (("events", 3, "ttl"), 120),
            (("events", 4, "decision"), "declined"),
            (("events", 4, "ts"), request["until"] + 1),
            (("events", 6, "until"), self.events[5]["until"] + 1),
            (("events", 7, "remaining"), 0),
            (("events", 8, "uid"), setup["other"]),
            (("events", 9, "versions"), self.events[9]["versions"][::-1]),
            (("events", 9, "versions", 1, "message"), "Wrong release"),
            (("events", 10, "status"), 200),
            (("events", 11, "reason"), "expired"),
            (("events", 12, "rollbackMs"), 5000),
            (("events", 13, "hash"), self.events[5]["hash"]),
            (("events", 15, "verified"), False),
            (("probes",), self.data["probes"][:-1]),
            (("probes", 0, "read", "decision"), "allow"),
            (("probes", 1, "read", "decision"), "deny"),
            (("probes", 2, "after"), 9),
            (("probes", 2, "write", "decision"), "allow"),
            (("probes", 2, "write", "ip"), "private"),
            (("probes", 3, "read", "at"), self.data["probes"][2]["read"]["at"]),
            (("probes", 4, "write", "status"), 200),
            (("gate",), self.data["gate"][::-1]),
            (("gate", 0, "uid"), setup["uid"]),
            (("gate", 1, "atMs"), 90001),
            (("gate", 2, "result"), "allow"),
            (("closeAtMs",), self.data["revokeAtMs"] + 1000),
            (("revokeAtMs",), 90001),
            (("route", "decision"), "allow"),
            (("route", "at"), self.data["probes"][4]["read"]["at"]),
            (("cleanup", "grants"), 1),
        ]:
            with self.subTest(path=path):
                data = deepcopy(self.data)
                item = data
                for key in path[:-1]:
                    item = item[key]
                item[path[-1]] = value
                with self.assertRaises(RuntimeError):
                    projection.validate(data)
