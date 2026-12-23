"""Replay projection tests using only temporary files and a stubbed offline audit."""
from datetime import datetime
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab.history import TOOL
from lab.history_replay import recording

RUN = "20261221T075229Z-history-1234abcd"
NEXT = "20261221T075608Z-history-4567cdef"
LATE = "20261221T075612Z-history-11111111"


def save(root, name, obj):
    (root / (name + ".json")).write_text(json.dumps(obj))


def bundle(root, name=RUN, decision="approved", mode="scripted-test"):
    path = root / name
    (path / "approval").mkdir(parents=True)
    summary = {"mode": mode, "decision": decision, "uid": "ct-123456789abc",
               "diagnosis": [{"findings": 3}, {"findings": 3}], "private": "secret"}
    approval = {"session": "agent:clawtrim:history-" + "a" * 32, "sandbox": "oc-local",
                "policy_hash": "b" * 64, "version": 3, "ttl": 90, "challenge": "secret",
                "requested": "2026-12-21T08:00:04Z", "decided": "2026-12-21T08:00:05Z"}
    save(path, "approval/decision", approval)

    def trace(seconds):
        return {"supervisor": [f"[{1797840000 + seconds}.100] secret"]}

    save(path, "diagnosis-before-verification", trace(1))
    save(path, "diagnosis-after-verification", trace(26))
    for stage, seconds, version in (("before", 2, 3), ("during", 8, 4), ("after", 22, 5)):
        allowed = stage == "during"
        if decision != "approved":
            if allowed:
                continue
            version = 3
        save(path, stage, {**trace(seconds), "agent": {"prompt": "secret"},
                           "policy": {"version": version, "hash": ("c" if allowed else "b") * 64},
                           "before": {TOOL: 3}, "after": {TOOL: 3 + int(allowed)},
                           "guard": {"http_status": 403}, "observation": {"http_status": 200 if allowed else 403}})
    if decision == "approved":
        summary["result"] = {"versions": [
            {"version": n, "message": f"Change {n}", "created": f"2026-12-21T07:52:0{n}Z"}
            for n in (3, 2)]}
        summary["revocation"] = {
            "started": "2026-12-21T08:00:06Z", "granted": "2026-12-21T08:00:07Z", "ttl": 90,
            "version": 4, "policy_hash": "c" * 64, "revoke_at_ms": 3200, "rollback_ms": 1111,
            "reason": "completed", "revoked": "2026-12-21T08:00:10.311Z",
            "restored_hash": "b" * 64, "restored_version": 5,
        }
    save(path, "summary", summary)
    return path


class PlaybackTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.audit = self.enterContext(patch("lab.history_replay.history_verify.verify", side_effect=self.verify))

    @staticmethod
    def verify(path):
        if (path / "failure.json").exists():
            raise RuntimeError("Failed audit")
        return json.loads((path / "summary.json").read_text())

    def test_replays_measurements_and_actual_deadlines_without_raw_evidence(self):
        path = bundle(self.root)
        events = recording(self.root)
        self.audit.assert_called_once_with(path)
        self.assertEqual([e["type"] for e in events], [
            "setup", "diagnosis", "read", "request", "decision", "active",
            "read", "revoking", "revoked", "read", "diagnosis", "closed"])
        self.assertEqual(events, sorted(events, key=lambda e: e["ts"]))
        self.assertEqual(events[0]["run"], RUN)
        self.assertEqual(events[0]["mode"], "scripted-test")
        self.assertEqual(events[3]["until"], 1797840184)
        self.assertNotIn("reason", events[3])
        self.assertEqual(events[5]["ts"], 1797840007)
        self.assertEqual(events[5]["until"], 1797840096)
        self.assertAlmostEqual(events[7]["ts"], 1797840009.2)
        self.assertEqual(events[8]["ts"], datetime.fromisoformat("2026-12-21T08:00:10.311Z").timestamp())
        self.assertEqual(events[8]["rollbackMs"], 1111)
        reads = [e for e in events if e["type"] == "read"]
        self.assertEqual([(r["status"], r["hits"], r["write"]) for r in reads],
                         [(403, 0, 403), (200, 1, 403), (403, 0, 403)])
        self.assertEqual(reads[1]["versions"], self.verify(path)["result"]["versions"])
        self.assertEqual([r["stage"] for r in reads if "versions" in r], ["during"])
        self.assertTrue(events[-1]["verified"])
        self.assertNotIn("secret", json.dumps(events))

    def test_single_request_replay_keeps_exact_text_and_omits_the_call_id(self):
        name = RUN.replace("-history-", "-single-")
        path = bundle(self.root, name, "declined", "dashboard")
        report = self.verify(path) | {"other": "ct-aaaaaaaaaaaa"}
        approval = json.loads((path / "approval/decision.json").read_text())
        reason = 'Compare the latest "rollout" changes.  Show both revisions.'
        with patch("lab.single_verify.verify", return_value=report):
            legacy = recording(self.root, name, single=True)
            self.assertNotIn("reason", legacy[3])
            save(path, "approval/decision", dict(approval, reason=reason, request_call="secret"))
            events = recording(self.root, name, single=True)
            self.assertEqual(events[3], dict(legacy[3], reason=reason))
            self.assertNotIn("secret", json.dumps(events))
            save(path, "approval/decision", dict(approval, reason=reason + "\n", request_call="secret"))
            with self.assertRaises(ValueError):
                recording(self.root, name, single=True)

    def test_unapproved_runs_require_an_explicit_name_and_never_show_a_grant(self):
        bundle(self.root, NEXT, "timeout", "terminal")
        bundle(self.root, LATE, "declined", "dashboard")
        self.assertEqual(recording(self.root), [])
        for name, decision in ((NEXT, "timeout"), (LATE, "declined")):
            events = recording(self.root, name)
            self.assertEqual(events[4]["decision"], decision)
            self.assertEqual([e["type"] for e in events], [
                "setup", "diagnosis", "read", "request", "decision", "read", "diagnosis", "closed"])
            self.assertEqual([r["status"] for r in events if r["type"] == "read"], [403, 403])

    def test_discovery_requires_a_verified_approval_and_named_failures_raise(self):
        self.assertEqual(recording(self.root / "missing"), [])
        bundle(self.root)
        newer = bundle(self.root, NEXT, mode="dashboard-test")
        (self.root / LATE).mkdir()
        selected = recording(self.root)[0]
        self.assertEqual(selected["run"], NEXT)
        self.assertEqual(selected["mode"], "dashboard-test")
        save(newer, "failure", {})
        self.assertEqual(recording(self.root)[0]["run"], RUN)
        with self.assertRaisesRegex(RuntimeError, "Failed audit"):
            recording(self.root, NEXT)

    def test_no_traversal_or_symlinked_receipts(self):
        path = bundle(self.root)
        (self.root / NEXT).symlink_to(path, target_is_directory=True)
        (path / "approval/other.json").symlink_to(path / "summary.json")
        for name in (NEXT, RUN, "../" + RUN, RUN + "/approval", str(path)):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                recording(self.root, name)
        self.assertEqual(recording(self.root), [])
        self.audit.assert_not_called()

    def test_rejects_changed_or_oversized_evidence(self):
        path = bundle(self.root)

        def change(path):
            save(path, "extra", {})
            return self.verify(path)

        self.audit.side_effect = change
        with self.assertRaisesRegex(RuntimeError, "changed"):
            recording(self.root, RUN)
        with (path / "large.json").open("wb") as stream:
            stream.truncate(5 * 1024 * 1024)
        self.audit.reset_mock()
        self.assertEqual(recording(self.root), [])
        self.audit.assert_not_called()

    def test_rejects_unbounded_preview_and_inverted_measurement_times(self):
        path = bundle(self.root)
        summary = self.verify(path)
        summary["result"]["versions"][0]["message"] = "a" * 17000
        save(path, "summary", summary)
        with self.assertRaises(RuntimeError):
            recording(self.root, RUN)
        save(path, "diagnosis-after-verification", {"supervisor": ["[100.05] secret"]})
        with self.assertRaisesRegex(RuntimeError, "event times"):
            recording(self.root, RUN)
        self.assertEqual(recording(self.root), [])
