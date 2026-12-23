"""Check the live exercise routes and audit handoff without launching a real lab."""
from io import BytesIO
import json
import time
import unittest
from unittest.mock import MagicMock, patch

from lab import history_monitor
from tests import test_dashboard


RUN = "20261223T000000Z-single-123456ab"
UID = "ct-123456789abc"
OTHER = "ct-000000000000"
CHALLENGE = "APPROVE 0123456789ab"


def events(scenario):
    reason = "expired" if scenario == "expiry" else "agent-exit"
    probe = dict(type="read", uid=UID, layer="openshell", status=403, hits=0, write=403, hash="a" * 64)
    return [
        dict(type="setup", mode="dashboard", run=RUN, uid=UID, other=OTHER, scenario=scenario),
        dict(type="diagnosis", stage="before", findings=3),
        dict(probe, stage="before"),
        dict(type="request", until=time.time() + 180, uses=1, uid=UID, challenge=CHALLENGE,
             ttl=45 if scenario == "expiry" else 90),
        dict(type="decision", decision="approved"),
        dict(type="active"),
        dict(type="armed"),
        dict(probe, stage="other", uid=OTHER, layer="clawtrim", hash="b" * 64),
        dict(type="waiting"),
        dict(type="revoking", reason=reason),
        dict(type="revoked", reason=reason),
        dict(type="unused", reason=reason, uid=UID, spent=False, remaining=0, hits=0, status=403,
             layer="clawtrim", revokeAtMs=45001 if scenario == "expiry" else 5300,
             closedMs=45002 if scenario == "expiry" else 5301),
        dict(probe, stage="after"),
        dict(type="diagnosis", stage="after", findings=3),
        dict(type="closed", verified=True),
    ]


class SingleMonitorTests(unittest.TestCase):
    def setUp(self):
        self.http = test_dashboard.HttpTests()
        self.http.setUp()
        self.addCleanup(self.http.doCleanups)
        self.monitor = self.http.monitor
        self.addCleanup(self.monitor.close)
        self.job = self.monitor.single
        self.host, child = MagicMock(), MagicMock()
        child.fileno.return_value = 21
        self.enterContext(patch.object(history_monitor.socket, "socketpair", return_value=(self.host, child)))
        self.popen = self.enterContext(patch.object(history_monitor.subprocess, "Popen"))
        self.process = self.popen.return_value.__enter__.return_value
        self.audit = self.enterContext(patch.object(history_monitor, "recording", return_value=[]))

    def post(self, path, **headers):
        return self.http.request("/api/" + path, "POST", self.http.headers | headers).status

    def exercise(self, scenario, rows, *, code=0, mismatch=False):
        self.process.wait.return_value = code
        self.host.makefile.return_value = BytesIO(b"".join(json.dumps(e).encode() + b"\n" for e in rows))
        self.audit.return_value = [dict(e) for e in rows]
        del self.audit.return_value[3]["challenge"]
        if mismatch:
            self.audit.return_value[-2]["findings"] = 0
        self.assertEqual(self.post("single/run-" + scenario), 202)
        self.job.worker.join(timeout=3)
        self.assertFalse(self.job.worker.is_alive())
        self.assertIsNone(self.job.channel)
        self.assertIsNone(self.job.pending)
        return json.loads(self.http.request("/api/single/state").read())

    def test_exercise_routes_are_local_empty_and_exclusive(self):
        for action in ("run-exit", "run-expiry"):
            path = "single/" + action
            self.assertEqual(self.post("history/" + action), 404)
            self.assertFalse(self.monitor.access_action(action))
            self.assertEqual(self.post(path + "?ttl=120"), 404)
            for changes in ({"X-ClawTrim": "0"}, {"Origin": "http://example.test"}, {"Content-Length": "2"}):
                self.assertEqual(self.post(path, **changes), 403)
            for blocker in (self.monitor, self.monitor.access, self.job):
                with patch.object(blocker, "phase", "running"):
                    self.assertEqual(self.post(path), 409)
        self.popen.assert_not_called()

    def test_approval_matches_scenario_and_token_once(self):
        self.job.scenario = "expiry"
        self.job.phase = "running"
        self.job.channel = self.host
        with self.assertRaises(RuntimeError):
            self.job.receive(events("exit")[0])
        for event in events("expiry")[:3]:
            self.job.receive(event)
        for invalid in ({"ttl": 90}, {"ttl": 45.0}, {"uses": 2}, {"uid": OTHER},
                        {"reason": "I need the dashboard history."}):
            with self.assertRaises(RuntimeError):
                self.job.receive(events("expiry")[3] | invalid)
            self.assertIsNone(self.job.pending)
        self.job.receive(events("expiry")[3])
        wire = self.http.request("/api/single/events").read()
        self.assertNotIn(CHALLENGE.encode(), wire)
        state = json.loads(wire.removeprefix(b"data: "))
        self.assertEqual(state["scenario"], "expiry")
        headers = {"X-ClawTrim-Request": state["pending"]}
        self.assertEqual(self.post("history/approve", **headers), 409)
        self.assertEqual(self.post("single/run-exit"), 409)
        self.assertEqual(self.post("single/approve"), 409)
        self.host.sendall.assert_not_called()
        self.assertEqual(self.post("single/approve", **headers), 202)
        self.assertEqual(self.post("single/approve", **headers), 409)
        self.host.sendall.assert_called_once()
        self.assertEqual(json.loads(self.host.sendall.call_args.args[0]), {"answer": CHALLENGE})

    def test_normal_single_run_requires_valid_reason_before_approval_opens(self):
        self.job.phase = "running"
        self.job.channel = self.host
        setup, diagnosis, read, request = events("normal")[:4]
        for event in (setup, diagnosis, read):
            self.job.receive(event)
        self.assertEqual(self.job.scenario, "normal")
        reason = 'Inspect "<b>history</b>" to explain the rollout.'
        for invalid in ({}, {"reason": None}, {"reason": 21}, {"reason": "x" * 19}, {"reason": "x" * 241},
                        {"reason": " " + reason}, {"reason": reason + "\n"}, {"reason": reason + "\x1b"},
                        {"reason": reason + "ü"}, {"reason": reason, "tool": "create_folder"},
                        {"reason": reason, "request_call": "private-call-id"}):
            with self.subTest(invalid=invalid), self.assertRaises((RuntimeError, ValueError)):
                self.job.receive(request | invalid)
            state = json.loads(self.job.snapshot())
            self.assertIsNone(state["pending"])
            self.assertIsNone(self.job.challenge)
            self.assertEqual(len(state["events"]), 3)
            self.assertEqual(self.post("single/approve"), 409)
        self.host.sendall.assert_not_called()
        self.job.receive(request | {"reason": reason})
        state = json.loads(self.job.snapshot())
        self.assertTrue(state["pending"])
        self.assertEqual(state["events"][-1]["reason"], reason)
        self.assertNotIn(CHALLENGE, self.job.snapshot())

    def test_unused_is_replayable_only_after_verified_close(self):
        for scenario in ("exit", "expiry"):
            state = self.exercise(scenario, events(scenario))
            self.assertEqual((state["scenario"], state["phase"], state["saved"]), (scenario, "unused", True))
            self.assertIsNone(state["error"])
            self.assertFalse(self.job.saved)
            launch = self.popen.call_args
            self.assertEqual(launch.args[0], ("bash", "lab/isolated", "bash", "lab/scope.sh",
                                              "--dashboard-" + scenario, "21"))
            self.assertEqual(launch.kwargs["pass_fds"], (21,))
            self.audit.assert_called_with(self.monitor.root / "evidence", run=RUN, single=True)

    def test_exercise_and_failures_preserve_normal_replay(self):
        self.job.saved = [{"type": "setup", "run": "earlier"}]
        self.assertEqual(self.exercise("exit", events("exit"))["phase"], "unused")
        with patch("builtins.print"):
            for options in ({"code": 1}, {"mismatch": True}):
                state = self.exercise("expiry", events("expiry"), **options)
                self.assertEqual(state["phase"], "failed")
                self.assertTrue(state["error"])
                self.assertEqual(state["events"][-1]["type"], "closed")
        self.assertEqual(self.post("single/restore"), 202)
        self.assertEqual(self.job.events[0]["run"], "earlier")
        self.assertEqual(self.job.scenario, "normal")

    def test_partial_or_contradictory_receipts_cannot_count_as_unused(self):
        with patch("builtins.print"):
            for index, bad in ((10, {"reason": "expired"}), (11, {"spent": True}), (11, {"status": 200}),
                               (11, {"uid": OTHER}), (11, {"hits": 1}), (11, {"closedMs": 4500}),
                               (11, {"hits": False}), (12, {"layer": "clawtrim"}),
                               (12, {"hash": "b" * 64}), (14, {"verified": False})):
                with self.subTest(index=index, bad=bad):
                    rows = events("exit")
                    rows[index].update(bad)
                    self.assertEqual(self.exercise("exit", rows)["phase"], "failed")
            for omitted in ("unused", "closed", "revoked", "revoking", "waiting"):
                rows = [e for e in events("expiry") if e["type"] != omitted]
                self.assertEqual(self.exercise("expiry", rows)["phase"], "failed")

    def test_decline_issues_no_grant(self):
        rows = events("expiry")
        rows[4]["decision"] = "declined"
        self.assertEqual(self.exercise("expiry", rows[:5] + rows[-3:])["phase"], "declined")
