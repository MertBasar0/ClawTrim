"""A temporary tool grant and a scoped dashboard grant have different checks."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from lab import dashboard, history, history_agent, history_audit, history_lease
from lab.history_client import read_history
from lab.history_replay import recording
from lab.scope_gate import Grant
from lab.single_verify import check_ticket
from test_history_lease import FileBox, SESSION, UID
import test_history_audit

OTHER = "ct-fedcba987654"


class ScopeTests(unittest.TestCase):
    @patch("lab.scope_gate.time.monotonic")
    def test_expiration_uses_original_watchdog_clock(self, clock):
        gate = Grant()
        clock.return_value = 105.
        for deadline in (False, 105., 196., float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                gate.arm(UID, 90, deadline)
            self.assertEqual(gate.take({"uid": UID}), "closed")
        gate.arm(UID, 90, 190.)
        clock.return_value = 190.
        self.assertEqual(gate.take({"uid": UID}), "expired")
        self.assertFalse(gate.consumed())
        gate.close()
        gate.arm(UID, 90, 200.)
        self.assertEqual(gate.take({"uid": OTHER}), "wrong-uid")
        self.assertFalse(gate.consumed())
        self.assertEqual(gate.take({"uid": UID}), "allow")
        self.assertTrue(gate.consumed())
        self.assertEqual(gate.take({"uid": UID}), "spent")
        gate.close()
        self.assertFalse(gate.consumed())

    def test_terminal_prompt_and_deadline_bound_to_grant(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        box, out = FileBox(root), root / "approve"

        def approve(req):
            self.assertIn("ONE history call for " + UID, req.prompt())
            self.assertNotIn("ANY visible", req.prompt())
            return req.challenge

        with history_lease.temporary(box, box.effective(), UID, SESSION, out,
                                     responder=approve, single=True) as active:
            window = json.loads((out / "window.json").read_text())
            self.assertEqual(window["uid"], UID)
            self.assertEqual(active["hash"], window["hash"])
        decision = json.loads((out / "decision.json").read_text())
        receipt = json.loads((out / "revocation.json").read_text())
        self.assertEqual(decision["uses"], 1)
        self.assertEqual(window["until"], receipt["monotonic"]["started"] + 90)
        self.assertEqual(receipt["restored_hash"], box.effective()["hash"])

    def test_decline_and_timeout_never_arm_gate(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        box = FileBox(root)
        base = box.effective()
        for name, reply in (("declined", ""), ("timeout", None)):
            out = root / name
            with history_lease.temporary(box, base, UID, SESSION, out, single=True,
                                         responder=lambda req: reply) as active:
                self.assertIsNone(active)
            self.assertEqual(box.effective(), base)
            self.assertEqual([p.name for p in out.iterdir()], ["decision.json"])
            self.assertEqual(json.loads((out / "decision.json").read_text())["decision"], name)

    def test_ticket_binds_time_target_use_and_order(self):
        window = dict(until=100., version=4, hash="abc", uid=UID)
        clock = dict(started=10., granted=11., revoking=24.)
        receipt = dict(monotonic=clock, ttl=90, version=4, policy_hash="abc")
        rows = [dict(started=t, finished=t+1.) for t in (15., 18., 21.)]
        events = [dict(at=15.1, uid=OTHER, result="wrong-uid"), dict(at=18.2, uid=UID, result="allow"),
                  dict(at=21.3, uid=UID, result="spent")]
        ticket = dict(uid=UID, started=12., until=100., closed=23., events=events)
        check_ticket(window, ticket, receipt, UID, rows, OTHER)
        for bad in (dict(uid=OTHER), dict(started=10.), dict(until=102.), dict(closed=25.),
                    dict(events=events + [events[1]]), dict(events=events[:2]),
                    dict(events=[events[0], dict(events[1], at=20.), events[2]]),
                    dict(events=[events[0], events[1], dict(events[2], result="allow")])):
            with self.subTest(bad=bad), self.assertRaises((ValueError, RuntimeError)):
                check_ticket(window, ticket | bad, receipt, UID, rows, OTHER)

    def test_gate_denial_requires_tool_allow_and_zero_server_hits(self):
        fixture = test_history_audit.HistoryAuditTests()
        fixture.setUp()
        for phase, reason in history_agent.REFUSALS.items():
            client = Mock()
            client.call.side_effect = HTTPError("mcp", 403, "", {"X-ClawTrim-Decision": reason}, None)
            obs = read_history(client, UID)
            history.verify_result(obs, fixture.truth, False, refusal=reason)
            row = deepcopy(fixture.rows[1])
            row["agent"].update(phase=phase, prompt=history_agent._prompt(fixture.command, phase),
                                observation=obs, report={"error": "incomplete"}, final='{"error":"incomplete"}')
            row.update(observation=obs, after=row["before"].copy())

            def verify(sample):
                return history_audit.verify(sample, fixture.truth, fixture.sandbox, fixture.ip,
                                            history_audit.EXPANDED, agent=True, single_stage=phase)

            self.assertEqual(verify(row)["hits"], 0)
            for bad in ({"after": {history.TOOL: 3}}, {"supervisor": fixture.rows[0]["supervisor"]},
                        {"agent": fixture.rows[1]["agent"]}, {"observation": fixture.rows[0]["observation"]}):
                with self.assertRaises(RuntimeError):
                    verify(row | bad)
        for code, header in ((403, "unexpected"), (500, "spent"), (403, "")):
            client.call.side_effect = HTTPError("mcp", code, "", {"X-ClawTrim-Decision": header}, None)
            with self.assertRaises(HTTPError):
                read_history(client, UID)


class SingleMonitorTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.monitor = dashboard.Monitor(root)
        self.addCleanup(self.monitor.close)
        job = self.monitor.single
        job.phase = "running"
        job.channel = Mock()
        job.receive(dict(type="setup", mode="dashboard", run="20261222T000000Z-single-123456ab",
                         uid=UID, other=OTHER))
        job.receive(dict(type="diagnosis", stage="before", findings=3))
        job.receive(dict(type="read", stage="before", uid=UID, layer="openshell", status=403, hits=0, write=403))

    def test_scope_and_tokens_cannot_cross_to_the_broader_flow(self):
        job = self.monitor.single
        request = dict(type="request", ttl=90, uses=1, uid=UID, challenge="APPROVE abcdef012345",
                       until=time.time() + 180)
        for invalid in (dict(uid=OTHER), dict(uses=True), dict(uses=2), dict(ttl=120)):
            with self.assertRaises(RuntimeError):
                job.receive(request | invalid)
            self.assertIsNone(job.pending)
        job.receive(request)
        self.assertNotIn("APPROVE", job.snapshot())
        token = job.pending
        self.assertFalse(self.monitor.access_action("approve", token))
        self.assertFalse(self.monitor.access_action("run"))
        self.assertFalse(self.monitor.action("run"))
        self.assertFalse(self.monitor.access_action("approve", "wrong", single=True))
        self.assertTrue(self.monitor.access_action("approve", token, single=True))
        self.assertFalse(self.monitor.access_action("approve", token, single=True))
        job.channel.sendall.assert_called_once()

    def test_recordings_are_separate(self):
        for single, kind in ((False, "single"), (True, "history")):
            with self.assertRaisesRegex(RuntimeError, "Invalid history name"):
                recording(self.monitor.root, f"20261222T000000Z-{kind}-123456ab", single=single)
