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
from lab.single_verify import check_request, check_ticket, check_unused
from lab.unused_run import task_for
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

    @patch("lab.single_verify._events")
    def test_request_reason_and_call_are_bound_even_after_a_decline(self, replay):
        reason = "Compare the latest rollout revisions."
        request = dict(tool=history.TOOL, dashboard=UID, reason=reason)
        legacy = dict(commands=[{"id": "before-call"}], report={"error": "incomplete"})
        turn = dict(legacy, request_version=1, report={"request": request})
        report = dict(decision="declined", uid=UID)
        base = dict(uid=UID, added=[history.TOOL], ttl=90, uses=1)
        decision = dict(base, reason=reason, request_call="before-call")
        event = dict(type="request", uid=UID, reason=reason, ttl=90, uses=1)
        check_request(None, report, legacy, base)
        replay.assert_not_called()
        replay.return_value = [event]
        check_request(None, report, turn, decision)
        for changed in (dict(reason="Different recorded explanation."), dict(request_call="other-call"),
                        dict(uid=OTHER), dict(added=["create_folder"])):
            with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                check_request(None, report, turn, decision | changed)
        for missing in (base, dict(base, reason=reason), dict(base, request_call="before-call")):
            with self.subTest(missing=missing), self.assertRaises(RuntimeError):
                check_request(None, report, turn, missing)
        for unexpected in (decision, dict(base, reason=None), dict(base, request_call=None)):
            with self.subTest(unexpected=unexpected), self.assertRaises(RuntimeError):
                check_request(None, report, legacy, unexpected)
        for scenario in ("exit", "expiry"):
            with self.subTest(scenario=scenario), self.assertRaises(RuntimeError):
                check_request(None, dict(report, scenario=scenario), turn, decision)
        for altered in ([], [event, event], [dict(event, reason="Different recorded explanation.")],
                        [dict(event, uid=OTHER)], [dict(event, ttl=91)], [dict(event, uses=2)]):
            replay.return_value = altered
            with self.subTest(events=altered), self.assertRaises(RuntimeError):
                check_request(None, report, turn, decision)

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

    def test_unused_receipt_requires_an_idle_turn_and_independent_denials(self):
        token = "b" * 32
        command, prompt = task_for(token)
        turn = dict(token=token, session_key=SESSION, session="same", prompt=prompt, provider="ollama",
                    model=history_agent.agent.MODEL, sandboxed=True, stop="stop", tools=dict(tools=["exec"], calls=1),
                    exit_code=0, commands=[dict(command=command, host="sandbox", exit_code=0, id="idle")],
                    final=json.dumps({"idle": token}), observation={"idle": token}, seq=[9, 10, 11, 12],
                    ready=20., release=22., exit=24.)
        rows = [dict(started=t, finished=t + 1, before={history.TOOL: 2},
                     agent=dict(commands=[dict(id=str(t))], seq=[seq, seq+3]))
                for t, seq in [(5., 1), (13., 5), (64., 13)]]
        host = dict(uid=UID, counts={history.TOOL: 2}, checked=63., result=dict(
            calls=[dict(tool=history.TOOL, decision="deny", detail="closed")],
            http_status=403, blocked=dict(layer="clawtrim", reason="closed")))
        event = dict(result="wrong-uid", uid=OTHER, at=13.5)
        for scenario, ttl, reason, trigger in (("exit", 90, "agent-exit", 23.), ("expiry", 45, "expired", 55.)):
            clock = dict(started=10., granted=11., revoking=trigger, revoked=trigger + 1)
            receipt = dict(monotonic=clock, agent_bound=16., ttl=ttl, reason=reason, policy_hash="abc",
                           version=4, revoke_at_ms=(trigger - 10) * 1000)
            if scenario == "exit":
                receipt.update(agent_exit=trigger)
            else:
                turn.update(release=57., exit=59.)
            report = dict(session="same", uid=UID, other=OTHER, scenario=scenario, revocation=receipt,
                          unused=dict(reason=reason, uid=UID, spent=False, remaining=0, hits=0, status=403,
                                      layer="clawtrim", revokeAtMs=receipt["revoke_at_ms"],
                                      closedMs=receipt["revoke_at_ms"] + 100))
            files = {"idle-agent": turn, "approval/host": host,
                     "approval/window": dict(until=10 + ttl, uid=UID, hash="abc", version=4),
                     "approval/gate": dict(started=12., closed=trigger + .1, until=10 + ttl,
                                           uid=UID, spent=False, events=[event])}

            def verify(bundle):
                check_unused(bundle.__getitem__, report, dict(session=SESSION), rows)

            verify(files)
            for key, changed in (("idle-agent", dict(release=24.)), ("idle-agent", dict(session="new")),
                                 ("approval/gate", dict(spent=True)), ("approval/gate", dict(closed=trigger - 1)),
                                 ("approval/host", dict(checked=21.)), ("approval/host", dict(counts={history.TOOL: 3})),
                                 ("approval/window", dict(until=101.))):
                with self.subTest(scenario=scenario, changed=changed), self.assertRaises(RuntimeError):
                    verify(files | {key: files[key] | changed})
            report["unused"]["hits"] = False
            with self.assertRaises(RuntimeError):
                verify(files)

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
                       reason="Compare the latest rollout revisions.", until=time.time() + 180)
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
