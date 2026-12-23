"""Offline lease checks. Use a local pseudo-terminal, clock, pipe and forked watchdog."""
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from lab import history_lease as lease
from lab.export_replay import ROOT, SEARCH


UID = "ct-123456789abc"
SESSION = "agent:clawtrim:history-" + "a" * 32
REASON = "I need both revisions to explain the rollout."


def request_turn(ip):
    access = ROOT / "evidence" / SEARCH / "minimum-access.json"
    error = json.loads(access.read_text())["reads"][1]["error"]
    return dict(phase="before", request_version=1, session_key=SESSION, passed=True,
                commands=[dict(id="denied-1", command=f"python3 -I /sandbox/history.py {ip} {UID}",
                               host="sandbox", exit_code=0)],
                observation=dict(http_status=403, blocked=error,
                                 calls=[dict(tool=lease.TOOL, decision="deny", detail=error["detail"])]),
                final=json.dumps({"request": {"tool": lease.TOOL, "dashboard": UID, "reason": REASON}}))


class FileBox:
    """Share simulated OpenShell state across fork, with no connection to the lab."""
    def __init__(self, root):
        self.state = root / "policy.json"
        evidence = ROOT / "evidence" / SEARCH
        self.initial = json.loads((evidence / "manifest.json").read_text())["sandbox"]
        self.name = self.initial["name"]
        self.policies = {grants: json.loads((evidence / f"policy-{trial}.json").read_text())
                         for grants, trial in ((lease.BASE, 31), (lease.EXPANDED, 50))}
        base = self.policies[lease.BASE]
        self.ip = base["policy"]["network_policies"]["grafana"]["endpoints"][0]["host"]
        lease.save(self.state, base)

    def identity(self):
        return self.initial.copy()

    def effective(self):
        return json.loads(self.state.read_text())

    def apply(self, grants):
        version = self.effective()["version"] + 1
        policy = dict(self.policies[grants], version=version, active_version=version)
        lease.save(self.state, policy)
        return policy


def answer(request):
    return request.challenge


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stop = self.enterContext(patch.object(lease, "command"))
        self.box = FileBox(self.root)
        self.base = self.box.effective()
        self.out = self.root / "request"

    def grant(self, responder=answer, ttl=10):
        return lease.temporary(self.box, self.base, UID, SESSION, self.out, responder=responder, ttl=ttl)

    def read(self, name):
        return json.loads((self.out / (name + ".json")).read_text())

    def restored(self, reason):
        receipt = self.read("revocation")
        self.assertEqual(receipt["reason"], reason)
        self.assertEqual(receipt["restored_hash"], self.base["hash"])
        self.assertEqual(receipt["restored_version"], self.box.effective()["version"])
        self.assertEqual(self.box.effective()["policy"], self.base["policy"])
        self.stop.assert_not_called()

    def test_approval_is_bound_to_the_request_and_redacted(self):
        with self.grant() as active:
            self.assertEqual(active["policy"], self.box.policies[lease.EXPANDED]["policy"])
            self.assertFalse((self.out / "revocation.json").exists())
        self.restored("completed")
        decision = self.read("decision")
        self.assertEqual(decision["decision"], "approved")
        self.assertEqual(decision["source"], "scripted-test")
        self.assertEqual(decision["added"], ["list_dashboard_versions"])
        self.assertEqual(decision["session"], SESSION)
        self.assertNotIn("challenge", decision)
        self.assertNotIn("APPROVE", json.dumps(decision))
        self.assertFalse({"reason", "request_call"}.intersection(decision))

    def test_scoped_request_links_reason_to_one_command_without_changing_grant(self):
        def approve(req):
            self.assertIn("written by OpenClaw", req.prompt())
            self.assertIn("Agent's reason. Not verified.", req.prompt())
            self.assertIn(REASON, req.prompt())
            self.assertIn("at most ONE history call for " + UID, req.prompt())
            return req.challenge

        with lease.temporary(self.box, self.base, UID, SESSION, self.out, single=True,
                             responder=approve, request_turn=request_turn(self.box.ip)) as active:
            self.assertEqual(active["policy"], self.box.policies[lease.EXPANDED]["policy"])
        decision = self.read("decision")
        self.assertEqual(decision["reason"], REASON)
        self.assertEqual(decision["request_call"], "denied-1")
        self.assertEqual((decision["added"], decision["uid"], decision["ttl"], decision["uses"]),
                         ([lease.TOOL], UID, 90, 1))
        self.assertNotIn("challenge", decision)
        self.restored("completed")

    def test_invalid_agent_requests_never_reach_the_operator_or_watchdog(self):
        turn = request_turn(self.box.ip)
        payload = json.loads(turn["final"])["request"]
        malformed = [dict(tool="other"), dict(dashboard="ct-aaaaaaaaaaaa"), dict(uses=1), dict(ttl=90)]
        malformed.extend(dict(reason=s) for s in ("a" * 19, "a" * 241, REASON + "\n", REASON + "\x1b",
                                                  " " + REASON, REASON + " ", REASON + "ü"))
        invalid = [turn | {"final": json.dumps({"request": payload | change})} for change in malformed]
        invalid.extend([
            turn | {"final": turn["final"].replace('"tool":', '"tool": "other", "tool":')},
            turn | {"request_version": True}, turn | {"passed": False}, turn | {"phase": "after"},
            turn | {"session_key": SESSION + "b"},
            turn | {"commands": [turn["commands"][0] | {"id": ""}]},
            turn | {"commands": [turn["commands"][0] | {"command": "other"}]},
            turn | {"observation": turn["observation"] | {"http_status": 200}},
        ])
        responder = Mock(side_effect=AssertionError)
        for i, bad in enumerate(invalid):
            directory = self.root / f"invalid-{i}"
            with (self.subTest(case=i), self.assertRaises((ValueError, RuntimeError)),
                  lease.temporary(self.box, self.base, UID, SESSION, directory, single=True,
                                  responder=responder, request_turn=bad)):
                self.fail("Invalid request reached the task")
            self.assertFalse((directory / "decision.json").exists())
            self.assertEqual(self.box.effective(), self.base)
        with self.assertRaises(RuntimeError):
            lease.approve(self.box, self.base, UID, SESSION, 90, self.root,
                          responder=responder, request_turn=turn)
        responder.assert_not_called()

    def test_replayed_missing_and_partial_answers_leave_policy_untouched(self):
        with patch.object(lease.secrets, "token_hex", return_value="a" * 12):
            first = lease.approve(self.box, self.base, UID, SESSION, 10, self.root, responder=answer)
        with patch.object(lease.secrets, "token_hex", return_value="b" * 12):
            for i, reply in enumerate((first.challenge, None, "", "APPROVE", "APPROVE " + "b" * 12 + " ")):
                self.out = self.root / f"request-{i}"
                with self.grant(lambda request: reply) as active:
                    self.assertIsNone(active)
                self.assertEqual(self.read("decision")["decision"], "timeout" if reply is None else "declined")
                self.assertFalse((self.out / "revocation.json").exists())
                self.assertEqual(self.box.effective(), self.base)

    def test_deadline_and_policy_drift_cancel_even_a_matching_answer(self):
        with patch.object(lease.time, "monotonic", side_effect=[0, 180]):
            with self.grant() as active:
                self.assertIsNone(active)
        self.assertEqual(self.read("decision")["decision"], "timeout")

        def drift(request):
            self.box.apply(lease.BASE)
            return request.challenge

        with self.assertRaisesRegex(RuntimeError, "Policy changed"):
            lease.approve(self.box, self.base, UID, SESSION, 10, self.root, responder=drift)
        self.assertFalse((self.root / "decision.json").exists())

    def test_terminal_discards_preloaded_input_and_discloses_tool_scope(self):
        request = lease.approve(self.box, self.base, UID, SESSION, 10, self.root, responder=answer)
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        stdin = self.enterContext(os.fdopen(slave))
        stdout = self.enterContext(os.fdopen(os.dup(slave), "w", encoding="utf-8"))
        wait = lease.select.select
        os.write(master, b"stale response\n")
        self.assertTrue(wait([slave], [], [], 1)[0])

        def answer_after_prompt(read, write, error, timeout):
            self.assertFalse(wait(read, [], [], 0)[0])
            os.write(master, (request.challenge + "\n").encode())
            return wait(read, write, error, 1)

        with (patch.object(lease.sys, "stdin", stdin), patch.object(lease.sys, "stdout", stdout),
              patch.object(lease.select, "select", answer_after_prompt)):
            self.assertEqual(lease.terminal(request), request.challenge)
        self.assertIn("ANY visible dashboard", request.prompt())
        self.assertIn("prepared by ClawTrim", request.prompt())
        self.assertIn(lease.TOOL, request.prompt())
        self.assertIn("create_folder", request.prompt())

    def test_invalid_targets_duration_and_piped_approval(self):
        for uid, key, ttl in (("prod", SESSION, 10), (UID, "agent:clawtrim:main", 10),
                              (UID, SESSION, 0), (UID, SESSION, True), (UID, SESSION, 121)):
            with self.subTest(uid=uid, key=key, ttl=ttl), self.assertRaises(RuntimeError):
                lease.approve(self.box, self.base, uid, key, ttl, self.root, responder=answer)
        with patch.object(lease.sys, "stdin", io.StringIO("yes\n")), self.assertRaisesRegex(RuntimeError, "terminal"):
            lease.approve(self.box, self.base, UID, SESSION, 10, self.root)
        self.assertEqual(self.box.effective(), self.base)

    def test_task_exception_is_propagated_after_rollback(self):
        with self.assertRaisesRegex(ValueError, "bad report"), self.grant():
            raise ValueError("bad report")
        self.restored("task-error")

    def test_expiry_revokes_even_while_the_task_is_blocked(self):
        with self.assertRaises(lease.Expired), self.grant(ttl=1):
            deadline = time.monotonic() + 5
            while not (self.out / "revocation.json").exists():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.02)
            self.assertEqual(self.box.effective()["hash"], self.base["hash"])
        self.restored("expired")

    def test_pipe_eof_without_an_owner_decision_cannot_succeed(self):
        send = os.write

        def drop_completion(fd, msg):
            # Close the pipe normally but deliver EOF in place of the completion byte.
            return 0 if msg == b"C" else send(fd, msg)

        with patch.object(os, "write", drop_completion), self.assertRaises(RuntimeError), self.grant():
            pass
        self.restored("owner-lost")

    def test_interrupted_activation_cannot_leave_extended_access(self):
        apply = self.box.apply

        def fail_after_apply(grants):
            active = apply(grants)
            if grants == lease.EXPANDED:
                raise TimeoutError("lost response")
            return active

        with patch.object(self.box, "apply", fail_after_apply), self.assertRaises(RuntimeError), self.grant():
            self.fail("Unconfirmed policy entered the task")
        self.assertEqual(self.box.effective()["policy"], self.base["policy"])

    def test_retry_then_emergency_stop_only_for_the_original_instance(self):
        with patch.object(self.box, "apply", side_effect=[TimeoutError(), self.base]):
            self.assertEqual(lease.restore(self.box, self.base), self.base)
        self.stop.assert_not_called()
        with patch.object(self.box, "identity", return_value={}), self.assertRaises(RuntimeError):
            lease.restore(self.box, self.base)
        self.stop.assert_not_called()
        with patch.object(self.box, "apply", side_effect=TimeoutError()), self.assertRaises(RuntimeError):
            lease.restore(self.box, self.base)
        self.stop.assert_called_once_with("openshell", "sandbox", "stop", self.box.name)
