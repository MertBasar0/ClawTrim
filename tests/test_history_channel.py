"""Exercise the actual private socket and watchdog with an offline file-backed policy."""
import json
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

from lab.history_channel import Dashboard
from lab.history_lease import Expired, temporary
from test_history_lease import FileBox, SESSION, UID


class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.box = FileBox(self.root)
        self.base = self.box.effective()
        self.enterContext(patch("lab.history_lease.command", side_effect=AssertionError))
        peer, child = socket.socketpair()
        self.monitor = self.enterContext(peer)
        self.enterContext(child)
        try:
            self.monitor.send(b"")
        except PermissionError:
            self.skipTest("The execution environment blocks local Unix socket communication")
        self.monitor.settimeout(3)
        self.events = self.enterContext(peer.makefile("rb"))
        self.dashboard = Dashboard(child.detach())
        self.enterContext(self.dashboard.stream)
        self.out = self.root / "approval"

    def event(self, kind):
        data = json.loads(self.events.readline())
        self.assertEqual(data["type"], kind)
        self.assertIsInstance(data["ts"], float)
        if kind != "request":
            self.assertNotIn("challenge", data)
        return data

    def grant(self, reply=None, *, ttl=20):
        # Reply through the real socket after a request, without a thread at fork.
        emit = self.dashboard.emit

        def send(kind, **fields):
            ok = emit(kind, **fields)
            if kind == "request" and ok:
                event = self.event(kind)
                self.assertEqual(event["ttl"], ttl)
                self.assertGreater(event["until"], time.time())
                payload = {"answer": event["challenge"], "automated": True} if reply is None else reply
                if callable(payload):
                    payload = payload(event["challenge"])
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode() + b"\n"
                self.monitor.sendall(body)
            return ok

        self.enterContext(patch.object(self.dashboard, "emit", send))
        return temporary(self.box, self.base, UID, SESSION, self.out, ttl=ttl, responder=self.dashboard)

    def test_exact_answer_active_budget_and_restoration(self):
        self.assertFalse(os.get_inheritable(self.dashboard.fileno()))
        with self.grant() as policy:
            self.assertEqual(self.event("decision")["decision"], "approved")
            active = self.event("active")
            self.assertEqual(active["hash"], policy["hash"])
            self.assertLessEqual(active["until"], time.time() + 20)
            self.assertGreater(active["until"], time.time())
        self.assertEqual(self.event("revoking")["reason"], "completed")
        self.assertEqual(self.event("revoked")["hash"], self.base["hash"])
        decision = json.loads((self.out / "decision.json").read_text())
        self.assertEqual(decision["source"], "dashboard-test")
        self.assertNotIn("APPROVE", json.dumps(decision))

    def test_decline_never_changes_effective_policy(self):
        with self.grant({"answer": "DECLINE"}) as policy:
            self.assertIsNone(policy)
        self.assertEqual(self.event("decision")["decision"], "declined")
        self.assertEqual(json.loads((self.out / "decision.json").read_text())["source"], "dashboard")
        self.assertEqual(self.box.effective(), self.base)

    def test_duplicate_reply_key_is_not_authorization(self):
        def duplicate(challenge):
            return b'{"answer":"DECLINE","answer":"' + challenge.encode() + b'"}\n'

        with self.grant(duplicate) as active:
            self.assertIsNone(active)
        self.assertEqual(self.box.effective(), self.base)

    def test_automation_marker_is_not_an_authorization(self):
        with self.grant({"automated": True, "answer": "APPROVE"}) as active:
            self.assertIsNone(active)
        self.assertEqual(self.event("decision")["decision"], "declined")
        self.assertEqual(self.box.effective(), self.base)

    def test_unsolicited_reply_does_not_grant(self):
        self.monitor.sendall(b'{"answer":"APPROVE 000000000000"}\n')
        with patch("lab.history_lease.secrets.token_hex", return_value="0" * 12), self.grant() as active:
            self.assertIsNone(active)
        self.assertEqual(self.event("decision")["decision"], "declined")
        self.assertEqual(self.box.effective(), self.base)

    def test_disconnected_before_request_fails_closed(self):
        self.monitor.shutdown(socket.SHUT_RDWR)
        with self.grant() as active:
            self.assertIsNone(active)
        self.assertEqual(self.box.effective(), self.base)

    def test_monitor_loss_revokes_while_owner_is_still_blocked(self):
        with self.assertRaisesRegex(RuntimeError, "Unexpected revocation reason"), self.grant():
            self.monitor.shutdown(socket.SHUT_RDWR)
            deadline = time.monotonic() + 4
            path = self.out / "revocation.json"
            while not path.is_file():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.02)
            self.assertEqual(json.loads(path.read_text())["reason"], "owner-lost")
            self.assertEqual(self.box.effective()["hash"], self.base["hash"])

    def test_watchdog_publishes_expiry_before_task_returns(self):
        with self.assertRaises(Expired), self.grant(ttl=1):
            self.event("decision")
            self.event("active")
            self.assertEqual(self.event("revoking")["reason"], "expired")
            self.assertEqual(self.event("revoked")["reason"], "expired")
            self.assertEqual(self.box.effective()["hash"], self.base["hash"])
