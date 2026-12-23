"""Test approval handoff and the HTTP routes without sockets or a live lab."""
from http.client import HTTPResponse
from io import BytesIO
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from lab import dashboard, history_monitor


RUN = "20261221T075229Z-history-1234abcd"
CHALLENGE = "APPROVE abcdef123456"
HOST = "127.0.0.1:8765"
HEADERS = {"Host": HOST, "Origin": "http://" + HOST, "X-ClawTrim": "1", "Content-Length": "0"}


def request_events():
    return [
        dict(type="setup", mode="dashboard", run=RUN),
        dict(type="diagnosis", stage="before", findings=3),
        dict(type="read", stage="before", status=403, hits=0, write=403),
        dict(type="request", ttl=90, until=time.time() + 180, challenge=CHALLENGE),
    ]


class HistoryMonitorTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.audit = self.enterContext(patch.object(history_monitor, "recording", return_value=[]))
        self.host, self.child = MagicMock(), MagicMock()
        self.child.fileno.return_value = 12
        self.enterContext(patch.object(history_monitor.socket, "socketpair", return_value=(self.host, self.child)))
        self.popen = self.enterContext(patch.object(history_monitor.subprocess, "Popen"))
        self.process = self.popen.return_value.__enter__.return_value
        self.process.wait.return_value = 0
        self.monitor = dashboard.Monitor(root)
        self.access = self.monitor.access
        self.addCleanup(self.monitor.close)

    def pending(self):
        self.access.phase = "running"
        self.access.channel = self.host
        for event in request_events():
            self.access.receive(event)
        return self.access.pending

    def http(self, action, method="POST", **changes):
        headers = HEADERS | changes
        wire = BytesIO()
        lines = [f"{method} /api/history/{action} HTTP/1.1", "Connection: close"]
        lines.extend(f"{key}: {value}" for key, value in headers.items() if value is not None)
        request = Mock()
        request.makefile.return_value = BytesIO(("\r\n".join(lines) + "\r\n\r\n").encode())

        def send(data):
            wire.write(data)
            if data.startswith(b"data: "):
                raise BrokenPipeError  # Disconnect after the first SSE snapshot.

        request.sendall.side_effect = send
        dashboard.Handler(request, ("127.0.0.1", 12345), Mock(server_port=8765, monitor=self.monitor))
        wire.seek(0)
        response = HTTPResponse(Mock(makefile=Mock(return_value=wire)))
        response.begin()
        self.addCleanup(response.close)
        return response

    def test_snapshots_never_expose_the_approval_phrase_and_token_is_single_use(self):
        token = self.pending()
        for endpoint in ("state", "events"):
            response = self.http(endpoint, "GET")
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            data = response.read()
            self.assertNotIn(CHALLENGE.encode(), data)
            self.assertNotIn(b"challenge", data)
            self.assertEqual(json.loads(data.removeprefix(b"data: "))["pending"], token)
        for invalid in (None, "stale", f"{token}\r\nX-ClawTrim-Request: {token}"):
            self.assertEqual(self.http("approve", **{"X-ClawTrim-Request": invalid}).status, 409)
        self.host.sendall.assert_not_called()
        headers = {"X-ClawTrim-Request": token}
        response = self.http("approve", **headers)
        self.assertEqual(response.status, 202)
        self.assertEqual(response.headers["Connection"], "close")
        self.assertEqual(self.http("decline", **headers).status, 409)
        self.host.sendall.assert_called_once()
        self.assertEqual(json.loads(self.host.sendall.call_args.args[0]), {"answer": CHALLENGE})
        self.assertIsNone(self.access.challenge)
        self.assertIsNone(json.loads(self.access.snapshot())["pending"])

    def test_decision_requires_same_origin_and_empty_custom_header_request(self):
        token = {"X-ClawTrim-Request": self.pending()}
        for change in ({"Origin": None}, {"Origin": "http://localhost:8765"},
                       {"Host": "example.test:8765", "Origin": "http://example.test:8765"},
                       {"X-ClawTrim": None}, {"Content-Length": "1"}, {"Transfer-Encoding": "chunked"}):
            with self.subTest(change=change):
                self.assertEqual(self.http("decline", **token, **change).status, 403)
        self.host.sendall.assert_not_called()
        self.assertEqual(self.http("decline", **token).status, 202)
        self.assertEqual(json.loads(self.host.sendall.call_args.args[0]), {"answer": "DECLINE"})

    def test_expiry_shutdown_and_run_contention(self):
        self.monitor.phase = "running"
        self.assertEqual(self.http("run").status, 409)
        self.monitor.phase = "idle"
        token = self.pending()
        self.assertFalse(self.monitor.action("run"))
        self.assertEqual(self.http("run").status, 409)
        self.popen.assert_not_called()
        with patch.object(history_monitor.time, "monotonic", return_value=self.access.deadline):
            self.assertIsNone(json.loads(self.access.snapshot())["pending"])
            self.assertEqual(self.http("approve", **{"X-ClawTrim-Request": token}).status, 409)
        self.access.close()
        self.host.shutdown.assert_called_once()
        self.assertFalse(self.monitor.access_action("approve", token))
        self.host.sendall.assert_not_called()

    def test_request_requires_confirmed_denial_before_enabling_the_control(self):
        setup, diagnosis, read, request = request_events()
        for event in (setup, diagnosis, read | {"hits": 1}):
            self.access.receive(event)
        with self.assertRaises(RuntimeError):
            self.access.receive(request)
        self.assertIsNone(self.access.pending)

    def test_timed_flow_rejects_agent_reason(self):
        setup, diagnosis, read, request = request_events()
        for event in (setup, diagnosis, read):
            self.access.receive(event)
        with self.assertRaises(RuntimeError):
            self.access.receive(request | {"reason": "I need both revisions to explain the rollout."})
        self.assertIsNone(self.access.pending)

    def test_live_result_must_match_independent_audit_and_clean_exit(self):
        events = request_events() + [
            dict(type="decision", decision="approved"), dict(type="active"),
            dict(type="read", stage="during", status=200, hits=1, write=403),
            dict(type="revoking"), dict(type="revoked"), dict(type="read", stage="after", status=403),
            dict(type="diagnosis", stage="after", findings=3), dict(type="closed", verified=True),
        ]
        data = b"".join(json.dumps(event).encode() + b"\n" for event in events)
        for code, status, expected in ((0, 200, "verified"), (0, 403, "failed"), (1, 200, "failed")):
            with self.subTest(code=code, status=status), patch("builtins.print"):
                self.host.makefile.return_value = BytesIO(data)
                self.process.wait.return_value = code
                audited = [dict(e, ts=1.0) for e in events]
                del audited[3]["challenge"]
                audited[6]["status"] = status
                self.audit.return_value = audited
                self.assertEqual(self.http("run").status, 202)
                self.access.worker.join(timeout=3)
                self.assertFalse(self.access.worker.is_alive())
                self.assertEqual(self.access.phase, expected)
                self.assertIsNone(self.access.channel)
                if code == 0:
                    self.audit.assert_called_with(self.monitor.root / "evidence", run=RUN)
                self.assertEqual(self.http("restore").status, 202)
                self.assertEqual(self.access.events[6]["status"], 200)
