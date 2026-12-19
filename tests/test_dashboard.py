"""Exercise the monitor and HTTP parser without spawning a lab or opening sockets."""
from http.client import HTTPResponse
from io import BytesIO
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from lab import dashboard


def pair(prefix):
    return [{"type": kind, "mode": mode, "run": f"{prefix}-{mode}"}
            for mode in ("search", "demo") for kind in ("begin", "done")]


class MonitorTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for prefix in ("old", "new"):
            folder = root / "evidence" / (prefix + "-demo")
            folder.mkdir(parents=True)
            (folder / "verified-policy.yaml").write_bytes(prefix.encode())
        self.audit = self.enterContext(patch.object(dashboard, "recording", return_value=pair("old")))
        self.monitor = dashboard.Monitor(root)
        self.audit.return_value = pair("new")
        self.popen = self.enterContext(patch.object(dashboard.subprocess, "Popen"))
        self.process = self.popen.return_value.__enter__.return_value
        self.process.wait.return_value = 0
        self.process.stdout = ["private diagnostic\n"] + [
            "CTEVENT " + json.dumps(event) + "\n" for event in pair("new")]
        self.addCleanup(self.monitor.close)

    def finish(self):
        self.monitor.worker.join(timeout=3)
        self.assertFalse(self.monitor.worker.is_alive())
        self.assertIsNone(self.monitor.process)

    def test_matching_audited_pair_publishes_new_policy_and_excludes_diagnostics(self):
        self.assertTrue(self.monitor.action("run"))
        self.finish()
        self.assertEqual(self.monitor.phase, "verified")
        self.assertEqual(self.monitor.policy, b"new")
        with self.monitor.changed:
            state = json.loads(self.monitor.snapshot())
        self.assertTrue(state["saved"])
        self.assertEqual(len(state["events"]), 4)
        self.assertNotIn("private diagnostic", json.dumps(state))
        self.assertTrue(all(isinstance(e["ts"], float) for e in state["events"]))
        self.assertTrue(self.monitor.action("restore"))
        self.assertEqual(self.monitor.events[-1]["run"], "new-demo")

    def test_wrong_search_or_demo_id_missing_audit_or_runner_failure_cannot_verify(self):
        for code, audited in [(0, pair("old")[:2] + pair("new")[2:]),
                              (0, pair("new")[:2] + pair("old")[2:]),
                              (0, []), (1, pair("new"))]:
            with self.subTest(code=code, audited=audited):
                self.audit.return_value = audited
                self.process.wait.return_value = code
                self.assertTrue(self.monitor.action("run"))
                self.finish()
                self.assertEqual(self.monitor.phase, "failed")
                self.assertTrue(self.monitor.action("restore"))
                self.assertEqual(self.monitor.phase, "recorded")
                self.assertEqual(self.monitor.events, pair("old"))
                self.assertEqual(self.monitor.policy, b"old")

    def test_stop_during_startup_wins_even_if_runner_exits_successfully(self):
        entered, resume = threading.Event(), threading.Event()

        def starting():
            entered.set()
            resume.wait(timeout=3)
            return self.process

        self.popen.return_value.__enter__.side_effect = starting
        self.assertTrue(self.monitor.action("run"))
        try:
            self.assertTrue(entered.wait(timeout=3))
            self.assertFalse(self.monitor.action("run"))
            self.assertTrue(self.monitor.action("stop"))
            self.assertEqual(self.monitor.phase, "stopping")
            self.assertFalse(self.monitor.action("stop"))
            self.assertFalse(self.monitor.action("restore"))
        finally:
            resume.set()
        self.finish()
        self.process.stdin.write.assert_called_once_with("STOP\n")
        self.process.stdin.flush.assert_called_once()
        self.assertEqual(self.monitor.phase, "stopped")
        self.assertEqual(self.monitor.history, pair("old"))


class HttpTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.monitor = dashboard.Monitor(root)
        self.host = "127.0.0.1:8765"
        self.headers = {"Host": self.host, "Origin": "http://" + self.host,
                        "X-ClawTrim": "1", "Content-Length": "0"}

    def request(self, path, method="GET", headers=None):
        headers = {"Host": self.host} if headers is None else headers
        lines = [method + " " + path + " HTTP/1.1", "Connection: close"]
        lines.extend(k + ": " + v for k, v in headers.items())
        request = Mock()
        request.makefile.return_value = BytesIO(("\r\n".join(lines) + "\r\n\r\n").encode())
        wire = BytesIO()

        def sendall(data):
            wire.write(data)
            if data.startswith(b"data: "):
                raise BrokenPipeError  # A browser disconnecting after the initial SSE snapshot.

        request.sendall.side_effect = sendall
        server = Mock(server_port=8765, monitor=self.monitor)
        dashboard.Handler(request, ("127.0.0.1", 12345), server)
        wire.seek(0)
        response = HTTPResponse(Mock(makefile=Mock(return_value=wire)))
        response.begin()
        self.addCleanup(response.close)
        return response

    def test_actions_require_same_origin_empty_requests_with_custom_header(self):
        with patch.object(self.monitor, "action", return_value=True) as action:
            for change in [{"Host": "example.test:8765", "Origin": "http://example.test:8765"},
                           {"Origin": "http://localhost:8765"}, {"X-ClawTrim": "0"},
                           {"Content-Length": "1"}, {"Transfer-Encoding": "chunked"}]:
                with self.subTest(change=change):
                    response = self.request("/api/run", "POST", self.headers | change)
                    self.assertEqual(response.status, 403)
            self.assertEqual(self.request("/api/other", "POST", self.headers).status, 404)
            action.assert_not_called()
            self.assertEqual(self.request("/api/run", "POST", self.headers).status, 202)
            action.assert_called_once_with("run")
            action.return_value = False
            self.assertEqual(self.request("/api/stop", "POST", self.headers).status, 409)

    def test_read_routes_check_host_and_limit_policy_to_verified_phases(self):
        self.assertEqual(self.request("/api/state", headers={"Host": "localhost:9999"}).status, 403)
        self.assertEqual(self.request("/lab/dashboard.py").status, 404)
        self.monitor.policy = b"verified"
        for phase in ("idle", "running", "stopping", "stopped", "failed"):
            self.monitor.phase = phase
            self.assertEqual(self.request("/api/policy").status, 409)
        for phase in ("verified", "recorded"):
            self.monitor.phase = phase
            response = self.request("/api/policy")
            self.assertEqual(response.read(), b"verified")
            self.assertIn("attachment", response.headers["Content-Disposition"])

    def test_sse_starts_with_the_entire_state_snapshot(self):
        self.monitor.events = pair("current")
        state = self.request("/api/state")
        self.assertEqual(state.headers["Cache-Control"], "no-store")
        self.assertEqual(state.headers["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertIn("frame-ancestors 'none'", state.headers["Content-Security-Policy"])
        stream = self.request("/api/events")
        self.assertEqual(stream.headers["Content-Type"], "text/event-stream")
        data = state.read()
        self.assertEqual(json.loads(data)["events"], pair("current"))
        self.assertEqual(stream.read(), b"data: " + data + b"\n\n")
