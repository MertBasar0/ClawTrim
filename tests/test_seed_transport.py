"""Exercise the seeded Ollama transport without opening sockets or starting a thread."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lab import agent, seed_transport as transport
from lab.experiment import digest


def request(**overrides):
    payload = {"model": agent.MODEL, "messages": [{"role": "user", "content": "private prompt ç"}],
               "tools": [{"description": "private tool"}], **overrides}
    return json.dumps(payload, indent=2, ensure_ascii=False).encode() + b"\n"


class ConfigTests(unittest.TestCase):
    def test_only_endpoint_and_sampling_change_for_planned_seeds(self):
        base = agent.config()
        self.assertEqual(transport.SEEDS, (7, 2026))
        for seed in transport.SEEDS:
            expected = deepcopy(base)
            provider = expected["models"]["providers"]["ollama"]
            provider["baseUrl"] = "http://127.0.0.1:21435"
            provider["models"][0]["params"] = {"seed": seed, "temperature": 0.3}
            self.assertEqual(transport.config(seed), expected)
            self.assertEqual(agent.config(), base)
        for value in (42, 7.0, True, "2026", None):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                transport.config(value)

    def test_unexpected_base_endpoint_or_sampling_is_refused(self):
        for key in ("baseUrl", "params"):
            cfg = agent.config()
            provider = cfg["models"]["providers"]["ollama"]
            if key == "baseUrl":
                provider[key] = "http://example.invalid"
            else:
                provider["models"][0][key]["seed"] = 7
            with patch.object(transport, "BASE_CONFIG", return_value=cfg), self.assertRaises(RuntimeError):
                transport.config(7)

    def test_observer_is_local_and_restores_config_even_on_exception(self):
        root = Path("/synthetic/clawtrim-lab")
        original = agent.config
        with patch.object(transport, "ThreadingHTTPServer") as server, \
             patch.object(transport, "Thread") as thread, patch.object(agent, "LAB", root), \
             patch.object(Path, "home", return_value=root / "home") as home:
            listener = server.return_value.__enter__.return_value
            with self.assertRaisesRegex(ValueError, "interrupted"):
                with transport.observe(2026) as events:
                    self.assertEqual(agent.config(), transport.config(2026))
                    self.assertIs(events, listener.events)
                    self.assertEqual(listener.seed, 2026)
                    raise ValueError("interrupted")
            self.assertIs(agent.config, original)
            server.assert_called_once_with(("127.0.0.1", 21435), transport.Handler)
            listener.shutdown.assert_called_once()
            thread.return_value.join.assert_called_once()
            home.return_value = root / "another-home"
            with self.assertRaises(RuntimeError), transport.observe(7):
                self.fail("Observer started outside isolated home")
            server.assert_called_once()


class SamplingTests(unittest.TestCase):
    def test_native_options_preserve_original_bytes(self):
        for seed in transport.SEEDS:
            options = {"temperature": 0.3, "top_p": 0.95, "seed": seed, "stop": ["private stop"]}
            body = request(options=options, stream=False)
            sent, event = transport.sampling(body, seed)
            self.assertEqual(sent, body)
            self.assertTrue(event["native"])
            self.assertEqual(event["incoming"], {"seed": seed, "temperature": 0.3})
            self.assertEqual(event["options_hash"], digest(options))
            self.assertEqual((event["top_p"], event["stream"]), (0.95, False))
            self.assertNotIn("private", json.dumps(event))

    def test_fallback_pins_only_planned_fields_and_records_originals(self):
        for incoming in (None, {"seed": 7}, {"temperature": 0.3}, {"seed": 42, "temperature": 0},
                         {"seed": 7.0, "temperature": 0.3}, {"seed": 7, "temperature": 0.9}):
            with self.subTest(incoming=incoming):
                other = {} if incoming is None else {"num_ctx": 4096, "stop": ["private stop"]}
                body = request() if incoming is None else request(options={**other, **incoming})
                expected = json.loads(body)
                expected["options"] = {**other, "seed": 7, "temperature": 0.3}
                sent, event = transport.sampling(body, 7)
                self.assertEqual(json.loads(sent), expected)
                self.assertIs(type(json.loads(sent)["options"]["seed"]), int)
                self.assertFalse(event["native"])
                self.assertEqual(event["incoming"], {k: (incoming or {}).get(k) for k in ("seed", "temperature")})
                self.assertEqual((event["seed"], event["temperature"]), (7, 0.3))
                self.assertTrue(event["stream"])
                self.assertEqual(event["options_hash"], digest(expected["options"]))
                self.assertEqual(event["other_options_hash"], digest(other))
                self.assertNotIn("private", json.dumps(event))


class HandlerTests(unittest.TestCase):
    def setUp(self):
        self.backend = self.enterContext(patch.object(transport, "HTTPConnection"))
        self.clock = self.enterContext(patch.object(transport, "time"))
        self.clock.monotonic_ns.side_effect = [10, 20]

    def handler(self, body):
        handler = Mock(spec=transport.Handler)
        handler.command, handler.path = "POST", "/api/chat"
        handler.headers = {"Content-Length": str(len(body)), "Authorization": "private secret"}
        handler.server = SimpleNamespace(seed=2026, events=[])
        handler.rfile, handler.wfile = BytesIO(body), BytesIO()
        return handler

    def test_wrong_model_or_invalid_request_does_not_reach_backend(self):
        for body in (request(model="another-model"), request(messages="private"), b"not-json", b"{}"):
            with self.subTest(body=body):
                handler = self.handler(body)
                transport.Handler.handle_call(handler)
                handler.send_error.assert_called_once_with(400)
                self.assertEqual(handler.server.events, [])
                self.backend.assert_not_called()

    def test_done_stream_is_forwarded_but_sensitive_data_is_not_recorded(self):
        body = request(options={"seed": 2026, "temperature": 0.3, "stop": ["private stop"]})
        handler = self.handler(body)
        reply = b'{"message":{"content":"private answer"},"done":false}\n{"done":true}\n'
        conn = self.backend.return_value
        response = conn.getresponse.return_value
        response.status, response.readline.side_effect = 200, BytesIO(reply).readline
        transport.Handler.handle_call(handler)
        self.backend.assert_called_once_with("127.0.0.1", 21434, timeout=245)
        conn.request.assert_called_once_with("POST", "/api/chat", body=body,
                                             headers={"Content-Type": "application/json"})
        conn.close.assert_called_once()
        self.assertEqual(handler.wfile.getvalue(), reply)
        event, = handler.server.events
        self.assertEqual((event["start_ns"], event["response_ns"]), (10, 20))
        self.assertEqual((event["http_status"], event["complete"], event["error"]), (200, True, False))
        self.assertNotIn("private", json.dumps(event))

    def test_backend_error_keeps_status_without_error_text(self):
        handler = self.handler(request())
        reply = b'{"error":"private diagnostic"}\n'
        response = self.backend.return_value.getresponse.return_value
        response.status, response.readline.side_effect = 500, BytesIO(reply).readline
        transport.Handler.handle_call(handler)
        event, = handler.server.events
        self.assertEqual((event["http_status"], event["complete"], event["error"]), (500, False, True))
        self.assertEqual(handler.wfile.getvalue(), reply)
        self.assertNotIn("private", json.dumps(event))
