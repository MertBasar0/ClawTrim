"""Local-only Ollama observer for the seeded V4 study. No prompts or responses are logged."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread
import time
from unittest.mock import patch

from . import agent
from .enforcement import require
from .experiment import digest


SEEDS = (7, 2026)
TEMPERATURE = 0.3
LISTEN = ("127.0.0.1", 21435)
DEST = ("127.0.0.1", 21434)
BASE_CONFIG = agent.config


def config(seed):
    require(type(seed) is int and seed in SEEDS, "Seed not in plan")
    cfg = BASE_CONFIG()
    provider = cfg["models"]["providers"]["ollama"]
    require(provider["baseUrl"] == agent.OLLAMA == "http://127.0.0.1:21434", "Unexpected lab endpoint")
    provider["baseUrl"] = f"http://{LISTEN[0]}:{LISTEN[1]}"
    model, = provider["models"]
    require(model["params"] == {"seed": 42, "temperature": 0}, "Base sampling changed")
    model["params"] = {"seed": seed, "temperature": TEMPERATURE}
    return cfg


def sampling(body, seed):
    """Check the native request. Pin only the two planned sampling options at the final hop."""
    payload = json.loads(body)
    require(payload["model"] == agent.MODEL and isinstance(payload["messages"], list), "Wrong model request")
    options = payload.setdefault("options", {})
    original = {k: options.get(k) for k in ("seed", "temperature")}
    options.update(seed=seed, temperature=TEMPERATURE)
    native = (type(original["seed"]) is int and original["seed"] == seed
              and original["temperature"] == TEMPERATURE)
    if not native:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    sent = json.loads(body)["options"]
    event = {"model": agent.MODEL, "incoming": original, "native": native,
             "seed": sent["seed"], "temperature": sent["temperature"], "options_hash": digest(sent),
             "other_options_hash": digest({k: v for k, v in sent.items() if k not in original}),
             "top_p": sent.get("top_p"), "stream": payload.get("stream", True), "http_status": None,
             "complete": False, "error": False}
    return body, event


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_call(self):
        if (self.command, self.path) not in {
                ("HEAD", "/"), ("GET", "/"), ("GET", "/api/version"), ("GET", "/api/tags"),
                ("GET", "/api/ps"), ("POST", "/api/show"), ("POST", "/api/chat")}:
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", 0))
        if self.headers.get("Transfer-Encoding") or not 0 <= size <= 8 * 1024 * 1024:
            self.send_error(400)
            return
        body = self.rfile.read(size) if size else None
        event = None
        if self.path == "/api/chat":
            try:
                body, event = sampling(body, self.server.seed)
            except (ValueError, TypeError, RuntimeError, KeyError):
                self.send_error(400)
                return
            event["start_ns"] = time.monotonic_ns()
            self.server.events.append(event)
        backend = HTTPConnection(*DEST, timeout=245)
        try:
            backend.request(self.command, self.path, body=body, headers={"Content-Type": "application/json"})
            response = backend.getresponse()
            if event is not None:
                event["http_status"] = response.status
                event["response_ns"] = time.monotonic_ns()
            self.send_response(response.status)
            self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
            self.send_header("Connection", "close")
            self.end_headers()
            while chunk := response.readline(8 * 1024 * 1024):
                if event is not None and chunk.strip():
                    try:
                        part = json.loads(chunk)
                        event["error"] |= bool(part.get("error"))
                        event["complete"] |= part.get("done") is True
                    except (ValueError, AttributeError):
                        event["error"] = True
                self.wfile.write(chunk)
        finally:
            backend.close()

    do_POST = do_GET = do_HEAD = handle_call


@contextmanager
def observe(seed):
    """Scope both config substitution and transport to this isolated runner process."""
    require(Path.home() == agent.LAB / "home" and agent.LAB.name == "clawtrim-lab", "Use lab/isolated")
    with ThreadingHTTPServer(LISTEN, Handler) as server:
        server.seed, server.events = seed, []
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.object(agent, "config", lambda: config(seed)):
                yield server.events
        finally:
            server.shutdown()
            thread.join()
