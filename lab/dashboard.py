"""A loopback-only monitor for one ClawTrim lab. Run with python3 -B -m lab.dashboard."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import signal
import subprocess
import threading
import time
from urllib.parse import urlsplit

from .enforcement import CANDIDATES
from .recording import recording
from .history_monitor import HistoryMonitor, SINGLE_RUNS

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"
RUN = ("bash", "lab/isolated", "bash", "lab/experiment.sh", "--dashboard")
ACTIVE = ("running", "stopping")
STATIC = {"/" + f.relative_to(UI).as_posix(): f for f in UI.rglob("*")
          if f.suffix in {".js", ".css", ".woff2", ".svg"} and f.is_file() and not f.is_symlink()}
STATIC["/"] = UI / "index.html"
STATIC["/history"] = UI / "history.html"
STATIC["/single"] = UI / "single.html"


class Monitor:
    def __init__(self, root=ROOT, *, automated=False):
        self.root = root
        self.changed = threading.Condition()
        self.version = 0
        self.access = HistoryMonitor(root, self.changed, automated=automated)
        self.single = HistoryMonitor(root, self.changed, automated=automated, single=True)
        self.history = recording(root / "evidence")
        self.events = self.history
        self.started = None
        self.phase = "recorded" if self.history else "idle"
        self.worker = self.process = None
        self.policy = self.read_policy(self.history)

    def read_policy(self, events):
        if not events:
            return None
        return (self.root / "evidence" / events[-1]["run"] / "verified-policy.yaml").read_bytes()

    def update(self):
        self.version += 1
        self.changed.notify_all()

    def snapshot(self):
        # Called only under self.changed. A fresh connection always gets the entire run.
        return json.dumps(dict(phase=self.phase, started=self.started, events=self.events,
                               saved=bool(self.history), candidates=CANDIDATES), separators=(",", ":"))

    def access_action(self, name, token=None, *, single=False):
        with self.changed:
            if name in SINGLE_RUNS and (self.phase in ACTIVE or self.access.phase == "running"
                                        or self.single.phase == "running"):
                return False
            return (self.single if single else self.access).action(name, token)

    def action(self, name):
        with self.changed:
            if name == "stop":
                if self.phase != "running":
                    return False
                self.phase = "stopping"
                self.cancel()
            elif self.phase in ACTIVE:
                return False
            elif name == "restore" and self.history:
                self.events, self.started, self.phase = self.history, None, "recorded"
            elif name == "run" and self.access.phase != "running" and self.single.phase != "running":
                self.events, self.started, self.phase = [], time.time(), "running"
                self.worker = threading.Thread(target=self.run, name="clawtrim-lab")
                self.worker.start()
            else:
                return False
            self.update()
            return True

    def cancel(self):
        if self.process is not None:
            try:
                self.process.stdin.write("STOP\n")
                self.process.stdin.flush()
            except (OSError, ValueError):
                pass

    def run(self):
        success = False
        try:
            with subprocess.Popen(RUN, cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, errors="replace",
                                  start_new_session=True) as process:
                with self.changed:
                    self.process = process
                    if self.phase == "stopping":
                        self.cancel()
                for line in process.stdout:
                    if not line.startswith("CTEVENT "):
                        continue  # Neither shell output nor model diagnostics go to the browser.
                    event = json.loads(line[8:])
                    event["ts"] = time.time()
                    with self.changed:
                        self.events.append(event)
                        self.update()
                code = process.wait()
                if code == 0:
                    # Require an independently audited pair with the same two run IDs.
                    audited = recording(self.root / "evidence")
                    def completed(events):
                        return [e["run"] for e in events if e["type"] == "done"]
                    if audited and completed(audited) == completed(self.events):
                        policy = self.read_policy(audited)
                        success = True
        except Exception as exc:
            print("ClawTrim job failed", type(exc).__name__, flush=True)
        finally:
            with self.changed:
                self.process = None
                if self.phase == "stopping":
                    self.phase = "stopped"
                elif success:
                    self.history, self.policy, self.phase = self.events, policy, "verified"
                else:
                    self.phase = "failed"
                self.update()

    def close(self):
        self.action("stop")
        self.access.close()
        self.single.close()
        if self.worker:
            self.worker.join()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def valid_host(self):
        return self.headers.get("Host") in {f"{host}:{self.server.server_port}"
                                            for host in ("127.0.0.1", "localhost")}

    def headers_for(self, status, mime, length=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if length is not None:
            self.send_header("Content-Length", str(length))

    def send(self, body=b"", mime="text/plain", status=200):
        self.headers_for(status, mime, len(body))
        # All POSTs close after one response. Tell clients before they try to
        # reuse that socket for the next state snapshot.
        if self.close_connection:
            self.send_header("Connection", "close")
        if mime == "application/yaml":
            self.send_header("Content-Disposition", 'attachment; filename="clawtrim-verified.yaml"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.valid_host():
            return self.send(status=403)
        path = urlsplit(self.path).path
        monitor = self.server.monitor
        if path in ("/api/history/events", "/api/single/events"):
            return self.stream(monitor.single if path.startswith("/api/single/") else monitor.access)
        if path in ("/api/history/state", "/api/single/state"):
            with monitor.changed:
                access = monitor.single if path.startswith("/api/single/") else monitor.access
                data = access.snapshot().encode()
            return self.send(data, "application/json")
        if path == "/api/events":
            return self.stream(monitor)
        if path == "/api/state":
            with monitor.changed:
                data = monitor.snapshot().encode()
            return self.send(data, "application/json")
        if path == "/api/policy":
            with monitor.changed:
                policy = monitor.policy if monitor.phase in ("recorded", "verified") else None
            return self.send(policy, "application/yaml") if policy else self.send(status=409)
        if path in STATIC:
            asset = STATIC[path]
            return self.send(asset.read_bytes(), mimetypes.guess_type(asset.name)[0])
        self.send(status=404)

    def stream(self, monitor):
        self.headers_for(200, "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        revision = -1
        try:
            while True:
                with monitor.changed:
                    monitor.changed.wait_for(lambda: revision != monitor.version, timeout=8)
                    message = ": ping" if revision == monitor.version else "data: " + monitor.snapshot()
                    revision = monitor.version
                self.wfile.write((message + "\n\n").encode())
                self.wfile.flush()
        except (TimeoutError, ConnectionError):
            pass

    def do_POST(self):
        self.close_connection = True
        if (not self.valid_host() or self.headers.get("Origin") != "http://" + self.headers["Host"]
                or self.headers.get("X-ClawTrim") != "1" or self.headers.get("Content-Length") != "0"
                or "Transfer-Encoding" in self.headers):
            return self.send(status=403)
        if self.path in ("/api/history/run", "/api/history/restore",
                         "/api/history/approve", "/api/history/decline",
                         "/api/single/run", "/api/single/restore",
                         "/api/single/run-exit", "/api/single/run-expiry",
                         "/api/single/approve", "/api/single/decline"):
            tokens = self.headers.get_all("X-ClawTrim-Request", [])
            token = tokens[0] if len(tokens) == 1 else None
            accepted = self.server.monitor.access_action(self.path.split("/")[-1], token,
                                                         single=self.path.startswith("/api/single/"))
            return self.send(status=202 if accepted else 409)
        if self.path not in ("/api/run", "/api/stop", "/api/restore"):
            return self.send(status=404)
        self.send(status=202 if self.server.monitor.action(self.path[5:]) else 409)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    port = parser.parse_args().port
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        server.monitor = Monitor()
        print("ClawTrim  http://127.0.0.1:" + str(server.server_port), flush=True)
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.monitor.close()


if __name__ == "__main__":
    main()
