"""Bridge one local history exercise to the browser. Only the host sees the challenge."""
import json
import re
import secrets
import socket
import subprocess
import threading
import time

from .enforcement import require
from .history_replay import RUN, recording

LAUNCH = ("bash", "lab/isolated", "bash", "lab/history.sh", "--dashboard")


def comparable(events):
    # Supervisor timestamps and the time at which a check completes can differ.
    return [{key: value for key, value in event.items() if key not in ("ts", "until")}
            for event in events]


class HistoryMonitor:
    def __init__(self, root, changed, *, automated=False):
        self.root = root
        self.changed = changed
        self.automated = automated  # Set by the local browser test harness only.
        self.version = 0
        self.saved = recording(root / "evidence")
        self.events = self.saved
        self.phase = "recorded" if self.saved else "idle"
        self.started = self.worker = self.channel = self.error = None
        self.pending = self.challenge = self.deadline = None
        self.closing = False

    def update(self):
        self.version += 1
        self.changed.notify_all()

    def snapshot(self):
        pending = self.pending if self.deadline and time.monotonic() < self.deadline else None
        return json.dumps(dict(phase=self.phase, started=self.started, events=self.events,
                               now=time.time(), pending=pending, saved=bool(self.saved),
                               error=self.error), separators=(",", ":"), allow_nan=False)

    def clear(self):
        self.pending = self.challenge = self.deadline = None

    def action(self, name, token=None):
        # Caller holds the lock shared with the policy optimizer.
        if self.closing:
            return False
        if name in ("approve", "decline"):
            if (self.phase != "running" or self.channel is None or not self.pending
                    or token != self.pending or time.monotonic() >= self.deadline):
                return False
            payload = {"answer": self.challenge if name == "approve" else "DECLINE"}
            if self.automated:
                payload["automated"] = True
            self.clear()
            self.update()
            try:
                self.channel.sendall(json.dumps(payload).encode() + b"\n")
            except OSError:
                return False
            return True
        if self.phase == "running":
            return False
        if name == "restore" and self.saved:
            self.events, self.phase, self.started = self.saved, "recorded", None
        elif name == "run":
            self.events, self.phase, self.started = [], "running", time.time()
            self.worker = threading.Thread(target=self.run, name="clawtrim-history")
            self.worker.start()
        else:
            return False
        self.error = None
        self.update()
        return True

    def receive(self, event):
        with self.changed:
            kind = event["type"]
            require(kind in {"setup", "diagnosis", "read", "request", "decision", "active",
                             "revoking", "revoked", "closed"} and len(self.events) < 12,
                    "Unexpected dashboard event")
            if kind == "setup":
                require(not self.events and RUN.fullmatch(event["run"])
                        and event["mode"] == "dashboard", "Wrong history run")
                if self.automated:
                    event["mode"] = "dashboard-test"
            else:
                require(self.events, "No dashboard setup")
            if kind == "request":
                require([e["type"] for e in self.events] == ["setup", "diagnosis", "read"]
                        and self.events[-1]["stage"] == "before" and self.events[-1]["status"] == 403
                        and self.events[-1]["hits"] == 0 and self.events[-1]["write"] == 403
                        and event["ttl"] == 90, "Approval without a verified initial denial")
                challenge = event.pop("challenge")
                require(re.fullmatch(r"APPROVE [0-9a-f]{12}", challenge), "Invalid challenge")
                self.deadline = time.monotonic() + min(180, event["until"] - time.time())
                self.challenge, self.pending = challenge, secrets.token_hex(16)
            elif kind == "decision":
                if self.automated and event["decision"] == "timeout" and self.pending:
                    # A silent timeout has no browser reply carrying the automated flag.
                    self.events[0]["mode"] = "dashboard"
                self.clear()
            require("challenge" not in event, "Unexpected approval material")
            self.events.append(event)
            self.update()

    def run(self):
        outcome = "failed"
        problem = "startup"
        try:
            host, child = socket.socketpair()
            with host, child:
                fd = child.fileno()
                with self.changed:
                    if self.closing:
                        return
                    self.channel = host
                with subprocess.Popen((*LAUNCH, str(fd)), cwd=self.root, pass_fds=(fd,),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, start_new_session=True) as proc:
                    child.close()
                    try:
                        with host.makefile("rb") as stream:
                            while line := stream.readline(8192):
                                require(line.endswith(b"\n"), "Incomplete dashboard event")
                                self.receive(json.loads(line))
                                problem = "task"
                    finally:
                        host.close()
                    code = proc.wait()
            require(code == 0 and self.events and self.events[-1]["type"] == "closed",
                    "Incomplete history run")
            problem = "verification"
            audited = recording(self.root / "evidence", run=self.events[0]["run"])
            require(comparable(audited) == comparable(self.events), "Live and audited events disagree")
            decision = next(e["decision"] for e in audited if e["type"] == "decision")
            outcome = "verified" if decision == "approved" else decision
        except Exception as exc:
            print("History job failed", problem, type(exc).__name__, flush=True)
        finally:
            with self.changed:
                self.channel = None
                self.clear()
                self.phase = outcome
                if outcome == "verified":
                    self.saved = self.events
                elif outcome == "failed":
                    self.error = problem
                self.update()

    def close(self):
        with self.changed:
            self.closing = True
            self.clear()
            if self.channel is not None:
                try:
                    self.channel.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        if self.worker:
            self.worker.join()
