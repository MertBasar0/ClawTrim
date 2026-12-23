"""Bridge one local history exercise to the browser. Only the host sees the challenge."""
import json
import math
import re
import secrets
import socket
import subprocess
import threading
import time

from .access_request import validate_reason
from .enforcement import require
from .history_replay import RUN, SINGLE_RUN, recording
from .study4_verify import _unique

LAUNCH = ("bash", "lab/isolated", "bash", "lab/history.sh", "--dashboard")
SINGLE_LAUNCH = ("bash", "lab/isolated", "bash", "lab/scope.sh", "--dashboard")
SINGLE_RUNS = {"run": "normal", "run-exit": "exit", "run-expiry": "expiry"}
UNUSED_REASONS = {"exit": "agent-exit", "expiry": "expired"}


def comparable(events):
    # Supervisor timestamps and the time at which a check completes can differ.
    return [{key: value for key, value in event.items() if key not in ("ts", "until")}
            for event in events]


class HistoryMonitor:
    def __init__(self, root, changed, *, automated=False, single=False):
        self.root = root
        self.changed = changed
        self.automated = automated  # Set by the local browser test harness only.
        self.version = 0
        self.single = single
        self.scenario = "normal"
        self.saved = self.replay()
        self.events = self.saved
        self.phase = "recorded" if self.saved else "idle"
        self.started = self.worker = self.channel = self.error = None
        self.pending = self.challenge = self.deadline = None
        self.closing = False

    def replay(self, **options):
        if self.single:
            options["single"] = True
        return recording(self.root / "evidence", **options)

    def update(self):
        self.version += 1
        self.changed.notify_all()

    def snapshot(self):
        pending = self.pending if self.deadline and time.monotonic() < self.deadline else None
        # The current audited exercise can play in the browser. Keep the last
        # successful history read as the separate restore target.
        playable = bool(self.saved) or self.phase == "unused"
        return json.dumps(dict(phase=self.phase, started=self.started, events=self.events,
                               now=time.time(), pending=pending, saved=playable,
                               **({"scenario": self.scenario} if self.single else {}),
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
            self.scenario = "normal"
        elif name == "run" or (self.single and name in SINGLE_RUNS):
            self.scenario = SINGLE_RUNS[name]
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
            require((kind in {"setup", "diagnosis", "read", "request", "decision", "active",
                              "revoking", "revoked", "closed"} or (self.single and kind in ("armed", "consumed"))
                     or (self.scenario in UNUSED_REASONS and kind in ("waiting", "unused")))
                    and len(self.events) < (16 if self.single else 12),
                    "Unexpected dashboard event")
            if kind == "setup":
                pattern = SINGLE_RUN if self.single else RUN
                require(not self.events and pattern.fullmatch(event["run"])
                        and event.get("scenario", "normal") == self.scenario
                        and event["mode"] == "dashboard", "Wrong history run")
                if self.single:
                    require(all(re.fullmatch("ct-[0-9a-f]{12}", event[k]) for k in ("uid", "other"))
                            and event["uid"] != event["other"], "Wrong dashboard pair")
                if self.automated:
                    event["mode"] = "dashboard-test"
            else:
                require(self.events, "No dashboard setup")
            if kind == "request":
                require([e["type"] for e in self.events] == ["setup", "diagnosis", "read"]
                        and self.events[-1]["stage"] == "before" and self.events[-1]["status"] == 403
                        and self.events[-1]["hits"] == 0 and self.events[-1]["write"] == 403
                        and type(event["ttl"]) is int and event["ttl"] == (45 if self.scenario == "expiry" else 90),
                        "Approval without a verified initial denial or wrong grant duration")
                if self.single:
                    require(type(event["uses"]) is int and event["uses"] == 1
                            and self.events[0]["uid"] == event["uid"] == self.events[-1]["uid"]
                            and self.events[-1]["layer"] == "openshell", "Wrong dashboard or use count")
                else:
                    require("uses" not in event, "Wrong approval channel")
                if self.single and self.scenario == "normal":
                    require(set(event) <= {"type", "ts", "challenge", "until", "ttl", "uses", "uid", "reason"},
                            "Unexpected request fields on the approval channel")
                    validate_reason(event.get("reason"))
                else:
                    require("reason" not in event, "Unexpected agent request")
                challenge = event.pop("challenge")
                require(re.fullmatch(r"APPROVE [0-9a-f]{12}", challenge), "Invalid challenge")
                self.deadline = time.monotonic() + min(180, event["until"] - time.time())
                self.challenge, self.pending = challenge, secrets.token_hex(16)
            elif kind == "decision":
                require(event["decision"] in ("approved", "declined", "timeout"), "Invalid approval result")
                if self.automated and event["decision"] == "timeout" and self.pending:
                    # A silent timeout has no browser reply carrying the automated flag.
                    self.events[0]["mode"] = "dashboard"
                self.clear()
            elif kind == "unused":
                reason = UNUSED_REASONS[self.scenario]
                trigger, closed = event["revokeAtMs"], event["closedMs"]
                require([e["type"] for e in self.events[-3:]] == ["waiting", "revoking", "revoked"]
                        and event["reason"] == self.events[-1]["reason"] == self.events[-2]["reason"] == reason
                        and event["uid"] == self.events[0]["uid"] and event["spent"] is False
                        and type(event["status"]) is type(event["remaining"]) is type(event["hits"]) is int
                        and event["layer"] == "clawtrim" and event["status"] == 403
                        and event["remaining"] == event["hits"] == 0
                        and all(type(ms) in (int, float) and math.isfinite(ms) for ms in (trigger, closed))
                        and 0 < trigger <= closed, "Invalid unused grant evidence")
            require("challenge" not in event, "Unexpected approval material")
            self.events.append(event)
            self.update()

    def outcome(self, audited):
        decision = next(e["decision"] for e in audited if e["type"] == "decision")
        unused = any(e["type"] == "unused" for e in audited)
        if decision != "approved":
            require(not unused, "Unused grant without approval")
            return decision
        if self.scenario == "normal":
            return "verified"
        # A verified revocation is distinct from a verified history read.
        reads = [e for e in audited if e["type"] == "read"]
        require(unused and not any(e["type"] == "consumed" for e in audited)
                and [e["stage"] for e in reads] == ["before", "other", "after"]
                and all(e["status"] == e["write"] == 403 and e["hits"] == 0 for e in reads)
                and reads[-1]["layer"] == "openshell" and reads[-1]["uid"] == audited[0]["uid"]
                and reads[-1]["hash"] == reads[0]["hash"], "Missing verified unused-grant checks")
        return "unused"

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
                launch = SINGLE_LAUNCH if self.single else LAUNCH
                if self.scenario in UNUSED_REASONS:
                    launch = (*SINGLE_LAUNCH[:-1], "--dashboard-" + self.scenario)
                with subprocess.Popen((*launch, str(fd)), cwd=self.root, pass_fds=(fd,),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, start_new_session=True) as proc:
                    child.close()
                    try:
                        with host.makefile("rb") as stream:
                            while line := stream.readline(8192):
                                require(line.endswith(b"\n"), "Incomplete dashboard event")
                                self.receive(json.loads(line, object_pairs_hook=_unique))
                                problem = "task"
                    finally:
                        host.close()
                    code = proc.wait()
            require(code == 0 and self.events and self.events[-1]["type"] == "closed"
                    and self.events[-1].get("verified") is True,
                    "Incomplete history run")
            problem = "verification"
            audited = self.replay(run=self.events[0]["run"])
            require(comparable(audited) == comparable(self.events), "Live and audited events disagree")
            outcome = self.outcome(audited)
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
