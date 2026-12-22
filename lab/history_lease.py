"""Host-only approval and revocation of one fixed OpenShell policy change.

The agent has no channel to the prompt or to the lease control pipe. This
Linux lab has a single trusted host and one exclusive, disposable sandbox.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import re
import secrets
import select
import signal
import sys
import termios
import time

from .enforcement import command, require, validate
from .history import TOOL
from .history_audit import BASE, EXPANDED
from .history_channel import Dashboard, epoch


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def save(path, data):
    """Publish only complete records. A run never replaces another run's files."""
    temp = path.with_suffix(".part")
    with temp.open("x") as out:
        json.dump(data, out, indent=2, allow_nan=False)
        out.write("\n")
    temp.rename(path)


@dataclass(frozen=True)
class Request:
    uid: str
    session: str
    sandbox: str
    instance: str
    policy_hash: str
    version: int
    ip: str
    ttl: int
    challenge: str
    until: float
    single: bool = False

    def prompt(self):
        scope = (f"ClawTrim will forward at most ONE history call for {self.uid} in this sandbox.\n"
                 if self.single else "This allows history reads of ANY visible dashboard in this sandbox.\n")
        return (
            f"\nDashboard change audit · {self.uid} · {self.session}\n"
            f"OpenShell {self.sandbox} / {self.instance} · {self.ip}:8000/mcp\n"
            f"Current policy v{self.version} {self.policy_hash}\n"
            f"Add ONLY {TOOL} for this task. Begin rollback at {self.ttl}s or sooner.\n"
            f"{scope}"
            "create_folder stays denied. Restore the three reads on exit or timeout.\n"
            f"To grant, type {self.challenge} and press Enter. Any other answer declines.\n> "
        )


def terminal(request):
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Host terminal required")
    fd = sys.stdin.fileno()
    require(termios.tcgetattr(fd)[3] & termios.ICANON, "Use a line-buffered terminal")
    termios.tcflush(fd, termios.TCIFLUSH)
    print(request.prompt(), end="", flush=True)
    if not select.select([fd], [], [], max(0, request.until - time.monotonic()))[0]:
        return None
    raw = os.read(fd, 128)
    return raw[:-1].decode("ascii", "replace") if raw.endswith(b"\n") else ""


def check(box, policy, grants):
    require(box.initial == box.identity(), "Sandbox changed")
    validate(policy, box.name, box.ip, grants)
    require(box.effective() == policy, "Policy changed")


def approve(box, base, uid, session, ttl, out, *, responder=terminal, wait=180, single=False):
    require(re.fullmatch(r"ct-[0-9a-f]{12}", uid)
            and re.fullmatch(r"agent:clawtrim:history-[0-9a-f]{32}", session)
            and type(single) is bool and type(ttl) is int and 1 <= ttl <= (90 if single else 120)
            and type(wait) is int and 1 <= wait <= 180,
            "Invalid request scope or deadline")
    check(box, base, BASE)
    request = Request(uid, session, box.name, box.initial["main_process_instance_id"],
                      base["hash"], base["version"], box.ip, ttl,
                      "APPROVE " + secrets.token_hex(6), time.monotonic() + wait, single)
    started = now()
    answer = responder(request)
    check(box, base, BASE)
    decision = ("timeout" if answer is None or time.monotonic() >= request.until
                else "approved" if answer == request.challenge else "declined")
    source = "terminal" if responder is terminal else "scripted-test"
    if isinstance(responder, Dashboard):
        source = "dashboard-test" if responder.automated else "dashboard"
    record = {key: value for key, value in vars(request).items() if key not in ("challenge", "until", "single")}
    if request.single:
        record["uses"] = 1
    save(out / "decision.json", {**record, "requested": started, "decided": now(),
                                 "source": source,
                                 "added": [TOOL], "decision": decision})
    if isinstance(responder, Dashboard):
        responder.emit("decision", decision=decision)
    return request if decision == "approved" else None


def restore(box, base):
    """A failed restore cannot count as success, even if the sandbox was stopped."""
    for _ in range(2):
        try:
            require(box.identity() == box.initial, "Cannot restore a replaced sandbox")
            restored = box.apply(BASE)
            require(restored["hash"] == base["hash"] and restored["policy"] == base["policy"],
                    "Restored policy differs from baseline")
            check(box, restored, BASE)
            return restored
        except Exception:
            continue
    if box.identity() == box.initial:
        command("openshell", "sandbox", "stop", box.name)
    raise RuntimeError("Could not verify revocation. Emergency sandbox stop requested")


def _interrupt(*_):
    raise TimeoutError("Approval window interrupted")


def _watch(box, base, request, out, control, ready, dashboard=None):
    """The only writer for both policy transitions. EOF also covers owner death."""
    os.setsid()
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGALRM):
        signal.signal(sig, _interrupt)
    check(box, base, BASE)
    require(request.sandbox == box.name and request.ip == box.ip
            and request.instance == box.initial["main_process_instance_id"]
            and request.policy_hash == base["hash"] and request.version == base["version"]
            and time.monotonic() < request.until, "Stale approval")
    # The sole dashboard reply is consumed before the fork. EOF or further
    # input means the trusted monitor is gone or out of protocol.
    owners = [control] if dashboard is None else [control, dashboard]
    require(not select.select(owners, [], [], 0)[0], "Owner disconnected before grant")
    started = time.monotonic()
    record = {"started": now(), "ttl": request.ttl, "reason": "activation-error"}
    try:
        signal.setitimer(signal.ITIMER_REAL, request.ttl)
        active = box.apply(EXPANDED)
        check(box, active, EXPANDED)
        require(active["policy"] == {**base["policy"], "network_policies": active["policy"]["network_policies"]}
                and active["version"] > base["version"] and active["hash"] != base["hash"],
                "Unexpected change outside the temporary grant")
        granted = time.monotonic()
        record.update(granted=now(), version=active["version"], policy_hash=active["hash"])
        remaining = started + request.ttl - time.monotonic()
        require(remaining > 0, "Expired while activating")
        if request.single:
            # Both processes and the relay use the same Linux monotonic clock.
            # Starting the gate later must never extend the approval.
            save(out / "window.json", dict(until=started + request.ttl, version=active["version"],
                                           uid=request.uid, hash=active["hash"]))
        if dashboard is not None:
            require(dashboard.emit("active", until=epoch(started + request.ttl),
                                   version=active["version"], hash=active["hash"]),
                    "Lost dashboard during activation")
        os.write(ready, b"1")
        signal.setitimer(signal.ITIMER_REAL, 0)
        readable = select.select(owners, [], [], max(0, started + request.ttl - time.monotonic()))[0]
        if dashboard in readable:
            record["reason"] = "owner-lost"
        elif control in readable:
            msg = os.read(control, 1)
            record["reason"] = {b"C": "completed", b"E": "task-error", b"": "owner-lost"}[msg]
        if time.monotonic() >= started + request.ttl:
            record["reason"] = "expired"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        revoke = time.monotonic()
        try:
            record["revoking"] = now()
            if dashboard is not None:
                dashboard.emit("revoking", reason=record["reason"])
        finally:
            restored = restore(box, base)
        finished = time.monotonic()
        if "granted" in record:
            record["monotonic"] = dict(started=started, granted=granted, revoking=revoke, revoked=finished)
        record.update(revoked=now(), revoke_at_ms=round((revoke - started) * 1000, 1),
                      rollback_ms=round((finished - revoke) * 1000, 1),
                      restored_hash=restored["hash"], restored_version=restored["version"])
        save(out / "revocation.json", record)
        if dashboard is not None:
            dashboard.emit("revoked", reason=record["reason"], rollbackMs=record["rollback_ms"],
                           version=restored["version"], hash=restored["hash"])


class Expired(RuntimeError):
    pass


@contextmanager
def temporary(box, base, uid, session, out, *, ttl=90, responder=terminal, wait=180, single=False):
    """Yield None for a denied request. Only a successful close returns normally."""
    out.mkdir()
    request = approve(box, base, uid, session, ttl, out, responder=responder, wait=wait, single=single)
    if request is None:
        yield None
        return
    control, write = os.pipe()
    read, ready = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read)
        os.close(write)
        try:
            _watch(box, base, request, out, control, ready,
                   responder if isinstance(responder, Dashboard) else None)
        except BaseException:
            os._exit(1)
        os._exit(0)
    os.close(control)
    os.close(ready)
    msg = b"E"
    try:
        require(os.read(read, 1) == b"1", "Could not activate temporary read")
        active = box.effective()
        check(box, active, EXPANDED)
        yield active
        msg = b"C"
    finally:
        os.close(read)
        try:
            os.write(write, msg)
        except BrokenPipeError:
            pass
        finally:
            os.close(write)
        _, status = os.waitpid(pid, 0)
        if status or not (out / "revocation.json").is_file():
            restore(box, base)
            raise RuntimeError("Watchdog failed. Baseline restored by owner")
        receipt = json.loads((out / "revocation.json").read_text())
        current = box.effective()
        check(box, current, BASE)
        require(current["hash"] == base["hash"] == receipt["restored_hash"]
                and current["version"] == receipt["restored_version"],
                "Could not verify baseline restoration")
        if receipt["reason"] == "expired":
            raise Expired("Temporary access expired")
        require(receipt["reason"] == ("completed" if msg == b"C" else "task-error"),
                "Unexpected revocation reason")
