"""Host-only approval and revocation of one fixed OpenShell policy change.

The agent has no channel to the prompt or to the lease control pipe. This
Linux lab has a single trusted host and one exclusive, disposable sandbox.
"""
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import re
import secrets
import select
import signal
import socket
import sys
import termios
import time

from .access_request import validate_request
from .enforcement import command, require, validate
from .history import TOOL, verify_result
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
    reason: str | None = None
    request_call: str | None = None

    def prompt(self):
        scope = (f"ClawTrim will forward at most ONE history call for {self.uid} in this sandbox.\n"
                 if self.single else "This allows history reads of ANY visible dashboard in this sandbox.\n")
        author = ("Access request · prepared by ClawTrim" if self.reason is None else
                  f"Access request · written by OpenClaw\nAgent's reason. Not verified.\n{json.dumps(self.reason)}")
        return (
            f"\n{author}\n\nDashboard change audit · {self.uid} · {self.session}\n"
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


def _request_fields(turn, uid, session, ip):
    """Bind the explanation to the denied exec. No model field sets the grant."""
    require(type(turn.get("request_version")) is int and turn["request_version"] == 1
            and turn["phase"] == "before" and turn["passed"] is True and turn["session_key"] == session,
            "Invalid access request turn")
    call, = turn["commands"]
    require(isinstance(call["id"], str) and call["id"].strip() and call["host"] == "sandbox"
            and call["command"] == f"python3 -I /sandbox/history.py {ip} {uid}",
            "Wrong access request command")
    observation = turn["observation"]
    verify_result(observation, {"uid": uid}, False)
    request = validate_request(turn["final"], uid, observation["calls"][0]["tool"])
    return {"reason": request["reason"], "request_call": call["id"]}


def approve(box, base, uid, session, ttl, out, *, responder=terminal, wait=180, single=False, request_turn=None):
    require(re.fullmatch(r"ct-[0-9a-f]{12}", uid)
            and re.fullmatch(r"agent:clawtrim:history-[0-9a-f]{32}", session)
            and type(single) is bool and type(ttl) is int and 1 <= ttl <= (90 if single else 120)
            and type(wait) is int and 1 <= wait <= 180,
            "Invalid request scope or deadline")
    require(request_turn is None or (single and ttl == 90), "Unexpected agent request scope")
    fields = {} if request_turn is None else _request_fields(request_turn, uid, session, box.ip)
    check(box, base, BASE)
    request = Request(uid, session, box.name, box.initial["main_process_instance_id"],
                      base["hash"], base["version"], box.ip, ttl,
                      "APPROVE " + secrets.token_hex(6), time.monotonic() + wait, single, **fields)
    started = now()
    answer = responder(request)
    check(box, base, BASE)
    decision = ("timeout" if answer is None or time.monotonic() >= request.until
                else "approved" if answer == request.challenge else "declined")
    source = "terminal" if responder is terminal else "scripted-test"
    if isinstance(responder, Dashboard):
        source = "dashboard-test" if responder.automated else "dashboard"
    record = {key: value for key, value in vars(request).items()
              if key not in ("challenge", "until", "single") and value is not None}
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


@dataclass(frozen=True)
class AgentBinding:
    """Host-only Linux pidfd and relay control. The watchdog owns both transitions."""
    pidfd: int
    relay: Callable[..., dict | None]


class TurnBinding:
    """The host starts the approved CLI turn after the negative control.

    Transfer its open Linux pidfd once. Neither the browser nor the agent can
    name a process or write to the watchdog. The watchdog alone owns the relay.
    """
    def __init__(self, relay):
        self.relay = relay
        self.host, self.watcher = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.host.settimeout(5)
        self.sent = False
        self.exit_close = None

    def close(self):
        self.host.close()
        self.watcher.close()

    def attach(self, fd):
        require(not self.sent, "Cannot replace the bound agent")
        self.sent = True
        require(socket.send_fds(self.host, [b"A"], [fd]) == 1 and self.host.recv(1) == b"A",
                "Watchdog could not bind the agent")

    def wait(self, owners, until, record, dashboard, uid):
        # The wrong-UID probe and retry have separate CLI lifetimes.
        # The relay still scopes the grant to the whole sandbox.
        watched = [*owners, self.watcher]
        fd = None
        consumed = False
        while True:
            delay = until - time.monotonic()
            if delay <= 0:
                return "expired"
            poll = dashboard is not None and fd is not None and not consumed
            readable = select.select(watched, [], [], min(.1, delay) if poll else delay)[0]
            if time.monotonic() >= until:
                return "expired"
            if dashboard in readable:
                return "owner-lost"
            if self.watcher in readable:
                msg, fds, flags, _ = socket.recv_fds(self.watcher, 1, 1, socket.MSG_CMSG_CLOEXEC)
                # The owner can disappear before sending the CLI pidfd. Do
                # not lose the gate and policy receipts in that interval.
                if not msg and not fds and not flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC):
                    return "owner-lost"
                require(msg == b"A" and len(fds) == 1 and not flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC),
                        "Invalid agent descriptor")
                fd, = fds
                os.set_inheritable(fd, False)
                watched.remove(self.watcher)
                watched.append(fd)
                record["agent_bound"] = time.monotonic()
                try:
                    self.watcher.sendall(b"A")
                except (BrokenPipeError, ConnectionResetError):
                    return "owner-lost"
            if fd in readable:
                record["agent_exit"] = time.monotonic()
                if not consumed:
                    # Admission and conditional release share the gate lock.
                    stamp = now()
                    result = self.relay("close-unused")
                    if result["spent"] is False:
                        self.exit_close = (record["agent_exit"], stamp, result)
                        return "agent-exit"
                    require(result == {"spent": True}, "Unconfirmed grant state on exit")
            if not consumed and (fd in readable or (poll and self.relay("spent"))):
                consumed = True
                if dashboard is not None:
                    require(dashboard.emit("consumed", uid=uid, remaining=0), "Lost consumption channel")
            if fd in readable:
                # A spent grant stays spent for the independent retry probe.
                watched.remove(fd)
                fd = None
            if owners[0] in readable:
                return _owner_reason(owners[0])


def _owner_reason(control):
    return {b"C": "completed", b"E": "task-error", b"": "owner-lost"}[os.read(control, 1)]


def _watch(box, base, request, out, control, ready, dashboard=None, binding=None):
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
    if isinstance(binding, AgentBinding):
        owners.append(binding.pidfd)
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
            if binding is not None:
                require(not select.select(owners, [], [], 0)[0], "Agent disconnected during activation")
                grant = binding.relay("arm", uid=request.uid, seconds=request.ttl, deadline=started + request.ttl)
                require(grant["uid"] == request.uid and grant["until"] == started + request.ttl,
                        "Gate disagrees with watchdog")
        if dashboard is not None:
            require(dashboard.emit("active", until=epoch(started + request.ttl),
                                   version=active["version"], hash=active["hash"]),
                    "Lost dashboard during activation")
        os.write(ready, b"1")
        signal.setitimer(signal.ITIMER_REAL, 0)
        if isinstance(binding, TurnBinding):
            record["reason"] = binding.wait(owners, started + request.ttl, record, dashboard, request.uid)
        else:
            readable = select.select(owners, [], [], max(0, started + request.ttl - time.monotonic()))[0]
            if binding is not None and binding.pidfd in readable:
                record["reason"] = "agent-exit"
            elif dashboard in readable:
                record["reason"] = "owner-lost"
            elif control in readable:
                record["reason"] = _owner_reason(control)
        early_close = isinstance(binding, TurnBinding) and binding.exit_close is not None
        if not early_close and time.monotonic() >= started + request.ttl:
            record["reason"] = "expired"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        revoke = time.monotonic()
        ticket = None
        try:
            record["revoking"] = now()
            if isinstance(binding, TurnBinding) and binding.exit_close is not None:
                revoke, record["revoking"], ticket = binding.exit_close
                save(out / "gate.json", ticket)
            elif binding is not None:
                ticket = binding.relay("close")
                save(out / "gate.json", ticket)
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
            # Show the measured closure even if a failed CLI never returns a
            # usable task result. Independent probes have their own events.
            detail = {}
            if (record["reason"] in ("agent-exit", "expired") and ticket and ticket.get("spent") is False
                    and ticket["uid"] == request.uid and ticket["until"] == started + request.ttl
                    and revoke <= ticket["closed"] <= finished):
                detail = dict(uid=request.uid, spent=False, revokeAtMs=record["revoke_at_ms"],
                              closedMs=round((ticket["closed"] - started) * 1000, 1))
            dashboard.emit("revoked", reason=record["reason"], rollbackMs=record["rollback_ms"],
                           version=restored["version"], hash=restored["hash"], **detail)


class Expired(RuntimeError):
    pass


class AgentExited(RuntimeError):
    pass


@contextmanager
def temporary(box, base, uid, session, out, *, ttl=90, responder=terminal, wait=180, single=False,
              binding=None, request_turn=None):
    """Yield None for a denied request. Only a successful close returns normally."""
    require(binding is None or (single and isinstance(binding, (AgentBinding, TurnBinding))),
            "Expected single-use agent binding")
    out.mkdir()
    request = approve(box, base, uid, session, ttl, out, responder=responder, wait=wait, single=single,
                      request_turn=request_turn)
    if request is None:
        yield None
        return
    control, write = os.pipe()
    read, ready = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read)
        os.close(write)
        if isinstance(binding, TurnBinding):
            binding.host.close()
        try:
            _watch(box, base, request, out, control, ready,
                   responder if isinstance(responder, Dashboard) else None, binding)
        except BaseException:
            os._exit(1)
        os._exit(0)
    os.close(control)
    os.close(ready)
    if isinstance(binding, TurnBinding):
        binding.watcher.close()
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
        # Preserve errors from the bound task even if the watchdog has
        # independently started revocation in the meantime.
        if binding is not None and msg == b"E" and receipt["reason"] in ("agent-exit", "expired"):
            pass
        elif binding is not None and receipt["reason"] == "agent-exit":
            raise AgentExited("Agent exited during temporary access")
        elif receipt["reason"] == "expired":
            raise Expired("Temporary access expired")
        else:
            require(receipt["reason"] == ("completed" if msg == b"C" else "task-error"),
                    "Unexpected revocation reason")
