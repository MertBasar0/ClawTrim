"""Single-dashboard, single-use access with real OpenClaw turns. Use lab/scope.sh."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import time
import uuid

from . import access, agent, fixture, history, history_agent
from .enforcement import command, require
from .history_audit import BASE, EXPANDED
from .history_channel import Dashboard, epoch
from .history_client import read_history
from .history_controls import wait_receipt
from .history_lease import AgentExited, Expired, TurnBinding, check, save
from .history_run import Audit, load
from .scope_run import ScopeBox, address, relay, verify_route
from .unused_run import IDLE, finish, waiting_agent
from .workflow import Client


class SingleAudit(Audit):
    def __init__(self, box, out, dashboard, control, upstream, scenario="normal"):
        # Defer announcing the run until both independent dashboards exist.
        super().__init__(box, out)
        self.other = history.prepare(box, self.task)
        self.control, self.upstream, self.dashboard = control, upstream, dashboard
        require(self.uid != self.other["uid"] and history.expected(self.truth) != history.expected(self.other),
                "Ambiguous dashboards")
        self.scenario = scenario
        self.agent_request = scenario == "normal"
        fields = {} if scenario == "normal" else {"scenario": scenario}
        if fields:
            box.run("sh", "-c", "cat > /sandbox/idle.py", stdin=IDLE)
        save(out / "scope.json", dict(other=self.other, upstream=upstream, archive=os.environ["SINGLE_ID"],
                                      openshell=command("openshell", "--version"), bound=True, **fields))
        self.announce(box.effective(), other=self.other["uid"], **fields)

    def invoke(self, phase, name, truth):
        if phase != "during":
            return super().invoke(phase, name, truth)
        return history_agent.invoke(self.session, self.box.ip, truth["uid"], phase,
                                    self.out / f"{name}-agent.json", truth, single=True, binding=self.binding)

    def grant(self, base, directory, options):
        with closing(TurnBinding(self.control)) as binding:
            self.binding = binding
            ttl = 45 if self.scenario == "expiry" else 90
            try:
                return super().grant(base, directory, dict(options, binding=binding, ttl=ttl))
            except (AgentExited, Expired) as exc:
                # Only an intentional, fully measured wait can count as a
                # verified exercise. Other interruptions retain a failed task.
                if type(exc) is not {"exit": AgentExited, "expiry": Expired}.get(self.scenario):
                    raise
        self.check_unused(directory)
        return None

    def check_unused(self, directory):
        receipt = load(directory / "revocation.json")
        ticket = load(directory / "gate.json")
        start = receipt["monotonic"]["started"]
        require(ticket["uid"] == self.uid and ticket["spent"] is False
                and [(e["uid"], e["result"]) for e in ticket["events"]] == [(self.other["uid"], "wrong-uid")],
                "Unexpected use of the grant")
        # Direct host check is independent of the subsequent OpenShell denial.
        result = read_history(Client(self.box.ip), self.uid)
        counts = access.counters(self.box.graf)
        save(directory / "host.json", dict(uid=self.uid, result=result, checked=time.monotonic(), counts=counts))
        require(result["http_status"] == 403 and result["blocked"] == {"layer": "clawtrim", "reason": "closed"},
                "Gate remained open")
        history.verify_counters(load(self.out / "before.json")["before"], counts, False)
        self.unused = dict(reason=receipt["reason"], uid=self.uid, spent=ticket["spent"], remaining=0,
                           hits=0, status=result["http_status"], layer=result["blocked"]["layer"],
                           revokeAtMs=receipt["revoke_at_ms"], closedMs=round((ticket["closed"] - start) * 1000, 1))
        self.dashboard.emit("unused", **self.unused)

    def idle(self, directory, window):
        # Run the synchronization command in the same approved OpenClaw
        # session. Only the host releases it. Wait inside the lease so normal
        # context cleanup can never be the trigger for a successful exercise.
        with waiting_agent(self.box, self.session, uuid.uuid4().hex, binding=self.binding) as (proc, _, turn):
            require(time.monotonic() < window["until"] and self.dashboard.emit("waiting"),
                    "Lost approval or expired before the wait")
            if self.scenario == "exit":
                finish(self.box, proc, turn)
            remaining = max(0, window["until"] - time.monotonic())
            receipt = wait_receipt(directory / "revocation.json", timeout=remaining + 30)
            if self.scenario == "expiry":
                require(receipt["reason"] == "expired" and proc.poll() is None, "Expected expiry with agent alive")
                check(self.box, self.box.effective(), BASE)
                finish(self.box, proc, turn)
        save(self.out / "idle-agent.json", turn)

    def active_reads(self, active, directory):
        # The relay is closed until the trusted host has activated and checked the
        # native policy. The agent neither supplies a grant nor holds a credential.
        verify_route(self.box, self.out, self.upstream)
        request = load(directory / "decision.json")
        window = load(directory / "window.json")
        require(request["decision"] == "approved" and request["uid"] == self.uid
                and request["session"] == self.session and request["ip"] == self.box.ip
                and request["uses"] == 1 and request["added"] == [history.TOOL]
                and window["uid"] == self.uid and window["hash"] == active["hash"]
                and window["version"] == active["version"] and time.monotonic() < window["until"],
                "Incorrect single-use approval")
        check(self.box, active, EXPANDED)
        if self.dashboard is not None:
            require(self.dashboard.emit("armed", until=epoch(window["until"])), "Lost approval channel")
        self.measure("other", active, EXPANDED, phase="other")
        if self.scenario != "normal":
            return self.idle(directory, window)
        middle = super().active_reads(active, directory)
        self.measure("repeat", active, EXPANDED, phase="repeat")
        return middle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--terminal", action="store_true")
    mode.add_argument("--test", action="store_true")
    mode.add_argument("--dashboard", type=int, metavar="FD")
    mode.add_argument("--dashboard-exit", type=int, metavar="FD")
    mode.add_argument("--dashboard-expiry", type=int, metavar="FD")
    args = parser.parse_args()
    scenario = "exit" if args.dashboard_exit is not None else "expiry" if args.dashboard_expiry is not None else "normal"
    fd = {"exit": args.dashboard_exit, "expiry": args.dashboard_expiry, "normal": args.dashboard}[scenario]
    dashboard = Dashboard(fd) if fd is not None else None
    box = ScopeBox()
    require(box.lab == agent.LAB and agent.LAB.parents[1].name == os.environ["SINGLE_ID"],
            "Use lab/isolated bash lab/scope.sh")
    history_agent._database()
    out = Path("evidence") / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-single-") + uuid.uuid4().hex[:8])
    out.mkdir()
    print("Local evidence", out, flush=True)
    try:
        upstream = box.ip
        with relay(upstream) as control:
            box.ip = address("gate")
            try:
                audit = SingleAudit(box, out, dashboard, control, upstream, scenario)
                report = audit.run(test=args.test)
                audit.unchanged()
                report["other"] = audit.other["uid"]
                if scenario != "normal":
                    report["scenario"] = scenario
                save(out / "other-final.json", history.snapshot(box, report["other"]))
                save(out / "final.json", dict(state=fixture.snapshot(box.graf, audit.task),
                                               truth=history.snapshot(box, audit.uid)))
            finally:
                require(box.identity() == box.initial, "Changed sandbox during cleanup")
                reset = box.apply(())
                check(box, reset, ())
                save(out / "closed.json", reset)
        save(out / "summary.json", report)
        from .single_verify import verify
        verify(out)
        if dashboard is not None:
            dashboard.emit("closed", verified=True)
    except BaseException as error:
        save(out / "failure.json", {"error": type(error).__name__})
        raise
    print("VERIFIED", report["decision"], report["mode"], out)


if __name__ == "__main__":
    main()
