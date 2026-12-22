"""Single-dashboard, single-use access with real OpenClaw turns. Use lab/scope.sh."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
from pathlib import Path
import time
import uuid

from . import agent, fixture, history, history_agent
from .enforcement import command, require
from .history_audit import EXPANDED
from .history_channel import Dashboard, epoch
from .history_lease import check, save
from .history_run import Audit, load
from .scope_run import ScopeBox, address, relay, verify_route


class SingleAudit(Audit):
    def __init__(self, box, out, dashboard, control, upstream):
        # Defer announcing the run until both independent dashboards exist.
        super().__init__(box, out)
        self.other = history.prepare(box, self.task)
        self.control, self.upstream, self.dashboard = control, upstream, dashboard
        require(self.uid != self.other["uid"] and history.expected(self.truth) != history.expected(self.other),
                "Ambiguous dashboards")
        save(out / "scope.json", dict(other=self.other, upstream=upstream, archive=os.environ["SINGLE_ID"],
                                      openshell=command("openshell", "--version")))
        self.announce(box.effective(), other=self.other["uid"])

    def invoke(self, phase, name, truth):
        if phase != "during" or self.dashboard is None:
            return super().invoke(phase, name, truth)
        # Announce consumption at admission, before the model has finished
        # processing the result. Only the normal verifier publishes revisions.
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(super().invoke, phase, name, truth)
            while True:
                done = job.done()
                if self.control("spent"):
                    self.dashboard.emit("consumed", uid=self.uid, remaining=0)
                    break
                if done:
                    job.result()
                    raise RuntimeError("Missing gate consumption")
                time.sleep(.1)
            return job.result()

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
        try:
            grant = self.control("arm", uid=request["uid"], seconds=request["ttl"], deadline=window["until"])
            require(grant["uid"] == self.uid and grant["until"] == window["until"], "Wrong gate target or clock")
            if self.dashboard is not None:
                require(self.dashboard.emit("armed", until=epoch(grant["until"])), "Lost approval channel")
            self.measure("other", active, EXPANDED, phase="other")
            middle = super().active_reads(active, directory)
            self.measure("repeat", active, EXPANDED, phase="repeat")
            return middle
        finally:
            save(directory / "gate.json", self.control("close"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--terminal", action="store_true")
    mode.add_argument("--test", action="store_true")
    mode.add_argument("--dashboard", type=int, metavar="FD")
    args = parser.parse_args()
    dashboard = Dashboard(args.dashboard) if args.dashboard is not None else None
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
                audit = SingleAudit(box, out, dashboard, control, upstream)
                report = audit.run(test=args.test)
                audit.unchanged()
                report["other"] = audit.other["uid"]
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
