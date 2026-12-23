"""Local, host-operated dashboard history exercise. Run via lab/history.sh."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
import uuid

from . import access, agent, fixture, history, history_agent, history_audit
from .enforcement import Sandbox, WRITE, command, require
from .experiment import Experiment
from .history_audit import BASE, EXPANDED
from .history_channel import Dashboard
from .history_lease import check, save, temporary
from .policy_review import Catalog, MANAGED, read_policy


def load(path):
    return json.loads(path.read_text())


class HistorySandbox(Sandbox):
    def logs(self):
        # Several independent probes can legitimately share a single policy load.
        lines = command("openshell", "logs", self.name, "--source", "sandbox", "-n", "2000")
        return [line for line in lines.splitlines()
                if "engine:l7-mcp" in line or "CONFIG:LOADED" in line]


class Audit:
    # Only the normal single-use exercise delegates the first request to the model.
    agent_request = False

    def __init__(self, box, out, dashboard=None):
        self.box, self.out, self.dashboard = box, out, dashboard
        catalog = Catalog()
        review = catalog.review(catalog.identify(read_policy(MANAGED)), EXPANDED)
        require(catalog.minimum == BASE and review["baseline"] == list(BASE)
                and review["verdict"] == "REVIEW" and review["added"] == [history.TOOL]
                and (review["baseline_trial"], review["trial"]) == (31, 50), "Unverified baseline")
        base = box.apply(BASE)
        self.task = fixture.seed(box.graf, out.name)
        self.state = fixture.snapshot(box.graf, self.task)
        self.truth = history.prepare(box, self.task)
        self.uid = self.truth["uid"]
        self.session = history_agent.new_session()
        box.stage()
        client = history.client_source(box)
        self.sha = hashlib.sha256(client.encode()).hexdigest()
        box.run("sh", "-c", "cat > /sandbox/history.py", stdin=client)
        self.unchanged()
        save(out / "setup.json", {"sandbox": box.initial, "ip": box.ip, "model": agent.model_info(),
                                  "client": self.sha, "review": review, "policy": base,
                                  "task": self.task, "state": self.state, "truth": self.truth})
        self.other = None
        if dashboard is not None:
            self.announce(base)

    def announce(self, base, **fields):
        if self.dashboard is not None:
            self.dashboard.emit("setup", run=self.out.name, mode="dashboard", sandbox=self.box.name,
                                uid=self.uid, session=self.session, hash=base["hash"],
                                version=base["version"], **fields)

    def unchanged(self, *, history_snapshot=True):
        self.box.check_client()
        require(self.box.run("sha256sum", "/sandbox/history.py").split()[0] == self.sha,
                "History client changed")
        require((not history_snapshot or history.snapshot(self.box, self.uid) == self.truth)
                and fixture.snapshot(self.box.graf, self.task) == self.state,
                "Grafana fixture changed")

    def invoke(self, phase, name, truth):
        version = 1 if self.agent_request and phase == "before" else None
        return history_agent.invoke(self.session, self.box.ip, truth["uid"], phase,
                                    self.out / f"{name}-agent.json", truth, single=self.other is not None,
                                    request_version=version)

    def measure(self, name, policy, grants, *, phase=None):
        box = self.box
        check(box, policy, grants)
        # The single-use flow brackets the entire sequence with REST snapshots
        # in diagnosis(). Keep the history counter continuous between probes.
        single = self.other is not None
        self.unchanged(history_snapshot=not single)
        row = {"sandbox": box.initial, "policy": policy}
        old = set(box.logs())
        row["before"] = access.counters(box.graf)
        truth = self.other if single and phase == "other" else self.truth
        if single:
            row["started"] = time.monotonic()
        if phase:
            turn = self.invoke(phase, name, truth)
            row.update(agent=turn, observation=turn["observation"])
        else:
            row["observation"] = history.probe(box, self.uid)
        if single:
            row["finished"] = time.monotonic()
        row["after"] = access.counters(box.graf)
        row["guard"] = box.probe(self.task["query"], "guard")
        decision = "allow" if history.TOOL in grants else "deny"
        row["supervisor"] = box.evidence(old, policy, [(history.TOOL, decision), (WRITE, "deny")])
        self.unchanged(history_snapshot=not single)
        save(self.out / f"{name}.json", row)
        summary = history_audit.verify(row, truth, box.initial, box.ip, grants, agent=bool(phase),
                                       single_stage=phase if single else None)
        if self.dashboard is not None:
            fields = dict(row["agent"]["report"]) if phase == "during" else {}
            if single:
                fields.update(history_audit.scope_fields(row, truth["uid"]))
            self.dashboard.emit("read", stage=phase, status=summary["http_status"], hits=summary["hits"],
                                write=summary["write_status"], version=policy["version"], hash=policy["hash"],
                                **fields)
        print(name, "v" + str(policy["version"]), summary, flush=True)
        return row

    def diagnosis(self, name):
        policy = self.box.effective()
        check(self.box, policy, BASE)
        trial = Experiment(self.box, self.out)
        trial.task, trial.state = self.task, self.state
        trial.turn("diagnosis-" + name, policy)
        self.unchanged()
        if self.dashboard is not None:
            self.dashboard.emit("diagnosis", stage=name, findings=trial.agents[0]["findings"])
        return trial.agents[0]

    def active_reads(self, active, directory):
        return self.measure("during", active, EXPANDED, phase="during")

    def grant(self, base, directory, options):
        with temporary(self.box, base, self.uid, self.session, directory,
                       single=self.other is not None, **options) as active:
            return self.active_reads(active, directory) if active else None

    def run(self, *, test):
        options = {}
        if self.dashboard is not None:
            require(not test, "Scripted approval is disabled in the dashboard")
            options["responder"] = self.dashboard
        elif test:
            print("SCRIPTED TEST • synthetic approval • isolated integration sandbox")
            options["responder"] = lambda request: request.challenge
        prior = self.diagnosis("before")
        base = self.box.effective()
        first = self.measure("before", base, BASE, phase="before")
        if self.agent_request:
            require(first["agent"].get("request_version") == 1, "Missing agent request")
            options["request_turn"] = first["agent"]
        directory = self.out / "approval"
        middle = self.grant(base, directory, options)
        last = self.measure("after", self.box.effective(), BASE, phase="after")
        decision = load(directory / "decision.json")
        require(first["agent"]["session"] == last["agent"]["session"]
                and first["policy"]["hash"] == last["policy"]["hash"],
                "Wrong OpenClaw session or baseline")
        report = {"mode": decision["source"], "decision": decision["decision"],
                  "session": first["agent"]["session"], "uid": self.uid}
        if middle:
            trace = history_audit.verify_sequence([first, middle, last], self.truth,
                                                  self.box.initial, self.box.ip, single=self.other is not None)
            receipt = load(directory / "revocation.json")
            require(receipt["reason"] == "completed"
                    and receipt["version"] == middle["policy"]["version"]
                    and receipt["policy_hash"] == middle["policy"]["hash"], "Mismatched receipt")
            report.update(sequence=trace, result=middle["agent"]["report"], revocation=receipt)
        elif self.other is not None and decision["decision"] == "approved":
            report.update(unused=self.unused, revocation=load(directory / "revocation.json"))
        else:
            require(first["policy"] == last["policy"], "Unapproved change")
        post = self.diagnosis("after")
        require(post["session"] != prior["session"]
                and post["policy_hash"] == prior["policy_hash"] == base["hash"],
                "Diagnosis did not run afresh under the original policy")
        report["diagnosis"] = [prior, post]
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--test", action="store_true", help="scripted integration sandbox only")
    mode.add_argument("--dashboard", type=int, metavar="FD", help="private local monitor socket")
    args = parser.parse_args()
    branch = "integration" if args.test else "interactive"
    dashboard = None
    if args.dashboard is not None:
        branch = "dashboard"
        dashboard = Dashboard(args.dashboard)
    require(agent.LAB.parts[-4:] == ("clawtrim-lab", branch, "history", "clawtrim-lab")
            and agent.LAB.resolve() == agent.LAB, "Use lab/isolated bash lab/history.sh")
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-history-") + uuid.uuid4().hex[:8]
    out = Path("evidence") / name
    out.mkdir()
    print("Local evidence", out, flush=True)
    try:
        box = HistorySandbox()
        try:
            audit = Audit(box, out, dashboard)
            if args.test:
                from .history_controls import exercise
                controls = exercise(audit)
            report = audit.run(test=args.test)
            if args.test:
                report["controls"] = controls
            audit.unchanged()
            save(out / "final.json", {"state": fixture.snapshot(box.graf, audit.task),
                                      "truth": history.snapshot(box, audit.uid)})
        finally:
            require(box.identity() == box.initial, "Unexpected sandbox change during cleanup")
            reset = box.apply(())
            check(box, reset, ())
            save(out / "closed.json", reset)
        save(out / "summary.json", report)
        from .history_verify import verify
        result = verify(out)
        if dashboard is not None:
            dashboard.emit("closed", verified=True)
    except BaseException as error:
        save(out / "failure.json", {"error": type(error).__name__})
        raise
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
