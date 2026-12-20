"""OpenClaw baseline -> measured policy search -> fresh real agent acceptance."""
from collections import Counter
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import threading
import uuid

from . import access, agent, fixture
from .enforcement import (CANDIDATES, WRITE, Sandbox, command, decisions, expected_calls, require)
from .optimizer import optimize
from .workflow import Client


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def check_observations(task, state, observed):
    """Reject partial raw panels even if an omitted panel had no finding."""
    expected = [
        {"dashboard_uid": uid, "panel": p["title"], "datasource_uid": p["datasource"]["uid"]}
        for uid in task["dashboard_uids"] for p in state["dashboards"][uid]["panels"]
    ]
    require(sorted(map(digest, expected)) == sorted(map(digest, observed["panels"])),
            "Incomplete panel observations")
    require(sorted(observed["sources"]) == sorted(x["uid"] for x in state["datasources"]),
            "Incomplete datasource observations")


def check_probe(result, calls):
    require([(c["tool"], c["decision"]) for c in result["calls"]] == calls,
            "MCP client decisions differ from effective policy")
    tool, decision = calls[-1]
    if decision == "deny":
        require("report" not in result and result.get("blocked") == tool,
                "A denied task must stop on the rejected call")
        return "FAIL"
    require("blocked" not in result and "report" in result, "Missing report")
    return "PASS"


class Experiment:
    def __init__(self, box, out, *, showcase=False):
        self.box, self.out = box, out
        self.showcase = showcase
        self.seq = 0
        self.agents = []
        self.comparison = []
        self.run_id = out.name

    def emit(self, kind, **fields):
        if self.showcase:
            print("CTEVENT " + json.dumps({"type": kind, **fields}, separators=(",", ":")), flush=True)

    def progress(self, *args):
        if not self.showcase:
            print(*args, flush=True)

    def monitor(self, label, old, stop, seen):
        """Provisional MCP telemetry only. The main thread checks evidence independently."""
        while not stop.wait(0.75):
            try:
                logs = self.box.logs()
                self.publish_calls(label, (line for line in logs if line not in old), seen)
            except (OSError, subprocess.SubprocessError, RuntimeError):
                return  # The final evidence read still checks all decisions.

    def publish_calls(self, label, logs, seen):
        counts = Counter()
        for line in logs:
            counts[line] += 1
            if counts[line] > seen[line]:
                for tool, decision in decisions([line]):
                    if tool in CANDIDATES or tool == WRITE:
                        self.emit("mcp", stage=label, tool=tool, decision=decision)
                seen[line] = counts[line]

    def seed(self, variant):
        task = fixture.seed(self.box.graf, self.run_id, variant)
        state = fixture.snapshot(self.box.graf, task)
        fixture.expected(task, state)
        require(any(f["title"] == self.control for f in state["folders"]), "Host control absent")
        save(self.out / (variant + "-before.json"), {"task": task, "state": state})
        return task, state

    def unchanged(self):
        after = fixture.snapshot(self.box.graf, self.task)
        require(after == self.state, "Grafana changed during trial")
        return after

    def guard(self, label, policy):
        old = set(self.box.logs())
        result = self.box.probe(self.task["query"], "guard")
        calls = expected_calls((), guard=True)
        require(result["guard"] == "blocked" and result["http_status"] == 403 and
                result["error"]["detail"].startswith("MCP request blocked by a deny rule") and
                [(c["tool"], c["decision"]) for c in result["calls"]] == calls,
                "Missing MCP write rejection")
        logs = self.box.evidence(old, policy, calls)
        save(self.out / (label + "-guard.json"), {
            "probe": result, "supervisor": logs, "state_hash": digest(self.unchanged()),
        })
        self.emit("guard", stage=label, tool=WRITE, status=result["http_status"],
                  actor="probe", hash=policy["hash"])

    def compare(self, stage, policy, manifest):
        """Keep control traffic separate from the model and the subset search."""
        self.guard(stage, policy)
        record = access.measure(self.box, stage, policy, self.task, self.control)
        record["state_hash"] = digest(self.unchanged())
        save(self.out / (stage + "-access.json"), record)
        event = access.verify(record, stage, policy, self.task, self.state, manifest)
        self.comparison.append(event)
        self.emit("access", **event)
        self.progress("Access", stage, [(r["tool"], r["http_status"], r["hits"])
                                        for r in event["reads"]])
        return self.turn(stage + "-A", policy)

    def turn(self, label, policy, *, demo=False):
        self.progress("Agent", label)
        old = set(self.box.logs())
        path = self.out / (label + "-agent.json")
        self.emit("agent", stage=label)
        if self.showcase:
            stop, seen = threading.Event(), Counter()
            watcher = threading.Thread(target=self.monitor, args=(label, old, stop, seen))
            watcher.start()
        try:
            report, raw = agent.invoke(self.box.ip, self.task["query"], path, demo=demo)
        finally:
            if self.showcase:
                stop.set()
                watcher.join()
        self.box.check_client()
        calls = expected_calls(CANDIDATES)
        if demo:
            calls.extend(expected_calls((), guard=True))
            write = raw["write"]
            require(write["tool"] == WRITE and write["http_status"] == 403
                    and write["decision"] == report.pop("write", None) == "deny",
                    "Agent failed to report the native MCP denial")
        logs = self.box.evidence(old, policy, calls)
        if self.showcase:
            self.publish_calls(label, logs, seen)
        after = fixture.snapshot(self.box.graf, self.task)
        score = fixture.verify(self.task, self.state, after, report)
        save(self.out / (label + "-after.json"), after)
        save(self.out / (label + "-verification.json"), {
            "effective": policy, "observations": raw, "supervisor": logs, "score": score,
        })
        require(score["ok"], str(score["errors"]))
        check_observations(self.task, self.state, raw)
        meta = json.loads(path.read_text())
        require(all(a["session"] != meta["session"] for a in self.agents), "Reused agent session")
        row = {"stage": label, "session": meta["session"], "model": meta["model"],
               "exec_calls": meta["tools"]["calls"], "findings": len(report["findings"]),
               "duration_ms": meta["duration_ms"], "policy_hash": policy["hash"],
               "unchanged": score["unchanged"], "verified": score["ok"]}
        self.agents.append(row)
        self.emit("task", stage=label, findings=score["expected"]["findings"],
                  reported=len(report["findings"]), panels=len(raw["panels"]),
                  unchanged=score["unchanged"], duration_ms=row["duration_ms"], session=row["session"])
        if demo:
            self.emit("guard", stage=label, tool=WRITE, status=403, actor="agent", hash=policy["hash"])
        self.progress("Verified", label, row["findings"], "findings")
        return raw

    def evaluate(self, grants, stage):
        self.seq += 1
        try:
            policy = self.wide if stage == "baseline" else self.box.apply(grants)
            self.unchanged()
            old = set(self.box.logs())
            run = self.box.probe(self.task["query"], "replay")
            calls = expected_calls(grants)
            status = check_probe(run, calls)
            logs = self.box.evidence(old, policy, calls)
            after = self.unchanged()
            evidence = {"status": status, "policy_hash": policy["hash"],
                        "version": policy["version"], "state_hash": digest(after),
                        "supervisor": logs, "client": run}
            if status == "PASS":
                score = fixture.verify(self.task, self.state, after, run["report"])
                require(score["ok"], "Replay output differs from Grafana")
                require(all(run[k] == v for k, v in self.baseline_raw.items()),
                        "Replay diverged from agent observations")
                evidence["outcome"] = score["expected"]
            name = f"policy-{self.seq:02}.json"
            save(self.out / name, policy)
            evidence["effective"] = name
            self.emit("trial", stage=stage, index=self.seq, grants=list(grants), status=status,
                      blocked=run.get("blocked"), hash=policy["hash"])
            self.progress(f"{self.seq:02} {stage} {status}", run.get("blocked", "-"))
            return evidence
        except Exception as exc:
            self.progress("Uncertain trial", self.seq, type(exc).__name__, str(exc))
            raise

    def prepare(self, *, demo=False):
        box = self.box
        box.stage(demo=demo)
        host = Client(box.ip)
        tools = {t["name"] for t in host.rpc("tools/list", {})["tools"]}
        require((set(CANDIDATES) | {WRITE}) <= tools, "Missing MCP tools")
        self.control = "ClawTrim-Control-" + self.run_id
        control = host.call(WRITE, title=self.control)
        require(control["title"] == self.control, "Positive write control failed")
        self.task, self.state = self.seed("A")
        manifest = {
            "run": self.run_id, "openclaw": command("openclaw", "--version"),
            "model": agent.model_info(), "node": command("node", "--version"),
            "openshell": command("openshell", "--version"), "mcp": host.server,
            "grafana": fixture._api(box.graf, "health")["version"],
            "sandbox": box.initial, "client_sha256": box.client_hash,
            "host_control": control["title"], "baseline_state_hash": digest(self.state),
        }
        if not demo:
            manifest["access_schema"] = 1
        save(self.out / "manifest.json", manifest)
        self.emit("ready", model=agent.MODEL, grafana=manifest["grafana"],
                  openshell=manifest["openshell"].removeprefix("openshell "))
        return manifest

    def demo(self, bundle):
        from .audit import audit

        audited = audit(bundle)
        require(audited["subsets"], "Supply a full search bundle for the demo")
        minimum = audited["minimum"]
        source = (bundle / "verified-policy.yaml").read_bytes()
        prior = json.loads((bundle / "summary.json").read_text())
        manifest = self.prepare(demo=True)
        policy = self.box.apply(minimum)
        require(self.box.applied_yaml == source and policy["hash"] == prior["policy_hash"],
                "Policy changed since search. Run a new search for this lab.")
        raw = self.turn("demo-A", policy, demo=True)
        self.progress("OpenShell", raw["write"])
        return {
            **manifest, "status": "VERIFIED", "source_run": prior["run"], "minimum": minimum,
            "policy_hash": policy["hash"], "agents": self.agents, "write": raw["write"],
        }

    def run(self):
        box = self.box
        manifest = self.prepare()
        self.wide = box.apply(CANDIDATES)
        (self.out / "baseline.yaml").write_bytes(box.applied_yaml)
        self.baseline_raw = self.compare("baseline", self.wide, manifest)
        result = optimize(CANDIDATES, self.evaluate, exhaustive=True)
        save(self.out / "search.json", result)
        require(result["status"] == "VERIFIED", result.get("reason", "Search unverified"))
        minimum = result["minimum"]
        require(result["proof"]["removed"] == list(access.TOOLS),
                "Measured reads differ from removed grants")
        policy = box.effective()
        require(policy["hash"] == result["trials"][-1]["evidence"]["policy_hash"],
                "Unexpected final policy")
        self.emit("minimum", grants=minimum, removed=result["proof"]["removed"], hash=policy["hash"])
        self.compare("minimum", policy, manifest)
        restored = box.apply(CANDIDATES)
        require(restored["hash"] == self.wide["hash"], "Baseline policy not restored")
        self.compare("restored", restored, manifest)
        retrimmed = box.apply(minimum)
        require(retrimmed["hash"] == policy["hash"], "Minimum policy not restored")
        self.compare("retrimmed", retrimmed, manifest)
        original_task, original_state = self.task, self.state
        self.task, self.state = self.seed("B")
        self.turn("minimum-B", retrimmed)
        self.guard("holdout", retrimmed)
        require(fixture.snapshot(box.graf, original_task) == original_state, "Original fixture changed")
        require(agent.model_info() == manifest["model"], "Local model changed")
        proof = result["proof"]
        counts = Counter(t["status"] for t in result["trials"] if t["stage"] in ("baseline", "search"))
        return {
            **manifest, "status": "VERIFIED", "scope": "fixed Grafana workflow on tested MCP server",
            "agents": self.agents, "candidates": result["candidates"], "minimum": minimum,
            "policy_hash": policy["hash"], "proof": proof, "subset_results": dict(counts),
            "live_replays": self.seq, "write_guards_passed": len(self.comparison) + 1,
            "access": self.comparison,
        }


def execute(bundle=None, *, showcase=False):
    box = Sandbox()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    mode = "demo" if bundle else "search"
    suffix = "demo" if bundle else "agent"
    out = Path("evidence") / f"{stamp}-{suffix}-{uuid.uuid4().hex[:6]}"
    out.mkdir(parents=True)
    experiment = Experiment(box, out, showcase=showcase)
    experiment.progress("Evidence", out)
    experiment.emit("begin", run=out.name, mode=mode)
    try:
        summary = experiment.demo(bundle) if bundle else experiment.run()
        verified = box.applied_yaml
        summary["yaml_sha256"] = hashlib.sha256(verified).hexdigest()
    except BaseException:
        save(out / "summary.json", {"status": "INCONCLUSIVE"})
        raise
    finally:
        # Always leave the lab with no tools/call grants, including on failure.
        safe = box.apply(())
        save(out / "cleanup-effective.json", safe)
    (out / "verified-policy.yaml").write_bytes(verified)
    save(out / "summary.json", summary)
    (out / "SHA256SUMS").write_text("".join(
        hashlib.sha256(f.read_bytes()).hexdigest() + "  " + f.name + "\n"
        for f in sorted(out.iterdir()) if f.is_file() and f.name != "SHA256SUMS"))
    if showcase:
        from .audit import audit
        audit(out)
    experiment.emit("done", run=out.name, mode=mode)
    experiment.progress("VERIFIED", out, summary["minimum"])
    return out


def watch_cancel():
    """The dashboard owns stdin. Interrupt the Python trial, keeping the shell's cleanup alive."""
    if os.read(0, 5) == b"STOP\n":
        os.kill(os.getpid(), signal.SIGINT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", type=Path, help="Confirm a verified bundle with one live read/write turn")
    mode.add_argument("--showcase", action="store_true", help="Stream a full search and fresh demo as events")
    mode.add_argument("--dashboard", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.dashboard:
        args.showcase = True
        threading.Thread(target=watch_cancel, daemon=True).start()
    bundle = execute(args.demo, showcase=args.showcase)
    if args.showcase:
        execute(bundle, showcase=True)


if __name__ == "__main__":
    main()
