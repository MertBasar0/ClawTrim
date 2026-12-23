"""Live scoped history feasibility test. Only used by lab/scope.sh."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import select
import subprocess
import time
import uuid

from . import access, fixture, history
from .enforcement import HERE, WRITE, command, expected_calls, render, require
from .history_audit import BASE, EXPANDED
from .history_lease import check, save, temporary
from .history_run import HistorySandbox
from .scope_verify import verify

NET = os.environ.get("SCOPE_NET", "")


def address(role):
    info = json.loads(command("docker", "inspect", NET + "-" + role))[0]
    nets = info["NetworkSettings"]["Networks"]
    require(info["State"]["Running"] and list(nets) == [NET] and not info["HostConfig"]["PortBindings"],
            "Not a disposable internal container")
    return nets[NET]["IPAddress"]


class ScopeBox(HistorySandbox):
    def __init__(self):
        self.lab = Path(os.environ["LAB"])
        require(re.fullmatch(r"/tmp/ct-grant\.[a-zA-Z0-9]{8}(?:/history)?/clawtrim-lab", str(self.lab))
                and self.lab.resolve() == self.lab and Path.home() == self.lab / "home"
                and re.fullmatch("ct-scope-[a-f0-9]{12}", NET)
                and command("docker", "network", "inspect", "-f", "{{.Internal}}", NET) == "true"
                and "https://127.0.0.1:27670" in command("openshell", "status"),
                "Use lab/isolated bash lab/scope.sh")
        self.name = (self.lab / "agent-name").read_text().strip()
        require(self.name == command("node", "lab/backend.mjs", "--agent"), "Wrong disposable workspace")
        self.initial = self.identity()
        self.ip, self.graf = address("mcp"), address("grafana")
        self.client = (HERE / "workflow.py").read_text()
        self.replay = self.client + "\n" + (HERE / "replay.py").read_text()


def rule_probes(box, uid, out):
    """Compare the working name selector with one adding a dashboard UID."""
    results = {}
    for label, field in (("name", ""), ("uid", ", arguments.uid: " + uid)):
        before = box.effective()
        path = out / (label + ".yaml")
        source = render(box.ip, EXPANDED)
        source = source.replace("tool: " + history.TOOL, "params: {name: " + history.TOOL + field + "}")
        path.write_text(source)
        result = subprocess.run(["openshell", "policy", "set", box.name, "--policy", str(path),
                                 "--wait", "--timeout", "30"], text=True, capture_output=True, timeout=45)
        after = box.effective()
        results[label] = {"code": result.returncode, "message": (result.stderr + result.stdout)[:1200],
                          "before": before, "after": after}
        print("rule", label, result.returncode, results[label]["message"][:400])
        print("readback", {key: after.get(key) for key in ("version", "active_version", "status")})
        # In 0.1.9 a failed apply can still be described as effective by policy get.
        # Do not use it. Require supervisor confirmation for every measured policy.
        results[label]["loaded"] = [line for line in box.logs() if "CONFIG:LOADED" in line][-1:]
    save(out / "rules.json", results)
    base = box.apply(BASE)
    require(results["name"]["code"] == 0 and results["uid"]["code"] != 0
            and "L7 policy validation failed" in results["uid"]["message"],
            "Unexpected native selector behaviour")
    return base


def measure(box, out, label, policy, targets, expected):
    old = set(box.logs())
    before = access.counters(box.graf)[history.TOOL]
    source = box.client + "\n" + (HERE / "scope_client.py").read_text()
    replies = json.loads(box.run("python3", "-I", "-", box.ip, *[t["uid"] for t in targets], stdin=source))
    after = access.counters(box.graf)[history.TOOL]
    guard = box.probe(label, "guard")
    calls = [(history.TOOL, "deny" if r["layer"] == "openshell" else "allow") for r in replies]
    log = box.evidence(old, policy, calls + [(WRITE, "deny")])
    save(out / (label + ".json"), dict(policy=policy, before=before, after=after, replies=replies,
                                      supervisor=log, guard=guard))
    actual = sorted(r.get("reason", r["layer"]) for r in replies)
    print(label, "v" + str(policy["version"]), actual, [r["http"] for r in replies], "GET", after-before)
    require(max(r["sent"] for r in replies) < min(r["finished"] for r in replies), "Requests did not overlap")
    require(actual == sorted(expected) and after-before == expected.count("grafana")
            and guard["http_status"] == 403, "Unexpected access outcome")
    for r, truth in zip(replies, targets, strict=True):
        require(r["uid"] == truth["uid"] and r["http"] == (200 if r["layer"] == "grafana" else 403)
                and r.get("versions") == (history.expected(truth)["versions"] if r["http"] == 200 else None),
                "Wrong history response")


def diagnose(box, out, label, policy, task, state):
    check(box, policy, BASE)
    old = set(box.logs())
    result = box.probe(task["query"], "replay")
    supervisor = box.evidence(old, policy, expected_calls(BASE))
    after = fixture.snapshot(box.graf, task)
    score = fixture.verify(task, state, after, result["report"])
    save(out / (label + ".json"), dict(policy=policy, supervisor=supervisor, result=result, after=after))
    require(score["ok"] and len(result["report"]["findings"]) == 3, "Original diagnosis failed")
    print(label, "3/3")


def lease(box, out, name, uid, ttl=60):
    session = "agent:clawtrim:history-" + uuid.uuid4().hex
    return temporary(box, box.effective(), uid, session, out / name,
                     responder=lambda req: req.challenge, ttl=ttl)


def native(box, out, task, state, a, b):
    base = rule_probes(box, a["uid"], out)
    diagnose(box, out, "diagnose-native", base, task, state)
    measure(box, out, "native-before", base, [a], ["openshell"])
    with lease(box, out, "native", a["uid"]) as active:
        measure(box, out, "native-other", active, [b], ["grafana"])
        measure(box, out, "native-first", active, [a], ["grafana"])
        measure(box, out, "native-repeat", active, [a], ["grafana"])
        measure(box, out, "native-pair", active, [a, a], ["grafana", "grafana"])
    measure(box, out, "native-after", box.effective(), [a], ["openshell"])


@contextmanager
def relay(upstream):
    # No HTTP management interface or host port. Commands travel only through
    # the container's stdin. EOF closes the grant and exits the process.
    args = ["docker", "run", "--rm", "--pull", "never", "--network", NET, "--name", NET + "-gate",
            "--label", "clawtrim.scope=" + os.environ["SINGLE_ID"],
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "-i", "-v", f"{HERE.resolve()}/scope_gate.py:/gate.py:ro", "clawtrim-probe:v1",
            "python3", "-IBu", "/gate.py", upstream]
    # The lease watchdog retains the pipe when the worker group is interrupted.
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                          start_new_session=True) as proc:
        def message(op=None, **fields):
            if op:
                print(json.dumps(dict(op=op, **fields)), file=proc.stdin, flush=True)
            require(select.select([proc.stdout], [], [], 10)[0], "No reply from the scope gate")
            reply = json.loads(proc.stdout.readline())
            require(reply["status"] == ("ok" if op else "ready"), "No confirmation from gate")
            return reply.get("receipt")

        try:
            message()
            yield message
        finally:
            proc.stdin.close()
            if proc.poll() is None and not select.select([proc.stdout], [], [], 10)[0]:
                command("docker", "stop", "-t", "5", NET + "-gate")
            require(proc.wait(timeout=10) == 0, "Gate did not close cleanly")


def verify_route(box, out, upstream):
    # One ordinary MCP initialization to the original address. It must be
    # unreachable to the sandbox once only the gate appears in the policy.
    source = box.client + """
try:
    Client(sys.argv[1])
except (OSError, ValueError) as e:
    print(json.dumps({"error":type(e).__name__, "http":getattr(e,"code",None)}))
else:
    print(json.dumps({"connected":True}))
"""
    def logs():
        return command("openshell", "logs", box.name, "--source", "sandbox", "-n", "200").splitlines()

    previous = set(logs())
    response = json.loads(box.run("python3", "-I", "-", upstream, stdin=source))
    for _ in range(20):
        lines = [line for line in logs() if line not in previous and upstream in line]
        if any("NET:OPEN" in s and "DENIED" in s and "transparent_tcp_policy_denied" in s for s in lines):
            break
        time.sleep(.2)
    else:
        raise RuntimeError("No OpenShell evidence of direct upstream denial")
    print("Direct upstream", response, [l[:130] for l in lines][:3])
    save(out / "route.json", dict(response=response, events=lines, upstream=upstream, policy=box.effective()))
    require("error" in response, "Direct upstream exposed to sandbox")


@contextmanager
def ticket(control, directory, seconds=30):
    # Bind to the approval written by the existing host, not to a client parameter.
    request = json.loads((directory / "decision.json").read_bytes())
    require(request["source"] == "scripted-test" and request["decision"] == "approved"
            and request["added"] == [history.TOOL] and seconds < request["ttl"], "Unexpected approval")
    control("arm", uid=request["uid"], seconds=seconds)
    try:
        yield
    finally:
        save(directory / "gate.json", control("close"))


def scoped(box, out, task, state, a, b):
    upstream = box.ip
    with relay(upstream) as control:
        box.ip = address("gate")
        base = box.apply(BASE)
        diagnose(box, out, "diagnose-before", base, task, state)
        measure(box, out, "scope-before", base, [a], ["openshell"])
        with lease(box, out, "scoped", a["uid"]) as active:
            verify_route(box, out, upstream)
            measure(box, out, "scope-closed", active, [a], ["closed"])
            with ticket(control, out / "scoped"):
                measure(box, out, "scope-other", active, [b], ["wrong-uid"])
                measure(box, out, "scope-first", active, [a], ["grafana"])
                measure(box, out, "scope-repeat", active, [a], ["spent"])
        measure(box, out, "scope-after", box.effective(), [a], ["openshell"])

        with lease(box, out, "race", a["uid"]) as active:
            with ticket(control, out / "race"):
                measure(box, out, "scope-pair", active, [a, a], ["grafana", "spent"])
                measure(box, out, "race-repeat", active, [a], ["spent"])
        measure(box, out, "race-after", box.effective(), [a], ["openshell"])

        with lease(box, out, "expiry", a["uid"]) as active:
            with ticket(control, out / "expiry", seconds=2):
                time.sleep(2.1)
                measure(box, out, "scope-expired", active, [a], ["expired"])
        measure(box, out, "expiry-after", box.effective(), [a], ["openshell"])
        with lease(box, out, "reverse", b["uid"]) as active:
            with ticket(control, out / "reverse"):
                measure(box, out, "reverse-other", active, [a], ["wrong-uid"])
                measure(box, out, "reverse-first", active, [b], ["grafana"])
                measure(box, out, "reverse-repeat", active, [b], ["spent"])
        measure(box, out, "reverse-after", box.effective(), [b], ["openshell"])
        diagnose(box, out, "diagnose-after", box.effective(), task, state)
        final = dict(A=history.snapshot(box, a["uid"]), B=history.snapshot(box, b["uid"]),
                     state=fixture.snapshot(box.graf, task), gate=box.ip)
        save(out / "final.json", final)
        require(final == dict(A=a, B=b, state=state, gate=box.ip), "Grafana fixture changed")


def main():
    box = ScopeBox()
    out = Path("evidence") / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-scope-") + uuid.uuid4().hex[:8])
    out.mkdir()
    print("Evidence", out)
    try:
        box.apply(BASE)
        task = fixture.seed(box.graf, out.name)
        state = fixture.snapshot(box.graf, task)
        a, b = history.prepare(box, task), history.prepare(box, task)
        require(a["uid"] != b["uid"] and history.expected(a) != history.expected(b), "Ambiguous controls")
        save(out / "setup.json", dict(task=task, state=state, A=a, B=b, sandbox=box.initial,
                                      upstream=box.ip, version=command("openshell", "--version")))
        native(box, out, task, state, a, b)
        scoped(box, out, task, state, a, b)
    finally:
        reset = box.apply(())
        check(box, reset, ())
        save(out / "closed.json", reset)
    print("Verified", len(verify(out)), "probe groups. Native NO-GO. Isolated gate GO.")


if __name__ == "__main__":
    main()
