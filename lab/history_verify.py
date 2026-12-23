"""Check a completed local history bundle without Docker, a model or a gateway."""
from datetime import datetime
import json
import math
from pathlib import Path
import sys

from . import agent, fixture, history, history_audit
from .enforcement import decisions, expected_calls, require, validate
from .experiment import check_observations
from .history_audit import BASE, EXPANDED
from .optimizer import optimize
from .study4_verify import _unique
from .policy_review import Catalog


def check_receipt(decision, receipt, first, active, restored, reason):
    require(decision["decision"] == "approved" and decision["added"] == [history.TOOL]
            and decision["ttl"] == receipt["ttl"] and 0 < receipt["ttl"] <= 120
            and receipt["reason"] == reason and receipt["rollback_ms"] >= 0
            and decision["version"] == first["version"] < active["version"] < restored["version"]
            and decision["policy_hash"] == first["hash"] == restored["hash"] == receipt["restored_hash"]
            and receipt["version"] == active["version"] and receipt["policy_hash"] == active["hash"]
            and receipt["restored_version"] == restored["version"], "Wrong approval or revocation")
    times = [datetime.fromisoformat(t) for t in
             (decision["requested"], decision["decided"], receipt["started"],
              receipt["granted"], receipt["revoked"])]
    if "monotonic" in receipt or decision.get("source") in ("dashboard", "dashboard-test"):
        # UTC may be adjusted while a lease is active. Compare the two durations
        # to the same watchdog clock that enforced the deadline.
        points = receipt.get("monotonic", {})
        stamps = [points.get(k) for k in ("started", "granted", "revoking", "revoked")]
        require(all(type(t) in (int, float) and math.isfinite(t) for t in stamps)
                and stamps == sorted(stamps), "Missing or unordered watchdog clock")
        start, granted, revoke, finish = stamps
        require(granted - start < receipt["ttl"]
                and round((revoke - start) * 1000, 1) == receipt["revoke_at_ms"]
                and round((finish - revoke) * 1000, 1) == receipt["rollback_ms"]
                and times[3] <= datetime.fromisoformat(receipt["revoking"]) <= times[4],
                "Watchdog clock disagrees with receipt")
    else:
        elapsed = (times[-1] - times[2]).total_seconds() * 1000
        require(abs(elapsed - receipt["revoke_at_ms"] - receipt["rollback_ms"]) <= 100,
                "Inconsistent legacy receipt timing")
    require(all(t.utcoffset() is not None for t in times)
            and times == sorted(times) and (times[1] - times[0]).total_seconds() <= 180
            and (times[3] - times[2]).total_seconds() < receipt["ttl"]
            and receipt["revoke_at_ms"] > 0
            and (receipt["revoke_at_ms"] >= receipt["ttl"] * 1000) == (reason == "expired"),
            "Inconsistent approval timing")


def verify(directory, *, single=False):
    """Shared baseline checks. Single-use bundles also require single_verify.verify."""
    root = Path(directory)

    def read(name):
        return json.loads((root / (name + ".json")).read_text(encoding="utf-8"), object_pairs_hook=_unique)

    setup, report = read("setup"), read("summary")
    sandbox, ip, truth = setup["sandbox"], setup["ip"], setup["truth"]
    task, state = setup["task"], setup["state"]
    require(read("final") == {"state": state, "truth": truth} and not (root / "failure.json").exists(),
            "Unfinished run or changed Grafana state")
    catalog = Catalog()
    require(catalog.minimum == BASE and catalog.review(BASE, EXPANDED) == setup["review"],
            "Wrong original task review")
    validate(setup["policy"], sandbox["name"], ip, BASE)
    validate(read("closed"), sandbox["name"], ip, ())
    approval = read("approval/decision")
    require(("uses" in approval) == single and ("other" in report) == single
            and (single or not {"reason", "request_call"}.intersection(approval))
            and (single or not {"unused", "scenario"}.intersection(report)), "Wrong approval mode")
    first, last = read("before"), read("after")
    require(report["session"] == first["agent"]["session"] == last["agent"]["session"]
            and approval["session"] == first["agent"]["session_key"] == last["agent"]["session_key"]
            and approval["sandbox"] == sandbox["name"] and approval["ip"] == ip
            and approval["instance"] == sandbox["main_process_instance_id"]
            and approval["uid"] == truth["uid"] == report["uid"]
            and approval["version"] == first["policy"]["version"]
            and approval["policy_hash"] == first["policy"]["hash"]
            and approval["added"] == [history.TOOL]
            and approval["ttl"] == (45 if single and report.get("scenario") == "expiry" else 90)
            and approval["source"] == report["mode"] in ("terminal", "dashboard", "dashboard-test", "scripted-test")
            and approval["decision"] == report["decision"] in ("approved", "declined", "timeout")
            and first["policy"]["hash"] == setup["policy"]["hash"]
            and read("closed")["version"] > last["policy"]["version"],
            "Invalid session or approval scope")
    if single and "unused" in report:
        # Full agent, timer, gate and host-probe reconciliation in single_verify.
        rows = [first, last]
        receipt = read("approval/revocation")
        middle = read("other")
        require(approval["decision"] == "approved" and receipt == report["revocation"]
                and "sequence" not in report and "result" not in report
                and first["policy"]["policy"] == last["policy"]["policy"]
                and middle["policy"]["policy"] == {**first["policy"]["policy"],
                    "network_policies": middle["policy"]["policy"]["network_policies"]},
                "Unexpected history result or policy changes after unused grant")
        check_receipt(approval, receipt, first["policy"], middle["policy"], last["policy"],
                      {"exit": "agent-exit", "expiry": "expired"}[report["scenario"]])
    elif approval["decision"] == "approved":
        middle = read("during")
        rows = [first, middle, last]
        result = history_audit.verify_sequence(rows, truth, sandbox, ip, single=single)
        receipt = read("approval/revocation")
        check_receipt(approval, receipt, first["policy"], middle["policy"], last["policy"], "completed")
        require(report["sequence"] == result and report["result"] == history.expected(truth)
                and report["revocation"] == receipt, "Wrong reported outcome")
    else:
        rows = [first, last]
        for row, phase in zip(rows, ("before", "after")):
            history_audit.verify(row, truth, sandbox, ip, BASE, agent=True, single_stage=phase if single else None)
            require(row["agent"]["phase"] == phase, "Wrong denied phase")
        require(first["policy"] == last["policy"]
                and first["agent"]["seq"][-1] < last["agent"]["seq"][0]
                and first["agent"]["commands"][0]["id"] != last["agent"]["commands"][0]["id"]
                and not any((root / f).exists() for f in
                            ("during.json", "during-agent.json", "approval/revocation.json"))
                and "revocation" not in report
                and "sequence" not in report and "result" not in report, "Unapproved access")
    for row in rows:
        require(read(row["agent"]["phase"] + "-agent") == row["agent"], "Inconsistent transcript")

    sessions = {report["session"]}
    for label, entry, row in zip(("diagnosis-before", "diagnosis-after"),
                                 report["diagnosis"], (first, last), strict=True):
        turn, proof = read(label + "-agent"), read(label + "-verification")
        score = fixture.verify(task, state, read(label + "-after"), agent.parse_report(turn["final"]))
        check_observations(task, state, proof["observations"])
        commands = [f"python3 -I /sandbox/ct.py {ip} {mode} {task['query']}" for mode in ("panels", "sources")]
        require(score["ok"] and proof["score"] == score and entry["verified"] is True
                and [call["command"] for call in turn["commands"]] == commands
                and all(c["host"] == "sandbox" and c["exit_code"] == 0 for c in turn["commands"])
                and turn["provider"] == "ollama" and turn["stop"] == "stop"
                and turn["tools"]["tools"] == ["exec"] and turn["tools"]["calls"] == 2
                and not turn["tools"].get("failures")
                and entry["findings"] == len(score["expected"]["findings"])
                and entry["session"] == turn["session"] and turn["session"] not in sessions
                and turn["model"] == agent.MODEL and turn["sandbox"]["sandboxed"]
                and turn["prompt"] == agent.prompt(ip, task["query"], version=2)
                and proof["effective"] == row["policy"] and entry["policy_hash"] == row["policy"]["hash"]
                and f'[hash:{entry["policy_hash"]}]' in proof["supervisor"][0]
                and decisions(proof["supervisor"]) == expected_calls(BASE), "Invalid diagnosis")
        sessions.add(turn["session"])

    if report["mode"] == "scripted-test" and not single:
        verify_controls(read, report, truth, sandbox, ip, setup["policy"])
    else:
        require("controls" not in report and setup["policy"] == first["policy"],
                "Unexpected test controls or policy change")
    return report


def verify_controls(read, report, truth, sandbox, ip, initial):
    def measure(label, grants):
        row = read(label)
        history_audit.verify(row, truth, sandbox, ip, grants)
        return row["policy"]

    target = read("approval/decision")

    def decision_for(label):
        value = read(label + "/decision")
        require(value["source"] == "scripted-test"
                and all(value[k] == target[k] for k in ("session", "uid", "sandbox", "instance", "ip", "added")),
                "Wrong control mode or scope")
        return value

    current = initial
    cases = ("declined", "timeout", "task-error", "expired", "owner-lost")
    for label in cases:
        decision = decision_for(label)
        closed = measure(label + "-closed", BASE)
        if label in ("declined", "timeout"):
            require(current == closed and decision["decision"] == label, "Unexpected access")
        else:
            active = measure(label + "-active", EXPANDED)
            check_receipt(decision, read(label + "/revocation"), current, active, closed, label)
        current = closed

    for name, final in (("delta-1-baseline", "delta-2-search-read"),
                        ("delta-3-restore", "delta-4-ablation-read"),
                        ("delta-5-restore", "delta-closed")):
        active = read(name + "-read")["policy"]
        closed = read(final)["policy"]
        check_receipt(decision_for(name), read(name + "/revocation"), current, active, closed, "completed")
        current = closed
    require(current == read("before")["policy"], "Wrong baseline after controls")
    trial = 0

    def evaluate(delta, stage):
        nonlocal trial
        trial += 1
        policy = measure(f"delta-{trial}-{stage}-read", EXPANDED if delta else BASE)
        if delta:
            return {"status": "PASS", "outcome": history.expected(truth), "policy_hash": policy["hash"]}
        return {"status": "FAIL", "policy_hash": policy["hash"]}

    proof = optimize((history.TOOL,), evaluate, exhaustive=True)
    require(proof["status"] == "VERIFIED" and proof == read("delta")
            and proof["minimum"] == [history.TOOL]
            and report["controls"] == {**dict.fromkeys(cases, "PASS"), "minimum_addition": proof["minimum"]}
            and measure("delta-closed", BASE)["hash"] == initial["hash"], "Invalid control result")


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1]), indent=2))
