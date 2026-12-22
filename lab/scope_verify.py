"""Recompute the local two-dashboard feasibility checks without Docker or inference."""
from pathlib import Path
import sys

from . import fixture, history
from .enforcement import WRITE, decisions, expected_calls, render, require, validate
from .history_audit import BASE, EXPANDED, _guard, _time
from .history_replay import _read
from .history_verify import check_receipt

# Each tuple describes a fresh approval, its target, its active probes and
# its final, native denial. A separate target exercises reversed permissions.
WINDOWS = (
    ("native", "A", (("native-other", "B", "allow"), ("native-first", "A", "allow"),
                     ("native-repeat", "A", "allow"), ("native-pair", "A", "allow allow")), "native-after"),
    ("scoped", "A", (("scope-closed", "A", "closed"), ("scope-other", "B", "wrong-uid"),
                     ("scope-first", "A", "allow"), ("scope-repeat", "A", "spent")), "scope-after"),
    ("race", "A", (("scope-pair", "A", "allow spent"), ("race-repeat", "A", "spent")), "race-after"),
    ("expiry", "A", (("scope-expired", "A", "expired"),), "expiry-after"),
    ("reverse", "B", (("reverse-other", "A", "wrong-uid"), ("reverse-first", "B", "allow"),
                      ("reverse-repeat", "B", "spent")), "reverse-after"),
)


def trace(row, host, calls):
    lines = row["supervisor"]
    times = [_time(line) for line in lines]
    require(len(lines) == len(calls) + 1 and "CONFIG:LOADED" in lines[0]
            and f'[hash:{row["policy"]["hash"]}]' in lines[0]
            and all(f"POST http://{host}:8000/mcp " in line for line in lines[1:])
            and decisions(lines) == calls and times == sorted(times), "Wrong OpenShell trace")
    return times[1], times[-1]


def check_gate(grant, uid, expected, receipt):
    require(grant["uid"] == uid and grant["until"] - grant["started"] == (2 if expected[0][1] == "expired" else 30)
            and receipt["monotonic"]["granted"] <= grant["started"] < grant["closed"]
            <= receipt["monotonic"]["revoking"], "Gate outside approved window")
    previous = grant["started"]
    for event, (target, reason, requests) in zip(grant["events"], expected, strict=True):
        require(event["uid"] == target and event["result"] == reason
                and previous <= event["at"] <= grant["closed"]
                and (event["at"] >= grant["until"]) == (reason == "expired")
                and any(r["sent"] <= event["at"] * 1e9 <= r["finished"] for r in requests),
                "Gate, client and deadline disagree")
        previous = event["at"]


def verify(root):
    def read(name):
        return _read(Path(root), name)

    setup, final = read("setup"), read("final")
    box, gate, upstream = setup["sandbox"], final["gate"], setup["upstream"]
    require(setup["version"] == "openshell 0.1.9" and gate != upstream
            and setup["A"]["uid"] != setup["B"]["uid"]
            and history.expected(setup["A"]) != history.expected(setup["B"])
            and final == {k: setup[k] for k in ("A", "B", "state")} | {"gate": gate},
            "Ambiguous dashboards or changed Grafana state")
    rules = read("rules")
    control, candidate = rules["name"], rules["uid"]
    for label, field in (("name", ""), ("uid", ", arguments.uid: " + setup["A"]["uid"])):
        expected = render(upstream, EXPANDED).replace(
            "tool: " + history.TOOL, "params: {name: " + history.TOOL + field + "}")
        require((Path(root) / (label + ".yaml")).read_text() == expected, "Unexpected selector")
    validate(control["after"], box["name"], upstream, EXPANDED)
    require(control["code"] == 0 and f'[hash:{control["after"]["hash"]}]' in control["loaded"][-1]
            and candidate["code"] != 0 and "L7 policy validation failed" in candidate["message"]
            and candidate["before"] == control["after"] and candidate["loaded"] == control["loaded"],
            "Missing rule comparison")
    route = read("route")
    require(route["upstream"] == upstream and "error" in route["response"]
            and route["policy"] == read("scope-closed")["policy"]
            and any("NET:OPEN" in line and "DENIED" in line and f" -> {upstream}:8000 " in line
                    and "transparent_tcp_policy_denied" in line for line in route["events"]),
            "Missing network policy denial")

    def diagnosis(label, host, baseline):
        record = read(label)
        require(record["policy"] == baseline and fixture.verify(setup["task"], setup["state"],
                record["after"], record["result"]["report"])["ok"]
                and len(record["result"]["report"]["findings"]) == 3, "Diagnosis regression")
        trace(record, host, expected_calls(BASE))

    rows = []
    last_event = 0
    last_count = None

    def probe(label, host, target, expected):
        nonlocal last_event, last_count
        row = read(label)
        native_deny = expected == ["openshell"]
        validate(row["policy"], box["name"], host, BASE if native_deny else EXPANDED)
        _guard(row["guard"])
        calls = [(history.TOOL, "deny" if native_deny else "allow")] * len(expected)
        start, end = trace(row, host, calls + [(WRITE, "deny")])
        replies = row["replies"]
        require(last_event < start and type(row["before"]) is type(row["after"]) is int
                and row["before"] >= 0 and (last_count is None or last_count == row["before"])
                and row["after"] - row["before"] == expected.count("allow")
                and len(replies) == len(expected)
                and all(type(r["sent"]) is type(r["finished"]) is int for r in replies)
                and max(r["sent"] for r in replies) < min(r["finished"] for r in replies),
                "Reused event, changed counter or non-overlapping calls")
        last_event, last_count = end, row["after"]
        received = {}
        for reply in replies:
            layer = reply["layer"]
            require(reply["uid"] == setup[target]["uid"] and reply["http"] == (200 if layer == "grafana" else 403),
                    "Wrong target or tool status")
            if layer == "grafana":
                require(reply["versions"] == history.expected(setup[target])["versions"], "Wrong version history")
                reason = "allow"
            else:
                require("versions" not in reply, "Denied read returned data")
                if layer == "openshell":
                    require(reply["error"]["layer"] == "l7" and reply["error"]["error"] == "policy_denied",
                            "Expected native enforcement")
                    reason = "openshell"
                else:
                    require(layer == "clawtrim" and reply["reason"] in ("closed", "wrong-uid", "spent", "expired"),
                            "Unexpected refusal")
                    reason = reply["reason"]
            received.setdefault(reason, []).append(reply)
        require(sorted(r for r, items in received.items() for _ in items) == sorted(expected), "Wrong outcome")
        rows.append(dict(label=label, target=target, status=[r["http"] for r in replies],
                         gets=row["after"] - row["before"], version=row["policy"]["version"]))
        return row["policy"], [(setup[target]["uid"], key, received[key]) for key in expected]

    baseline, _ = probe("native-before", upstream, "A", ["openshell"])
    diagnosis("diagnose-native", upstream, baseline)
    for name, target, cases, after in WINDOWS:
        host = upstream if name == "native" else gate
        if name == "scoped":
            baseline, _ = probe("scope-before", gate, "A", ["openshell"])
            diagnosis("diagnose-before", gate, baseline)
        active = None
        events = []
        for label, board, outcome in cases:
            policy, attempts = probe(label, host, board, outcome.split())
            require(active is None or active == policy, "Policy changed within an approval")
            active = policy
            if outcome != "closed":
                events.extend(attempts)
        restored, _ = probe(after, host, target, ["openshell"])
        decision, receipt = read(name + "/decision"), read(name + "/revocation")
        uid = setup[target]["uid"]
        require(decision["source"] == "scripted-test" and decision["uid"] == uid and decision["ttl"] == 60
                and decision["ip"] == host and decision["instance"] == box["main_process_instance_id"]
                and decision["sandbox"] == box["name"] and restored["policy"] == baseline["policy"]
                and active["policy"] == {**baseline["policy"], "network_policies":active["policy"]["network_policies"]}
                and active["hash"] != baseline["hash"], "Wrong approval or baseline")
        check_receipt(decision, receipt, baseline, active, restored, "completed")
        if name != "native":
            check_gate(read(name + "/gate"), uid, events, receipt)
        baseline = restored
    diagnosis("diagnose-after", gate, baseline)
    closed = read("closed")
    validate(closed, box["name"], gate, ())
    require(closed["version"] > baseline["version"], "Missing final cleanup")
    return rows


if __name__ == "__main__":
    checks = verify(sys.argv[1])
    for row in checks:
        print("{label:16} {target} v{version:<2} {status} GET +{gets}".format(**row))
    print(f"VERIFIED {len(checks)} probes, {len(checks)} writes denied, 3 diagnoses, final tool grants 0")
    print("OpenShell tool permission alone: NO-GO | Single isolated gate: GO for prototype")
