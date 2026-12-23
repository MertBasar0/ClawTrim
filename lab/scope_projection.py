"""Reconcile the two scripted comparisons of timed and single-use history access."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from .enforcement import WRITE, decisions, require
from .history import TOOL
from .study4_verify import _unique

RUNS = ("20261222T033514Z-scope-26e6abf3", "20261222T033800Z-scope-a335997d")
# Reviewed redaction. The exporter never updates this pin or writes an extract.
PUBLIC_SHA256 = "091fd7bf192f7af8777db438f0b2282e51e5bc7a33f6cbb6e6dd32293470fefb"

# Probe name in the export, local receipt, effective policy version and outcomes.
# Native reuses one grant for its pair. Scoped gets a new grant after restoration.
PROBES = {
    "native": (
        ("before", "native-before", 6, "policy_denied"),
        ("other", "native-other", 7, "allow"),
        ("first", "native-first", 7, "allow"),
        ("repeat", "native-repeat", 7, "allow"),
        ("pair", "native-pair", 7, "allow allow"),
        ("after", "native-after", 8, "policy_denied"),
    ),
    "scoped": (
        ("before", "scope-before", 9, "policy_denied"),
        ("other", "scope-other", 10, "wrong-uid"),
        ("first", "scope-first", 10, "allow"),
        ("repeat", "scope-repeat", 10, "spent"),
        ("after", "scope-after", 11, "policy_denied"),
        ("pair", "scope-pair", 12, "allow spent"),
        ("retry", "race-repeat", 12, "spent"),
        ("restored", "race-after", 13, "policy_denied"),
    ),
}


def encode(data):
    return (json.dumps(data, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _overlap(calls):
    if len(calls) == 1:
        return 0
    return min(c["endNs"] for c in calls) - max(c["startNs"] for c in calls)


def _probe(row, target, gate_events):
    from .history_audit import _time

    # Each client reports monotonic nanoseconds, independent of the supervisor's
    # millisecond UTC timestamps. Keep client order, even when client 2 wins.
    origin = min(r["sent"] for r in row["replies"])
    calls = []
    for reply in row["replies"]:
        layer = reply["layer"]
        reason = reply.get("reason", "allow" if layer == "grafana" else "policy_denied")
        gate_ns = None
        if gate_events:
            event, = [e for e in gate_events if e["uid"] == reply["uid"] and e["result"] == reason
                      and reply["sent"] <= e["at"] * 1e9 <= reply["finished"]]
            gate_ns = round(event["at"] * 1e9) - origin
        calls.append(dict(startNs=reply["sent"] - origin, endNs=reply["finished"] - origin,
                          status=reply["http"], layer=layer, reason=reason, gateNs=gate_ns))
    lines = row["supervisor"]
    loaded, *reads, write = [datetime.fromtimestamp(_time(line), timezone.utc).isoformat(timespec="milliseconds")
                             for line in lines]
    # Both reads have the same tool and decision. There is no per-client
    # correlation ID, so leave the UTC events in supervisor order.
    *allowed, blocked = decisions(lines)
    require(allowed and allowed == [(TOOL, allowed[0][1])] * len(calls) and blocked == (WRITE, "deny"),
            "Ambiguous OpenShell comparison decisions")
    policy = row["policy"]
    return dict(target=target, version=policy["version"], hash=policy["hash"], loaded=loaded,
                before=row["before"], after=row["after"], decision=allowed[0][1], readAt=reads,
                write=row["guard"]["http_status"], writeDecision=blocked[1], writeAt=write,
                overlapNs=_overlap(calls), calls=calls)


def project(root):
    """Audit both complete local experiments before selecting the published probes."""
    from .history_replay import _inventory, _read
    from .scope_verify import verify

    runs = []
    for name in RUNS:
        path = root / "evidence" / name
        original = _inventory(path)
        verify(path)
        setup = _read(path, "setup")
        run = dict(run=name[-8:], A=setup["A"]["uid"], B=setup["B"]["uid"])
        gates = {10: _read(path, "scoped/gate"), 12: _read(path, "race/gate")}
        for arm, probes in PROBES.items():
            run[arm] = {}
            for stage, label, version, _ in probes:
                row = _read(path, label)
                target = "B" if stage == "other" else "A"
                require(all(c["uid"] == run[target] for c in row["replies"]), "Wrong comparison target")
                events = gates[version]["events"] if version in gates else None
                run[arm][stage] = _probe(row, target, events)
        require(original == _inventory(path), "Comparison evidence changed during audit")
        runs.append(run)
    # scope_verify checks the same version, scripted approval and both time
    # limits for each run, including the separate scoped race window.
    data = dict(mode="scripted-test", openshell="openshell 0.1.9", ttl=60, gateTtl=30,
                tool=TOOL, writeTool=WRITE, runs=runs)
    validate(data)
    return data


def _fields(row, names):
    require(isinstance(row, dict) and set(row) == set(names.split()), "Unexpected comparison fields")


def _utc(text):
    dt = datetime.fromisoformat(text)
    require(dt.tzinfo == timezone.utc and dt.isoformat(timespec="milliseconds") == text,
            "Expected millisecond UTC evidence")
    return dt


def _check_calls(row, expected, gated):
    calls = row["calls"]
    require(type(calls) is list and len(calls) == len(expected), "Wrong number of comparison calls")
    for c in calls:
        _fields(c, "startNs endNs status layer reason gateNs")
        layer = {"allow": "grafana", "policy_denied": "openshell",
                 "wrong-uid": "clawtrim", "spent": "clawtrim"}[c["reason"]]
        require(c["layer"] == layer and type(c["status"]) is int
                and c["status"] == (200 if layer == "grafana" else 403),
                "Wrong responder or HTTP status")
        start, end, gate = c["startNs"], c["endNs"], c["gateNs"]
        require(type(start) is type(end) is int and 0 <= start < end < 60_000_000_000,
                "Invalid client timing")
        if gated:
            require(type(gate) is int and start <= gate <= end, "Gate outside client request")
        else:
            require(gate is None, "Unexpected gate event")
    require(sorted(c["reason"] for c in calls) == sorted(expected)
            and min(c["startNs"] for c in calls) == 0
            and type(row["overlapNs"]) is int and row["overlapNs"] == _overlap(calls),
            "Incorrect outcome, origin or overlap")
    if len(calls) == 2:
        require(row["overlapNs"] > 0 and len({(c["startNs"], c["endNs"]) for c in calls}) == 2,
                "Calls did not overlap or were duplicated")
        if gated:
            order = sorted(calls, key=lambda c: c["gateNs"])
            require(order[0]["gateNs"] < order[1]["gateNs"] and order[0]["reason"] == "allow",
                    "Gate did not consume the grant before refusing reuse")


def _check_run(run, name):
    _fields(run, "run A B native scoped")
    require(run["run"] == name[-8:] and run["A"] != run["B"]
            and all(re.fullmatch(r"ct-[a-f0-9]{12}", run[k]) for k in ("A", "B")),
            "Wrong run or ambiguous dashboards")
    previous = datetime.strptime(name[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    hashes = {}
    loads = {}
    counter = 2  # Both synthetic histories were sampled before the first probe.
    for arm, probes in PROBES.items():
        require(set(run[arm]) == {p[0] for p in probes}, "Incomplete probe sequence")
        for stage, _, version, result in probes:
            row = run[arm][stage]
            _fields(row, "target version hash loaded before after decision readAt write "
                         "writeDecision writeAt overlapNs calls")
            expected = result.split()
            allowed = result != "policy_denied"
            require(row["target"] == ("B" if stage == "other" else "A")
                    and row["decision"] == ("allow" if allowed else "deny")
                    and row["writeDecision"] == "deny" and type(row["write"]) is int and row["write"] == 403,
                    "Wrong dashboard or OpenShell decision")
            _check_calls(row, expected, gated=arm == "scoped" and allowed)
            require(type(row["before"]) is type(row["after"]) is int and row["before"] == counter
                    and row["after"] - counter == sum(c["status"] == 200 for c in row["calls"]),
                    "Inconsistent Grafana comparison counters")
            counter = row["after"]
            # The policy is reloaded for each grant and restoration. Its
            # contents stay the same for both scoped grants.
            digest = row["hash"]
            require(type(row["version"]) is int and row["version"] == version
                    and re.fullmatch("[0-9a-f]{64}", digest)
                    and hashes.setdefault((arm, allowed), digest) == digest,
                    "Unexpected policy or missing restoration")
            load, write = _utc(row["loaded"]), _utc(row["writeAt"])
            require(type(row["readAt"]) is list, "Expected supervisor read events")
            reads = [_utc(t) for t in row["readAt"]]
            require(len(reads) == len(expected) and reads == sorted(reads)
                    and (version in loads or previous < load)
                    and loads.setdefault(version, load) == load
                    and max(previous, load) < reads[0] <= reads[-1] < write,
                    "Inconsistent OpenShell event order")
            previous = write
    require(len(set(hashes.values())) == 4, "Expected distinct timed and scoped policies")
    return hashes


def validate(data):
    """Recompute both comparisons and the intersections of the client intervals."""
    try:
        _fields(data, "mode openshell ttl gateTtl tool writeTool runs")
        require(data["mode"] == "scripted-test" and data["openshell"] == "openshell 0.1.9"
                and data["tool"] == TOOL and data["writeTool"] == WRITE
                and type(data["ttl"]) is type(data["gateTtl"]) is int
                and (data["ttl"], data["gateTtl"]) == (60, 30)
                and type(data["runs"]) is list and len(data["runs"]) == len(RUNS),
                "Wrong comparison source, tools or grant limits")
        first, second = [_check_run(run, name) for run, name in zip(data["runs"], RUNS, strict=True)]
        require(first == second and len({r[k] for r in data["runs"] for k in ("A", "B")}) == 4,
                "Mismatched policies or reused dashboards across runs")
    except (LookupError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise RuntimeError("Malformed comparison extract") from exc


def public_data(root, *, audit_local=False):
    raw = (root / "docs/scope-comparison.json").read_bytes()
    require(sha256(raw).hexdigest() == PUBLIC_SHA256, "Unreviewed comparison extract")
    data = json.loads(raw, object_pairs_hook=_unique)
    validate(data)
    if audit_local:
        require(encode(project(root)) == raw, "Private comparison evidence and replay disagree")
    return data
