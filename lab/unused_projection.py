"""Reconcile unspent grants with OpenClaw exits, OpenShell decisions and Grafana counts."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import re

from .enforcement import WRITE, require
from .history import TOOL
from .history_failures import RECEIPT, REQUEST
from .history_verify import check_receipt
from .study4_verify import _unique

RUN = "20261223T022738Z-unused-04d4626a"
CASES = ("unused-exit", "unused-expired")
# The exporter only reads this reviewed projection. It cannot refresh the pin.
PUBLIC_SHA256 = "4bf5202f397b8ed07accdaf4c8b9692256bcc59b1cf1c95ab5d37a42279dab23"


def encode(data):
    return (json.dumps(data, indent=2, allow_nan=False) + "\n").encode("utf-8")


def project(root):
    """Project only checked measurements. Exclude agent, host and process identifiers."""
    from .unused_verify import verify

    setup, cases, closed = verify(root / "evidence" / RUN)
    rules = closed["policy"]["network_policies"]["grafana"]["endpoints"][0]["rules"]
    data = dict(run=RUN[-8:], mode=cases[0]["decision"]["source"], model=setup["model"]["name"],
                openshell=setup["openshell"], execs=sum(len(c["turn"]["commands"]) for c in cases),
                uid=setup["A"]["uid"], other=setup["B"]["uid"],
                cleanup=dict(version=closed["version"], hash=closed["hash"],
                             grants=sum(rule["allow"]["method"] == "tools/call" for rule in rules)))
    data["cases"] = [project_case(case) for case in cases]
    validate(data)
    return data


def project_case(case):
    """Select only public measurements from an already verified set of probes."""
    from .history_audit import scope_fields
    from .history_failures import _probe

    decision, receipt, ticket, turn, host = (case[k] for k in ("decision", "receipt", "gate", "turn", "host"))

    def ms(instant):
        return round((instant - receipt["monotonic"]["started"]) * 1000, 1)

    probes = []
    for stage, row in zip(("before", "other", "after"), case["rows"], strict=True):
        fields = scope_fields(row, row["uid"])
        probes.append(dict(stage=stage, uid=row["uid"], layer=fields["layer"], reason=fields["reason"],
                           **_probe(row)))
    events = [dict(uid=e["uid"], result=e["result"], atMs=ms(e["at"])) for e in ticket["events"]]
    return dict(
        id=case["id"], request={k: decision[k] for k in (*REQUEST, "uses")},
        receipt={k: receipt[k] for k in (*RECEIPT, "revoking")}, probes=probes,
        gate=dict(armedMs=ms(ticket["started"]), deadlineMs=ms(ticket["until"]), closedMs=ms(ticket["closed"]),
                  spent=ticket["spent"], events=events),
        agent=dict(releaseMs=ms(turn["release"]), exitMs=ms(turn["exit"]), exitCode=turn["exit_code"]),
        host=dict(uid=host["uid"], status=host["result"]["http_status"], checkedMs=ms(host["checked"]),
                  **host["result"]["blocked"]))


def _fields(row, *names):
    require(isinstance(row, dict) and set(row) == set(names), "Unexpected unused grant fields")


def _utc(text):
    value = datetime.fromisoformat(text)
    require(value.tzinfo == timezone.utc and value.isoformat(timespec="milliseconds") == text,
            "Expected millisecond UTC evidence")
    return value


def _check_probe(row, stage, uid, counter):
    _fields(row, "stage", "uid", "layer", "reason", "version", "hash", "loaded", "read", "write", "before", "after")
    read, write = row["read"], row["write"]
    for call in (read, write):
        _fields(call, "at", "tool", "decision", "status")
        require(type(call["status"]) is int and call["status"] == 403, "Expected a blocked probe")
    # The one permitted tool call targets the other dashboard and stops at the gate.
    active = stage == "other"
    require(row["stage"] == stage and row["uid"] == uid
            and row["layer"] == ("clawtrim" if active else "openshell")
            and row["reason"] == ("wrong-uid" if active else "policy_denied")
            and read["tool"] == TOOL and read["decision"] == ("allow" if active else "deny")
            and write["tool"] == WRITE and write["decision"] == "deny", "Wrong target or enforcement layer")
    require(type(row["before"]) is type(row["after"]) is int and row["before"] == row["after"] == counter > 0,
            "Grafana counter changed or was reset")
    require(type(row["version"]) is int and row["version"] > 0 and re.fullmatch("[a-f0-9]{64}", row["hash"])
            and _utc(row["loaded"]) < _utc(read["at"]) < _utc(write["at"]), "Invalid probe policy or order")


def _check_window(case, active, after):
    receipt, gate, agent, host = case["receipt"], case["gate"], case["agent"], case["host"]
    _fields(gate, "armedMs", "deadlineMs", "closedMs", "spent", "events")
    _fields(agent, "releaseMs", "exitMs", "exitCode")
    _fields(host, "uid", "layer", "reason", "status", "checkedMs")
    require(host["uid"] == after["uid"] and host["layer"] == "clawtrim" and host["reason"] == "closed"
            and type(host["status"]) is int and host["status"] == 403, "Missing independent gate denial")
    require(gate["spent"] is False and type(gate["events"]) is list and len(gate["events"]) == 1,
            "Grant spent or incorrect gate event count")
    event, = gate["events"]
    _fields(event, "uid", "result", "atMs")
    require(event["uid"] == active["uid"] and event["result"] == active["reason"]
            and type(agent["exitCode"]) is int and agent["exitCode"] == 0, "Wrong gate event or agent exit")
    armed, deadline, closed = gate["armedMs"], gate["deadlineMs"], gate["closedMs"]
    release, exit_at = agent["releaseMs"], agent["exitMs"]
    trigger, rollback = receipt["revoke_at_ms"], receipt["rollback_ms"]
    for ms in (armed, deadline, closed, release, exit_at, trigger, rollback, event["atMs"], host["checkedMs"]):
        require(type(ms) in (int, float) and math.isfinite(ms) and ms > 0 and round(ms, 1) == ms,
                "Invalid monotonic offset")

    start = _utc(receipt["started"])
    granted, revoking, revoked = (_utc(receipt[k]) for k in ("granted", "revoking", "revoked"))

    def offset(t):
        return (t - start).total_seconds() * 1000

    read, write = _utc(active["read"]["at"]), _utc(active["write"]["at"])
    reloaded, recheck = _utc(after["loaded"]), _utc(after["read"]["at"])
    require(start <= _utc(active["loaded"]) <= granted < read < write <= revoking
            <= reloaded <= revoked < recheck, "Unexpected activation or rollback order")
    # UTC has millisecond resolution. The proxy records the call separately from
    # the gate, so also bound the latter by the active probe's write check.
    require(deadline == receipt["ttl"] * 1000 and armed < event["atMs"] < min(trigger, deadline)
            and trigger <= closed <= min(trigger + rollback + 0.1, offset(reloaded) + 2)
            and abs(offset(revoking) - trigger) <= 2 and abs(offset(revoked) - trigger - rollback) <= 2
            and offset(granted) - 2 <= armed <= offset(read) + 2
            and abs(offset(read) - event["atMs"]) <= 50 and event["atMs"] <= offset(write) + 2
            and offset(write) - 2 <= release < exit_at
            and max(exit_at, trigger + rollback) < host["checkedMs"] <= offset(recheck) + 2,
            "Grant and probe clocks disagree")
    if receipt["reason"] == "agent-exit":
        # The host and the watchdog observe the same process independently.
        require(release < trigger and max(exit_at, closed) < deadline, "Exit did not revoke access before expiry")
    else:
        require(deadline <= trigger and trigger + rollback <= release + 0.1, "Agent released before restoration")


def check_case(case, started, uid, other, counter, reason):
    """Check a single recorded grant against its expected run, scope and cause."""
    request, receipt = case["request"], case["receipt"]
    _fields(request, *REQUEST, "uses")
    _fields(receipt, *RECEIPT, "revoking")
    require(type(request["uses"]) is type(request["ttl"]) is type(receipt["ttl"]) is int
            and request["uses"] == 1 and 0 < request["ttl"] <= 90
            and type(request["version"]) is type(receipt["version"]) is type(receipt["restored_version"]) is int,
            "Wrong grant scope or policy version")
    require(type(case["probes"]) is list, "Missing sandbox probes")
    before, active, after = case["probes"]
    _check_probe(before, "before", uid, counter)
    _check_probe(active, "other", other, counter)
    _check_probe(after, "after", uid, counter)
    check_receipt(request, receipt, before, active, after, reason)
    require(before["hash"] != active["hash"] and before["version"] + 2 == active["version"] + 1 == after["version"]
            and started <= _utc(before["loaded"]) and _utc(before["write"]["at"]) <= _utc(request["requested"])
            <= _utc(request["decided"]) <= _utc(receipt["started"]), "Unexpected approval or policy transition")
    _check_window(case, active, after)
    return before, active, after


def check_cleanup(cleanup, active, after):
    _fields(cleanup, "version", "hash", "grants")
    require(type(cleanup["grants"]) is type(cleanup["version"]) is int and cleanup["grants"] == 0
            and cleanup["version"] == after["version"] + 1 and re.fullmatch("[a-f0-9]{64}", cleanup["hash"])
            and cleanup["hash"] not in (after["hash"], active["hash"]), "Missing final cleanup")


def _validate(data):
    _fields(data, "run", "mode", "model", "openshell", "execs", "uid", "other", "cleanup", "cases")
    cases = data["cases"]
    require(data["run"] == RUN[-8:] and data["mode"] == "scripted-test"
            and data["model"] == "gpt-oss:20b" and data["openshell"] == "openshell 0.1.9"
            and type(data["execs"]) is int and data["execs"] == 2
            and type(cases) is list and tuple(c["id"] for c in cases) == CASES
            and all(re.fullmatch("ct-[0-9a-f]{12}", data[k]) for k in ("uid", "other"))
            and data["uid"] != data["other"], "Invalid unused grant run, cases or dashboards")
    started = datetime.strptime(RUN[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    counter = cases[0]["probes"][0]["before"]
    previous = None
    for case, reason in zip(cases, ("agent-exit", "expired"), strict=True):
        _fields(case, "id", "request", "receipt", "probes", "gate", "agent", "host")
        before, active, after = check_case(case, started, data["uid"], data["other"], counter, reason)
        if previous is not None:
            require(all(before[k] == previous[k] for k in ("version", "hash", "loaded"))
                    and active["hash"] == cases[0]["probes"][1]["hash"]
                    and _utc(previous["write"]["at"]) < _utc(before["read"]["at"]), "Discontinuous policy or probes")
        previous = after
    check_cleanup(data["cleanup"], active, previous)


def validate(data):
    """Validate both unspent approvals offline without accessing the original lab."""
    try:
        _validate(data)
    except (LookupError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise RuntimeError("Malformed unused grant projection") from exc


def public_data(root, *, audit_local=False):
    raw = (root / "docs/unused-grants.json").read_bytes()
    require(sha256(raw).hexdigest() == PUBLIC_SHA256, "Unreviewed unused grant projection")
    data = json.loads(raw, object_pairs_hook=_unique)
    validate(data)
    if audit_local:
        require(encode(project(root)) == raw, "Private unused grants and replay disagree")
    return data
