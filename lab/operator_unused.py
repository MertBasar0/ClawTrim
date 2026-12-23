"""Offline evidence from two operator-approved, unused single-dashboard grants."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import re

from .enforcement import require
from .study4_verify import _unique
from .unused_projection import _fields, _utc, check_case, check_cleanup, encode, project_case

RUNS = ("20261223T035802Z-single-d0d72b64", "20261223T040206Z-single-3ae0d207")
CASES = ("operator-exit", "operator-expired")
# Only the reviewed, redacted extract is embedded. The exporter cannot refresh this pin.
PUBLIC_SHA256 = "2d2f79cc3395ca40ff873944144c8c8e55c8e3772a3778168c11325b68c1ead4"


def project(root):
    """Reconcile both lab archives. Keep process, session and sandbox identities private."""
    from .history_replay import _inventory, _read
    from .single_archive import verify_archive
    from .single_verify import verify

    data, identities = {"cases": []}, set()
    for run, label, scenario in zip(RUNS, CASES, ("exit", "expiry"), strict=True):
        path = root / "evidence" / run
        original = _inventory(path)

        def read(name):
            return _read(path, name)

        report = verify(path)
        decision, scope = read("approval/decision"), read("scope")
        require(report["mode"] == decision["source"] == "dashboard"
                and report["decision"] == decision["decision"] == "approved"
                and report["scenario"] == scenario and scope["bound"] is True,
                "Expected an operator-approved idle OpenClaw turn")
        execs = verify_archive(path, report)
        ids = [scope["archive"], decision["sandbox"], decision["session"], report["session"],
               *(d["session"] for d in report["diagnosis"])]
        require(len(set(ids)) == len(ids) and identities.isdisjoint(ids), "Reused lab or session")
        identities.update(ids)
        meta = dict(mode=report["mode"], model=read("setup")["model"]["name"], openshell=scope["openshell"])
        if data["cases"]:
            require(all(data[k] == v for k, v in meta.items()), "Different operator run configuration")
        data.update(meta)
        receipt, turn = report["revocation"], read("idle-agent")
        rows = [dict(read(stage), uid=report["other" if stage == "other" else "uid"])
                for stage in ("before", "other", "after")]
        case = project_case(dict(id=label, decision=decision, receipt=receipt, gate=read("approval/gate"),
                                 host=read("approval/host"), turn=turn, rows=rows))

        def ms(instant):
            return round((instant - receipt["monotonic"]["started"]) * 1000, 1)

        case["request"]["source"] = decision["source"]
        case["agent"].update(boundMs=ms(receipt["agent_bound"]), readyMs=ms(turn["ready"]),
                             watcherExitMs=ms(receipt["agent_exit"]) if "agent_exit" in receipt else None)
        closed = read("closed")
        rules = closed["policy"]["network_policies"]["grafana"]["endpoints"][0]["rules"]
        case.update(run=run[-8:], uid=report["uid"], other=report["other"], execs=execs,
                    diagnosis=[d["findings"] for d in report["diagnosis"]],
                    cleanup=dict(version=closed["version"], hash=closed["hash"],
                                 grants=sum(rule["allow"]["method"] == "tools/call" for rule in rules)))
        require(original == _inventory(path), "Evidence changed during operator audit")
        data["cases"].append(case)
    validate(data)
    return data


def _check_turn(case, started, reason):
    # The lab checks the absolute watchdog clock before export. Offline, compare
    # its relative offsets to UTC and the independent probe and gate timestamps.
    request, agent = case["request"].copy(), case["agent"].copy()
    require(request.pop("source") == "dashboard" and request["ttl"] == (90 if reason == "agent-exit" else 45),
            "Wrong approval source or limit")
    bound, ready, observed = (agent.pop(k) for k in ("boundMs", "readyMs", "watcherExitMs"))
    before, active, after = check_case(dict(case, request=request, agent=agent), started,
                                       case["uid"], case["other"], case["probes"][0]["before"], reason)
    check_cleanup(case["cleanup"], active, after)
    receipt = case["receipt"]
    trigger = receipt["revoke_at_ms"]
    last_write = (_utc(active["write"]["at"]) - _utc(receipt["started"])).total_seconds() * 1000
    require(before["version"] == 3 and _utc(request["requested"]) < _utc(request["decided"])
            and all(type(x) in (int, float) and math.isfinite(x) and round(x, 1) == x for x in (bound, ready))
            and last_write - 2 <= bound < ready < min(trigger, case["gate"]["deadlineMs"])
            and ready <= agent["releaseMs"], "Wrong policy, approval or idle turn timing")
    if reason == "agent-exit":
        require(observed == trigger and agent["releaseMs"] < observed, "No observed exit before rollback")
    else:
        require(observed is None and trigger + receipt["rollback_ms"] < agent["releaseMs"],
                "Agent did not wait through restoration")
    return _utc(after["write"]["at"])


def _validate(data):
    _fields(data, "mode", "model", "openshell", "cases")
    require(data["mode"] == "dashboard" and data["model"] == "gpt-oss:20b"
            and data["openshell"] == "openshell 0.1.9" and type(data["cases"]) is list
            and tuple(item["id"] for item in data["cases"]) == CASES, "Wrong operator recordings")
    dashboards, previous = set(), None
    for item, run, reason in zip(data["cases"], RUNS, ("agent-exit", "expired"), strict=True):
        _fields(item, "id", "run", "uid", "other", "execs", "cleanup", "diagnosis",
                "request", "receipt", "agent", "gate", "host", "probes")
        started = datetime.strptime(run[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        require(item["run"] == run[-8:] and (previous is None or previous < started)
                and type(item["execs"]) is int and item["execs"] == 8
                and item["diagnosis"] == [3, 3] and all(type(n) is int for n in item["diagnosis"]),
                "Missing operator run, archived commands or diagnosis")
        for uid in (item["uid"], item["other"]):
            require(re.fullmatch("ct-[0-9a-f]{12}", uid) and uid not in dashboards, "Wrong or reused dashboard")
            dashboards.add(uid)
        previous = _check_turn(item, started, reason)


def validate(data):
    """Check the two independent runs without opening any private records."""
    try:
        _validate(data)
    except (LookupError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise RuntimeError("Malformed operator grant evidence") from exc


def public_data(root, *, audit_local=False):
    raw = (root / "docs/operator-unused.json").read_bytes()
    require(sha256(raw).hexdigest() == PUBLIC_SHA256, "Unreviewed operator grant projection")
    data = json.loads(raw, object_pairs_hook=_unique)
    validate(data)
    if audit_local:
        require(encode(project(root)) == raw, "Private operator grants and replay disagree")
    return data
