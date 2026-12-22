"""Verify the recorded single-use grant. Raw evidence is optional for playback."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import re

from .enforcement import WRITE, require
from .history import TOOL
from .study4_verify import _unique

RUN = "20261222T082235Z-single-622ad2b8"
STAGES = ("before", "other", "during", "repeat", "after")
# The digest pins the reviewed, redacted file. Never refresh it in the exporter.
PUBLIC_SHA256 = "33e2fb7c0f816443b30e73c783578351c60c0f0c1f6627829a84d93d5922d0eb"


def encode(data):
    return (json.dumps(data, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _revision_hash(revisions):
    raw = json.dumps(revisions, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def project(root):
    """On the recording host, re-audit the run and all three OpenClaw transcripts."""
    from .history import expected
    from .history_audit import _time
    from .history_failures import _probe
    from .history_replay import _events, _inventory, _read
    from .single_archive import verify_archive
    from .single_verify import verify

    path = root / "evidence" / RUN
    original = _inventory(path)
    report = verify(path)
    require(report["mode"] == "dashboard" and report["decision"] == "approved",
            "Expected an operator-approved dashboard request")
    execs = verify_archive(path, report)
    setup, scope = _read(path, "setup"), _read(path, "scope")
    events = _events(path, report, single=True)
    # Only the synthetic dashboard IDs are retained. Omit session and sandbox IDs.
    events[0] = {k: events[0][k] for k in ("type", "ts", "mode", "uid", "other", "hash", "version")}
    events[0]["run"] = RUN[-8:]
    probes = [dict(stage=stage, **_probe(_read(path, stage))) for stage in STAGES]
    receipt = report["revocation"]
    ticket = _read(path, "approval/gate")

    def offset(instant):
        return round((instant - receipt["monotonic"]["started"]) * 1000, 1)

    gate = [dict(uid=e["uid"], result=e["result"], atMs=offset(e["at"])) for e in ticket["events"]]
    route = _read(path, "route")
    denied, = [line for line in route["events"] if "NET:OPEN" in line and "DENIED" in line
               and f' -> {scope["upstream"]}:8000 ' in line and "transparent_tcp_policy_denied" in line]
    at = datetime.fromtimestamp(_time(denied), timezone.utc).isoformat(timespec="milliseconds")
    closed = _read(path, "closed")
    rules = closed["policy"]["network_policies"]["grafana"]["endpoints"][0]["rules"]
    grants = sum(rule["allow"]["method"] == "tools/call" for rule in rules)
    data = dict(run=RUN[-8:], mode=report["mode"], model=setup["model"]["name"],
                openshell=scope["openshell"], execs=execs, events=events, probes=probes,
                revisionsHash=_revision_hash(expected(setup["truth"])["versions"]),
                route=dict(at=at, decision="deny", reason="transparent_tcp_policy_denied"),
                gate=gate, closeAtMs=offset(ticket["closed"]), revokeAtMs=receipt["revoke_at_ms"],
                cleanup=dict(version=closed["version"], hash=closed["hash"], grants=grants))
    require(original == _inventory(path), "Evidence changed during single-use audit")
    validate(data)
    return data


def _fields(row, names):
    require(isinstance(row, dict) and set(row) == set(names.split()), "Unexpected single-use fields")


def _utc(value):
    # Python 3.10 needs an explicit numeric UTC offset.
    require(value.endswith(("+00:00", "Z")), "Expected UTC timestamps")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def _policy(row, version):
    require(type(row["version"]) is int and row["version"] == version
            and re.fullmatch("[0-9a-f]{64}", row["hash"]), "Invalid policy version or hash")
    return row["hash"]


def _timeline(events):
    reads = "stage status hits write version hash uid layer reason remaining"
    schema = (
        ("setup", "run mode uid other version hash"), ("diagnosis", "stage findings"),
        ("read", reads), ("request", "uid uses ttl until"), ("decision", "decision"),
        ("active", "version hash until"), ("armed", "until"), ("read", reads),
        ("consumed", "uid remaining"), ("read", reads + " versions"), ("read", reads),
        ("revoking", "reason"), ("revoked", "reason rollbackMs version hash"),
        ("read", reads), ("diagnosis", "stage findings"), ("closed", "verified"),
    )
    require(len(events) == len(schema), "Incomplete operator timeline")
    for event, (kind, fields) in zip(events, schema, strict=True):
        _fields(event, "type ts " + fields)
        require(event["type"] == kind and type(event["ts"]) in (int, float)
                and math.isfinite(event["ts"]), "Wrong operator event")
    times = [e["ts"] for e in events]
    start = datetime.strptime(RUN[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    # Cleanup has no wall clock of its own and uses the last measured timestamp.
    require(times[0] == start.timestamp() and times[:-1] == sorted(set(times[:-1]))
            and times[-1] == times[-2] and events[-1]["verified"] is True,
            "Incorrect event order or unverified final state")
    require([(e["stage"], e["findings"]) for e in events if e["type"] == "diagnosis"]
            == [("before", 3), ("after", 3)], "Missing diagnosis before or after the grant")


def _check_probes(data, start):
    events, probes = data["events"], data["probes"]
    setup, active, revoked = events[0], events[5], events[12]
    reads = [e for e in events if e["type"] == "read"]
    require(len(probes) == len(STAGES) and len(data["gate"]) == 3, "Incomplete single-use probes")
    previous, counter = events[1]["ts"], 0
    for i, (stage, probe, event) in enumerate(zip(STAGES, probes, reads, strict=True)):
        _fields(probe, "stage version hash loaded read write before after")
        read, write = probe["read"], probe["write"]
        for call in (read, write):
            _fields(call, "at tool decision status")
        # Native OpenShell allows the history tool in all three active probes.
        # ClawTrim can still return 403 for a different UID or an already spent grant.
        policy = (setup, active, active, active, revoked)[i]
        uid = setup["other"] if stage == "other" else setup["uid"]
        layer = ("openshell", "clawtrim", "grafana", "clawtrim", "openshell")[i]
        reason = ("policy_denied", "wrong-uid", "allow", "spent", "policy_denied")[i]
        require(probe["stage"] == event["stage"] == stage and event["uid"] == uid
                and event["layer"] == layer and event["reason"] == reason
                and type(event["remaining"]) is int and event["remaining"] == int(stage == "other")
                and _policy(probe, policy["version"]) == _policy(event, policy["version"]) == policy["hash"],
                "Mismatched stage, dashboard, decision or policy")
        require(read["tool"] == TOOL and read["decision"] == ("allow" if policy is active else "deny")
                and read["status"] == event["status"] == (200 if stage == "during" else 403)
                and write["tool"] == WRITE and write["decision"] == "deny"
                and write["status"] == event["write"] == 403, "Wrong native decision or HTTP result")
        require(type(probe["before"]) is type(probe["after"]) is type(event["hits"]) is int
                and probe["before"] >= counter
                and probe["after"] - probe["before"] == event["hits"] == int(stage == "during"),
                "Inconsistent Grafana GET counters")
        at = _utc(read["at"])
        require(previous < at < _utc(write["at"]) == event["ts"], "Supervisor order mismatch")
        if policy is active:
            gate = data["gate"][i - 1]
            _fields(gate, "uid result atMs")
            require(probe["loaded"] == probes[1]["loaded"] and gate["uid"] == uid
                    and gate["result"] == reason and events[6]["ts"] < at
                    and abs((at - start) * 1000 - gate["atMs"]) <= 2,
                    "Gate and supervisor disagree")
        previous, counter = event["ts"], probe["after"]
    require(setup["ts"] <= _utc(probes[0]["loaded"]) <= events[1]["ts"]
            and start <= _utc(probes[1]["loaded"]) <= active["ts"]
            and events[11]["ts"] <= _utc(probes[-1]["loaded"]) <= revoked["ts"] < _utc(probes[-1]["read"]["at"]),
            "Invalid policy load times")


def _validate(data):
    _fields(data, "run mode model openshell execs events probes revisionsHash route gate closeAtMs revokeAtMs cleanup")
    events = data["events"]
    _timeline(events)
    setup, request, decision, active, armed = (events[i] for i in (0, 3, 4, 5, 6))
    spent, during, revoking, revoked = (events[i] for i in (8, 9, 11, 12))
    require(data["run"] == setup["run"] == RUN[-8:] and data["mode"] == setup["mode"] == "dashboard"
            and data["model"] == "gpt-oss:20b" and data["openshell"] == "openshell 0.1.9"
            and type(data["execs"]) is int and data["execs"] == 9, "Wrong operator run or archive")
    start = active["until"] - request["ttl"]
    require(all(re.fullmatch(r"ct-[0-9a-f]{12}", setup[k]) for k in ("uid", "other"))
            and setup["other"] != setup["uid"] == request["uid"] == spent["uid"]
            and type(request["uses"]) is type(request["ttl"]) is type(spent["remaining"]) is int
            and request["uses"] == 1 and request["ttl"] == 90
            and request["until"] == request["ts"] + 180 and decision["ts"] < request["until"]
            and decision["decision"] == "approved" and decision["ts"] <= start <= active["ts"]
            and armed["until"] == active["until"] and spent["remaining"] == 0, "Invalid single-use grant")
    _check_probes(data, start)
    route = data["route"]
    _fields(route, "at decision reason")
    require(route["decision"] == "deny" and route["reason"] == "transparent_tcp_policy_denied"
            and active["ts"] <= _utc(route["at"]) < armed["ts"], "Missing direct network denial")
    # The two clocks are recorded independently, to 1 ms (UTC) and 0.1 ms (monotonic).
    revoke, close = data["revokeAtMs"], data["closeAtMs"]
    require(round((spent["ts"] - start) * 1000, 1) == data["gate"][1]["atMs"]
            and (events[10]["ts"] - start) * 1000 <= close <= revoke < request["ttl"] * 1000
            and revoking["reason"] == revoked["reason"] == "completed"
            and abs((revoking["ts"] - start) * 1000 - revoke) <= 1
            and abs((revoked["ts"] - revoking["ts"]) * 1000 - revoked["rollbackMs"]) <= 1,
            "Incorrect consumption, gate closure or revocation time")
    cleanup = data["cleanup"]
    _fields(cleanup, "version hash grants")
    require(_policy(setup, 3) == _policy(revoked, 5) != _policy(active, 4)
            and _policy(cleanup, 6) not in (setup["hash"], active["hash"])
            and type(cleanup["grants"]) is int and cleanup["grants"] == 0, "Policy restoration or cleanup failed")
    latest, prior = during["versions"]
    for revision in (latest, prior):
        _fields(revision, "version message created")
    release = re.fullmatch(r"Start canary for release ([a-f0-9]{8})", prior["message"])
    require(release and latest["message"] == f"Promote release {release[1]} to all regions"
            and [latest["version"], prior["version"]] == [3, 2]
            and setup["ts"] <= _utc(prior["created"]) < _utc(latest["created"]) <= events[1]["ts"]
            and _revision_hash(during["versions"]) == data["revisionsHash"], "Grafana reference mismatch")


def validate(data):
    """Reconcile the projection without opening the private run, a network or a model."""
    try:
        _validate(data)
    except (LookupError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise RuntimeError("Malformed single-use projection") from exc


def public_data(root, *, audit_local=False):
    raw = (root / "docs/single-use.json").read_bytes()
    require(sha256(raw).hexdigest() == PUBLIC_SHA256, "Unreviewed single-use projection")
    data = json.loads(raw, object_pairs_hook=_unique)
    validate(data)
    if audit_local:
        require(encode(project(root)) == raw, "Private single-use evidence and replay disagree")
    return data
