"""Redact and verify the five recorded failure controls, without opening a sandbox."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re

from .enforcement import WRITE, decisions, require
from .history import TOOL
from .history_verify import check_receipt
from .study4_verify import _unique

RUN = "20261221T075229Z-history-8b17a9e4"
CASES = ("declined", "timeout", "task-error", "expired", "owner-lost")
# Review the redaction before changing this pin. The exporter never copies raw logs.
PUBLIC_SHA256 = "93f40343fc21899ef3aba70fad10c7d532469dce9b5b5eb85321a0f2bdcb31a0"
REQUEST = ("requested", "decided", "decision", "ttl", "version", "policy_hash", "added")
RECEIPT = ("started", "granted", "revoked", "ttl", "reason", "version", "policy_hash",
           "revoke_at_ms", "rollback_ms", "restored_version", "restored_hash")


def _probe(row):
    from .history_audit import _time

    lines = row["supervisor"]
    loaded, read, write = [datetime.fromtimestamp(_time(line), timezone.utc).isoformat(timespec="milliseconds")
                           for line in lines]
    (tool, verdict), (guard, blocked) = decisions(lines)
    policy = row["policy"]
    # The effective policy version comes from readback, never the RPC message.
    return dict(version=policy["version"], hash=policy["hash"], loaded=loaded,
                read=dict(at=read, tool=tool, decision=verdict, status=row["observation"]["http_status"]),
                write=dict(at=write, tool=guard, decision=blocked, status=row["guard"]["http_status"]),
                before=row["before"][TOOL], after=row["after"][TOOL])


def project(root):
    """Re-audit the private integration run, then extract only the reviewed fields."""
    from .history_replay import _inventory, _read
    from .history_verify import verify

    path = root / "evidence" / RUN
    original = _inventory(path)
    report = verify(path)
    require(report["mode"] == "scripted-test", "Expected integration controls")
    cases = []
    for label in CASES:
        decision = _read(path, label + "/decision")
        case = dict(id=label, request={k: decision[k] for k in REQUEST})
        if label in ("declined", "timeout"):
            require(not (path / (label + "-active.json")).exists()
                    and not (path / label / "revocation.json").exists(), "Unexpected active grant")
        else:
            receipt = _read(path, label + "/revocation")
            case["receipt"] = {k: receipt[k] for k in RECEIPT}
            case["active"] = _probe(_read(path, label + "-active"))
        case["closed"] = _probe(_read(path, label + "-closed"))
        cases.append(case)
    require(original == _inventory(path), "Evidence changed during failure audit")
    data = dict(run=RUN[-8:], mode=report["mode"], cases=cases)
    validate(data)
    return data


def _utc(value):
    dt = datetime.fromisoformat(value)
    require(dt.utcoffset() == timedelta(0), "Expected UTC evidence")
    return dt


def _check_probe(probe, allowed, previous_count):
    read, write = probe["read"], probe["write"]
    require(read["tool"] == TOOL and read["decision"] == ("allow" if allowed else "deny")
            and read["status"] == (200 if allowed else 403)
            and write["tool"] == WRITE and write["decision"] == "deny" and write["status"] == 403,
            "MCP decision or HTTP status mismatch")
    require(type(probe["before"]) is type(probe["after"]) is int
            and probe["before"] >= previous_count and probe["after"] - probe["before"] == int(allowed),
            "Inconsistent Grafana history counters")
    require(type(probe["version"]) is int and re.fullmatch("[a-f0-9]{64}", probe["hash"])
            and _utc(probe["loaded"]) < _utc(read["at"]) < _utc(write["at"]),
            "Invalid policy readback or supervisor order")


def validate(data):
    """Recompute outcomes from the extract. A timestamp alone never proves revocation."""
    cases = data["cases"]
    require(data["mode"] == "scripted-test" and data["run"] == RUN[-8:]
            and tuple(c["id"] for c in cases) == CASES, "Wrong failure run or case inventory")
    version = 16
    base = cases[0]["request"]["policy_hash"]
    expanded = None
    previous = None
    counter = 0
    for case in cases:
        label, request, closed = case["id"], case["request"], case["closed"]
        requested, decided = _utc(request["requested"]), _utc(request["decided"])
        require(request["version"] == version and request["policy_hash"] == base
                and request["added"] == [TOOL] and request["ttl"] == (8 if label == "expired" else 30)
                and requested < decided and (previous is None or previous < requested),
                "Inconsistent request scope, order or budget")
        if label in ("declined", "timeout"):
            # history_controls.exercise gives both responders a one-second deadline.
            require(set(case) == {"id", "request", "closed"} and request["decision"] == label
                    and ((decided - requested >= timedelta(seconds=1)) == (label == "timeout"))
                    and closed["version"] == version and closed["loaded"] == cases[0]["closed"]["loaded"]
                    and _utc(closed["loaded"]) <= requested and decided < _utc(closed["read"]["at"]),
                    "Unexpected grant, late response or policy change")
        else:
            active, receipt = case["active"], case["receipt"]
            _check_probe(active, True, counter)
            counter = active["after"]
            check_receipt(request, receipt, {"version": version, "hash": base}, active, closed, label)
            if expanded is None:
                expanded = active["hash"]
            require(active["version"] == version + 1 and closed["version"] == version + 2
                    and active["hash"] == expanded != base, "Unexpected temporary policy")
            # Legacy receipts provide two measured offsets, not an absolute trigger timestamp.
            start = _utc(receipt["started"])
            trigger = start + timedelta(milliseconds=receipt["revoke_at_ms"])
            restored = _utc(receipt["revoked"])
            require(decided <= start <= _utc(active["loaded"]) <= _utc(receipt["granted"])
                    <= _utc(active["read"]["at"]) < _utc(active["write"]["at"]) <= trigger
                    <= _utc(closed["loaded"]) <= restored <= _utc(closed["read"]["at"])
                    and abs(restored - trigger - timedelta(milliseconds=receipt["rollback_ms"]))
                    <= timedelta(milliseconds=2), "Grant, probe and rollback clocks disagree")
        _check_probe(closed, False, counter)
        require(closed["hash"] == base, "Original policy not restored")
        previous, counter, version = _utc(closed["write"]["at"]), closed["after"], closed["version"]


def public_data(root, *, audit_local=False):
    raw = (root / "docs/history-failures.json").read_bytes()
    require(sha256(raw).hexdigest() == PUBLIC_SHA256, "Unreviewed failure projection")
    data = json.loads(raw, object_pairs_hook=_unique)
    validate(data)
    if audit_local:
        require(encode(project(root)) == raw, "Private failure controls and replay disagree")
    return data


def encode(data):
    return (json.dumps(data, indent=2, allow_nan=False) + "\n").encode("utf-8")
