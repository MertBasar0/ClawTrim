"""Project an audited local history run onto the read-only dashboard timeline."""
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import stat

from . import history_verify
from .access_request import validate_reason
from .enforcement import require
from .history import TOOL
from .history_audit import _time, scope_fields
from .study4_verify import _unique

RUN = re.compile(r"[0-9]{8}T[0-9]{6}Z-history-[a-f0-9]{8}")
SINGLE_RUN = re.compile(r"[0-9]{8}T[0-9]{6}Z-single-[a-f0-9]{8}")


def _inventory(path):
    """Admit only a bounded set of local files and one level of receipt directories."""
    require(stat.S_ISDIR(path.lstat().st_mode), "Unsafe history directory")
    files = {}
    folders = [path]
    total = 0
    for parent in folders:
        for item in parent.iterdir():
            info = item.lstat()
            if parent == path and stat.S_ISDIR(info.st_mode):
                folders.append(item)
            else:
                require(stat.S_ISREG(info.st_mode), "Unsafe history file")
                total += info.st_size
                files[item] = (info.st_ino, info.st_ctime_ns, info.st_size)
            require(len(files) + len(folders) <= 128 and total <= 4 * 1024 * 1024,
                    "Oversized history evidence")
    return files


def _verified(path, *, approved_only):
    files = _inventory(path)
    if approved_only:
        summary = _read(path, "summary")
        if summary.get("decision") != "approved" or "unused" in summary:
            return []
    single = bool(SINGLE_RUN.fullmatch(path.name))
    if single:
        from .single_verify import verify
        report = verify(path)
    else:
        report = history_verify.verify(path)
    result = _events(path, report, single=single)
    require(files == _inventory(path), "Evidence changed during replay audit")
    return result


def _read(path, name):
    return json.loads((path / (name + ".json")).read_bytes(), object_pairs_hook=_unique)


def _epoch(text):
    instant = datetime.fromisoformat(text)
    require(instant.utcoffset() is not None, "Missing timestamp zone")
    return instant.timestamp()


def _events(path, report, *, single=False):
    started = datetime.strptime(path.name[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    approval = _read(path, "approval/decision")
    require(re.fullmatch(r"ct-[0-9a-f]{12}", report["uid"])
            and re.fullmatch(r"oc-[a-z0-9-]{1,64}", approval["sandbox"])
            and re.fullmatch(r"agent:clawtrim:history-[a-f0-9]{32}", approval["session"])
            and report["mode"] in ("dashboard", "dashboard-test", "terminal", "scripted-test"), "Invalid replay scope")

    events = []

    def emit(kind, ts, **fields):
        require(math.isfinite(ts) and (not events or ts >= events[-1]["ts"]),
                "Inconsistent history event times")
        events.append({"type": kind, "ts": ts, **fields})

    def diagnosis(stage, entry):
        proof = _read(path, f"diagnosis-{stage}-verification")
        emit("diagnosis", _time(proof["supervisor"][-1]), stage=stage, findings=entry["findings"])

    def measurement(stage):
        row = _read(path, stage)
        extra = {}
        if single:
            extra.update(scope_fields(row, report["other" if stage == "other" else "uid"]))
        if stage == "during":
            # Select only the verified revision fields. Never expose a prompt, trace or challenge.
            extra["versions"] = [{k: item[k] for k in ("version", "message", "created")}
                                 for item in report["result"]["versions"]]
        emit("read", _time(row["supervisor"][-1]), stage=stage, status=row["observation"]["http_status"],
             hits=row["after"][TOOL] - row["before"][TOOL], write=row["guard"]["http_status"],
             version=row["policy"]["version"], hash=row["policy"]["hash"], **extra)

    emit("setup", started.timestamp(), run=path.name, mode=report["mode"], uid=report["uid"],
         session=approval["session"], sandbox=approval["sandbox"],
         hash=approval["policy_hash"], version=approval["version"],
         **({"other": report["other"]} if single else {}),
         **({"scenario": report["scenario"]} if "scenario" in report else {}))
    diagnosis("before", report["diagnosis"][0])
    measurement("before")
    requested = _epoch(approval["requested"])
    scope = {"uid": report["uid"], "uses": 1} if single else {}
    if "reason" in approval or "request_call" in approval:
        require(single and report.get("scenario", "normal") == "normal" and "request_call" in approval,
                "Unexpected agent request")
        scope["reason"] = validate_reason(approval.get("reason"))
    emit("request", requested, until=requested + 180, ttl=approval["ttl"], **scope)
    emit("decision", _epoch(approval["decided"]), decision=report["decision"])
    if report["decision"] == "approved":
        receipt = report["revocation"]
        start = _epoch(receipt["started"])
        emit("active", _epoch(receipt["granted"]), until=start + receipt["ttl"],
             version=receipt["version"], hash=receipt["policy_hash"])
        if single:
            gate = _read(path, "approval/gate")
            armed = start + gate["started"] - receipt["monotonic"]["started"]
            emit("armed", max(armed, events[-1]["ts"]), until=start + receipt["ttl"])
            measurement("other")
            if "unused" in report:
                ready = _read(path, "idle-agent")["ready"]
                emit("waiting", start + (ready - receipt["monotonic"]["started"]))
            else:
                used = start + (gate["events"][1]["at"] - receipt["monotonic"]["started"])
                emit("consumed", used, uid=report["uid"], remaining=0)
        if "unused" not in report:
            measurement("during")
            if single:
                measurement("repeat")
        revoke = (_epoch(receipt["revoking"]) if "revoking" in receipt
                  else start + receipt["revoke_at_ms"] / 1000)
        emit("revoking", revoke, reason=receipt["reason"])
        detail = {k: report["unused"][k] for k in ("uid", "spent", "revokeAtMs", "closedMs")} if "unused" in report else {}
        emit("revoked", _epoch(receipt["revoked"]), reason=receipt["reason"],
             rollbackMs=receipt["rollback_ms"], version=receipt["restored_version"],
             hash=receipt["restored_hash"], **detail)
        if "unused" in report:
            checked = _read(path, "approval/host")["checked"]
            emit("unused", start + (checked - receipt["monotonic"]["started"]), **report["unused"])
    measurement("after")
    diagnosis("after", report["diagnosis"][1])
    # The zero-grant cleanup receipt contains no wall time. Keep the last measured timestamp.
    emit("closed", events[-1]["ts"], verified=True)
    require(len(json.dumps(events, allow_nan=False)) <= 16384, "History preview too large")
    return events


def recording(evidence: Path, run: str | None = None, *, single=False) -> list[dict]:
    """Replay a named verified outcome, or discover the newest verified grant."""
    root = Path(evidence)
    pattern = SINGLE_RUN if single else RUN
    if root.is_symlink() or any(p.is_symlink() for p in root.parents):
        require(run is None, "Linked evidence directory")
        return []
    if run is not None:
        require(isinstance(run, str) and pattern.fullmatch(run), "Invalid history name")
        return _verified(root / run, approved_only=False)

    try:
        names = sorted((p.name for p in root.iterdir() if pattern.fullmatch(p.name)), reverse=True)
    except OSError:
        return []
    for name in names:
        try:
            events = _verified(root / name, approved_only=True)
            if events:
                return events
        except (OSError, ValueError, RuntimeError, TypeError, LookupError, AttributeError, OverflowError):
            # A missing, incomplete or failed run must not hide an earlier verified grant.
            continue
    return []
