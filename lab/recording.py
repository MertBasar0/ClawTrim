"""Reconstruct showcase events offline from an audited search and its demo."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

from .agent import MODEL, parse_report
from .audit import audit
from .enforcement import WRITE, decisions, require


def _read(path, name):
    return json.loads((path / name).read_text(encoding="utf-8"))


def _bundle(root, name, kind):
    require(re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-" + kind + r"-[0-9a-f]{6}", name),
            "Invalid run name")
    path = root / name
    require(not path.is_symlink() and path.is_dir() and
            all(not p.is_symlink() and p.is_file() for p in path.iterdir()), "Unsafe bundle")
    summary = _read(path, "summary.json")
    require(summary["status"] == "VERIFIED" and summary["run"] == name, "Wrong run")
    result = audit(path)
    require(result["status"] == "VERIFIED" and bool(result["subsets"]) == (kind == "agent")
            and result["minimum"] == summary["minimum"], "Wrong audit result")
    digest = hashlib.sha256((path / "verified-policy.yaml").read_bytes()).hexdigest()
    # Early search bundles predate the YAML checksum in summary.json.
    require(summary.get("yaml_sha256", digest) == digest, "Wrong policy digest")
    return path, summary, digest


def _events(path, summary, mode):
    ts = datetime.strptime(path.name.split("-")[0], "%Y%m%dT%H%M%SZ").replace(
        tzinfo=timezone.utc).timestamp()
    events = []

    def emit(kind, line="", **fields):
        nonlocal ts
        # Untimed milestones share the preceding observation's timestamp.
        match = re.match(r"^\[([0-9]+(?:\.[0-9]+)?)\]", line)
        if match:
            ts = float(match[1])
        events.append({"type": kind, "ts": ts, **fields})

    def guard(stage, policy_hash):
        probe = _read(path, stage + "-guard.json")
        emit("guard", probe["supervisor"][-1], stage=stage, tool=WRITE,
             status=probe["probe"].get("http_status", 403),
             actor="probe", hash=policy_hash)

    def compare(stage, policy_hash):
        guard(stage, policy_hash)
        if "access" in summary:
            event, = [e for e in summary["access"] if e["stage"] == stage]
            record = _read(path, stage + "-access.json")
            emit("access", record["supervisor"][-1], **event)
        turn(stage + "-A")

    def turn(stage):
        meta = _read(path, stage + "-agent.json")
        check = _read(path, stage + "-verification.json")
        emit("agent", stage=stage)
        for line in check["supervisor"]:
            for tool, decision in decisions([line]):
                emit("mcp", line, stage=stage, tool=tool, decision=decision)
        score = check["score"]
        emit("task", stage=stage, findings=score["expected"]["findings"],
             reported=len(parse_report(meta["final"])["findings"]),
             panels=len(check["observations"]["panels"]), unchanged=score["unchanged"],
             duration_ms=meta["duration_ms"], session=meta["session"])

    emit("begin", run=path.name, mode=mode)
    emit("ready", model=MODEL, grafana=summary["grafana"],
         openshell=summary["openshell"].removeprefix("openshell "))
    policy_hash = summary["policy_hash"]
    if mode == "search":
        wide_hash = summary["agents"][0]["policy_hash"]
        compare("baseline", wide_hash)
        search = _read(path, "search.json")
        for row in search["trials"]:
            evidence = row["evidence"]
            emit("trial", evidence["supervisor"][-1], stage=row["stage"], index=row["trial"],
                 grants=row["grants"], status=row["status"], blocked=evidence["client"].get("blocked"),
                 hash=evidence["policy_hash"])
        emit("minimum", grants=search["minimum"], removed=search["proof"]["removed"], hash=policy_hash)
        compare("minimum", policy_hash)
        if "access" in summary:
            compare("restored", wide_hash)
            compare("retrimmed", policy_hash)
        turn("minimum-B")
        guard("holdout", policy_hash)
    else:
        turn("demo-A")
        emit("guard", stage="demo-A", tool=WRITE, status=summary["write"]["http_status"],
             actor="agent", hash=policy_hash)
    emit("done", run=path.name, mode=mode)
    return events


def recording(root: Path, *, demo_name: str | None = None) -> list[dict]:
    """Return the named or newest complete, verified pair or an empty list."""
    try:
        if root.is_symlink() or any(p.is_symlink() for p in root.parents):
            return []
        names = sorted((p.name for p in root.iterdir() if "-demo-" in p.name
                        and (demo_name is None or p.name == demo_name)), reverse=True)
    except OSError:
        return []
    for name in names:
        try:
            demo, current, demo_hash = _bundle(root, name, "demo")
            source, prior, source_hash = _bundle(root, current["source_run"], "agent")
            if (demo_hash == source_hash and current["policy_hash"] == prior["policy_hash"]
                    and current["minimum"] == prior["minimum"]):
                return _events(source, prior, "search") + _events(demo, current, "demo")
        except (OSError, ValueError, RuntimeError, TypeError, LookupError, AttributeError,
                OverflowError, StopIteration):
            # A broken or partially written run must not hide a previous verified pair.
            continue
    return []
