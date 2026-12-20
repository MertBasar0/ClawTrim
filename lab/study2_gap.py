"""A separate, predeclared cohort for launches which never created an OpenClaw session."""
from contextlib import closing
import datetime as dt
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys
import uuid

from . import agent, fixture, study, study2, study2_audit, study_clock
from .enforcement import HERE, Sandbox, command, decisions, require, validate
from .experiment import digest, save
from .study import now, read, sha
from .workflow import Client

RULE = ("Only slots with no agent session, no MCP decisions and a recorded launch failure. "
        "Check session_nodes and transcript_events against the full original V2 cohort before launch. "
        "Never replace a started session. Report the original cohort, extra starts and real sessions separately.")


def absent(primary, summary):
    """Forbid supplementing a started session, including wrong diagnoses and inconclusive controls."""
    gaps = []
    for row, job in zip(summary["rows"], study.schedule(), strict=True):
        if row["session"] is not None:
            continue
        r = read(primary / row["file"])
        require(row["status"] == "INCONCLUSIVE" and row["reason"] == "runtime_error"
                and not r.get("exec") and not decisions(r["supervisor"])
                and r["runtime_verified"] and row["unchanged"], "Unresolved evidence, not an empty slot")
        gaps.append(job)
    return gaps


def actual_ids(primary, end_ms=None):
    """Collect only identifiers for this run. Never export full database rows."""
    require(agent.LAB.name == "clawtrim-lab" and agent.LAB / "home" == Path.home(), "Use lab/isolated")
    db = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    start = read(primary / "plan.json")["clock"]["wall_ns"] // 1_000_000
    end = end_ms if end_ms is not None else study_clock.capture()["wall_ns"] // 1_000_000
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        nodes = {sid for sid, in conn.execute(
            "SELECT current_session_id FROM session_nodes WHERE session_started_at BETWEEN ? AND ?", (start, end))}
        transcripts = {sid for sid, in conn.execute(
            "SELECT DISTINCT session_id FROM transcript_events WHERE created_at BETWEEN ? AND ?", (start, end))}
    require(nodes == transcripts, "Session directory and transcript ledger disagree")
    return sorted(nodes)


def plan_fields(primary, summary):
    original = read(primary / "plan.json")
    gaps = absent(primary, summary)
    return {"original": primary.name, "original_sha256": sha(primary / "SHA256SUMS"),
            "original_sessions": sorted(r["session"] for r in summary["rows"] if r["session"]),
            "rule": RULE, "slots": gaps, "code": {p: sha(HERE / p) for p in
            (*study2.SOURCES, "study2_gap.py", "study2_gap.sh", "study2_audit.py")},
            **{k: original[k] for k in ("ip", "policies", "environment", "client_sha256",
                                        "criteria", "prompt_id")}}


def verify_environment(box, plan):
    server = Client(box.ip)
    environment = {"model": agent.model_info(), "openclaw": command("openclaw", "--version"),
                   "openshell": command("openshell", "--version"), "node": command("node", "--version"),
                   "grafana": fixture._api(box.graf, "health")["version"], "mcp": server.server}
    require(box.ip == plan["ip"] and environment == plan["environment"], "Lab drift")
    script = study2.client_script()
    box.client_hash = sha256(script.encode()).hexdigest()
    require(box.client_hash == plan["client_sha256"], "Client changed")
    box.run("sh", "-c", "cat > /sandbox/ct.py", stdin=script)
    box.check_client()


def main(primary):
    summary = study2_audit.audit(primary)
    fields = plan_fields(primary, summary)
    require(fields["slots"] and fields["original_sessions"] == actual_ids(primary), "No safe empty slots")
    box = Sandbox()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = primary.parent / f"{stamp}-study2-extra-{uuid.uuid4().hex[:6]}"
    root.mkdir()
    try:
        verify_environment(box, fields)
        for job in fields["slots"]:
            filename = job["scenario"] + "-before.json"
            data = read(primary / filename)
            require(fixture.snapshot(box.graf, data["task"]) == data["state"], "Different Grafana fixture")
            save(root / filename, data)
        plan = {**fields, "run": root.name, "sandbox": box.initial,
                "started_at": now(), "clock": study_clock.capture()}
        save(root / "plan.json", plan)
        print("EXTRA_PLAN", root, sha(root / "plan.json"), [j["index"] for j in fields["slots"]], flush=True)
        for job in fields["slots"]:
            study2.collect(box, root, plan, job)
        require(agent.model_info() == plan["environment"]["model"], "Model drift")
        save(root / "finish.json", {"ended_at": now(), "clock": study_clock.capture(),
                                     "actual_ids": actual_ids(primary)})
    finally:
        save(root / "cleanup-effective.json", box.apply(()))
    (root / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(root.iterdir())))
    print("COLLECTED extra", root)


def combine(primary, extra):
    """Retain the original 30 rows independently. Only fill pre-session gaps in a second summary."""
    summary = study2_audit.audit(primary)
    fields = plan_fields(primary, summary)
    files = sorted(extra.iterdir())
    require(all(f.is_file() and not f.is_symlink() for f in files), "Unexpected file")
    manifest = "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
    require(manifest == (extra / "SHA256SUMS").read_text(), "Extra manifest mismatch")
    plan = read(extra / "plan.json")
    require(plan["run"] == extra.name and all(plan[k] == v for k, v in fields.items()),
            "Extra plan drift")
    extra_hash = sha(extra / "plan.json")
    sessions = set(fields["original_sessions"])
    v1_ids = {read(p)["session"] for p in (primary.parent / study2.FIRST).glob("*-agent.json")}
    rows = summary["rows"].copy()
    missing = []
    files_expected = {"plan.json", "finish.json", "cleanup-effective.json", "SHA256SUMS"}
    previous = read(primary / "cleanup-effective.json")["version"]
    last = plan["clock"]["monotonic_ns"]
    require(last > read(primary / "finish.json")["clock"]["monotonic_ns"], "Extra started before primary ended")
    for offset, job in enumerate(plan["slots"], 1):
        label = study2.stem(job)
        board = job["scenario"] + "-before.json"
        files_expected.update([board, label + ".json", label + "-agent.json"])
        require(sha(extra / board) == sha(primary / board), "Extra fixture mismatch")
        data = read(extra / board)
        record = read(extra / (label + ".json"))
        meta = read(extra / (label + "-agent.json"))
        sid = meta["session"]
        require(record["job"] == job and record["attempt"] is True and record["plan_hash"] == extra_hash
                and record["before_hash"] == digest(data) and record["session"] == sid
                and sid and sid not in sessions | v1_ids, "Invalid extra session")
        sessions.add(sid)
        policy = record["effective"]
        validate(policy, plan["sandbox"]["name"], plan["ip"], job["grants"])
        require(policy["version"] > previous and policy["hash"] == plan["policies"][job["removed"] or job["arm"]]
                and last < record["start"]["monotonic_ns"] < record["end"]["monotonic_ns"],
                "Unexpected extra policy or ordering")
        previous, last = policy["version"], record["end"]["monotonic_ns"]
        row = study2_audit.score(data, record, meta, plan["ip"])
        position = job["index"]-1
        missing.append(rows[position])
        rows[position] = {**row, "evidence_run": extra.name, "launch_index": 30 + offset}
    require(files_expected == {f.name for f in files}, "Unexpected supplemental files")
    finish = read(extra / "finish.json")
    cleanup = read(extra / "cleanup-effective.json")
    validate(cleanup, plan["sandbox"]["name"], plan["ip"], ())
    require(previous < cleanup["version"] and finish["clock"]["monotonic_ns"] > last
            and len(sessions) == 30 and finish["actual_ids"] == sorted(sessions), "Missing real sessions")
    return {
        **summary, "rows": rows, "verified_sessions": len(sessions), "ended_at": finish["ended_at"],
        "elapsed_ns": finish["clock"]["monotonic_ns"] - read(primary / "plan.json")["clock"]["monotonic_ns"],
        "additional_run": extra.name, "additional_plan_sha256": extra_hash,
        "launches": 30 + len(missing), "pre_session_failures": missing,
        "original_counts": summary["task_counts"], "task_counts": study2.study_audit.counts(rows),
        "verified_controls": sum(r["control_ok"] is True for r in rows),
        "observed_denials": sum(r["http_status"] == 403 for r in rows),
        "compressed_sessions": sum(bool(r["compressed"]) for r in rows),
        "clock_warnings": sum(r["clock_warning"] for r in rows),
        "clock_reversals": sum(bool(r["backward_ns"]) for r in rows),
    }


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--audit":
        import json
        print(json.dumps(combine(Path(sys.argv[2]), Path(sys.argv[3])), indent=2, ensure_ascii=False))
    elif len(sys.argv) == 2:
        main(Path(sys.argv[1]))
    else:
        sys.exit("Provide a primary path, or --audit PRIMARY EXTRA")
