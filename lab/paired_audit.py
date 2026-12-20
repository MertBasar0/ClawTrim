"""Offline evidence review for the V1/V2 within-scenario comparison."""
from collections import Counter
import json
from pathlib import Path
import re
import sys

from . import agent, fixture, paired, study2_audit, study_audit, study_clock
from .enforcement import HERE, require, validate
from .experiment import digest
from .study import read, sha


def check_turn(method, meta, event, ip, query):
    commands, seq = event["commands"], event["seq"]
    require(len(seq) == len(commands) and all(0 <= a < b for a, b in seq)
            and [a for a, _ in seq] == sorted(a for a, _ in seq)
            and len({b for _, b in seq}) == len(seq), "Missing or mismatched tool result")
    if method == "V1":
        study_audit.check_turn(meta, commands, ip, query)
    else:
        require(method == "V2" and len(seq) == 1, "Unexpected protocol")
        study2_audit.check_turn(meta, {"command": commands[0], "seq": seq[0],
                                      "compressed": event["compressed"]}, ip, query)
    frames = event["compressed"]
    require(len({f["seq"] for f in frames}) == len(frames)
            and all(f["role"] in ("assistant", "toolResult") and 0 < f["bytes"] <= 1 << 20
                    and re.fullmatch("[a-f0-9]{64}", f["sha256"])
                    and (f["role"] == "toolResult") == (f["seq"] in {b for _, b in seq}) for f in frames),
            "Compressed transcript metadata mismatch")


def score(before, record, meta, ip):
    """The only method-specific check is the contract of the original prompt and exec calls."""
    job, state = record["job"], before["state"]
    event, clock = record.get("exec", {}), record.get("clock", {})
    policy = record["effective"]
    data = event.get("result", {})
    try:
        report = agent.parse_report(meta.get("final"))
    except (ValueError, TypeError, AttributeError):
        report = None
    findings = report.get("findings") if isinstance(report, dict) else None
    result = fixture.verify(before["task"], state, record.get("after"), report)
    row = {
        **job, "file": paired.label(job, record["attempt"]) + ".json", "attempt": record["attempt"],
        "status": "INCONCLUSIVE", "reason": "incomplete_evidence", "session": record.get("session"),
        "duration_ms": meta.get("duration_ms"), "command_count": meta.get("tools", {}).get("calls", 0),
        "observations": len(data), "compressed": len(event.get("compressed", [])),
        "clock_warning": clock.get("anomaly", True), "backward_ns": clock.get("backward_ns"),
        "wall_minus_monotonic_ns": clock.get("wall_minus_monotonic_ns"),
        "expected": len(before["expected"]["findings"]),
        "panels": sum(len(state["dashboards"][uid]["panels"]) for uid in before["task"]["dashboard_uids"]),
        "reported": len(findings) if isinstance(findings, list) else None,
        "policy_hash": policy["hash"], "policy_version": policy["version"],
        "unchanged": record.get("after") == state, "answer_exact": result["ok"],
        "comparison": study2_audit.comparison(before, findings), "errors": [], "evidence_error": "",
        "data_digest": digest(data) if data else None, "answer_digest": digest(report) if report else None,
    }
    if record["errors"] or not record.get("runtime_verified") or not row["unchanged"]:
        if any(stage == "agent" for stage, _ in record["errors"]):
            row["reason"] = "runtime_error"
        row["evidence_error"] = " · ".join(" / ".join(e) for e in record["errors"]) or "Runtime drift"
        if any(stage == "clock" for stage, _ in record["errors"]):
            try:
                study_clock.validate(record["start"], record["end"], record["supervisor"])
            except RuntimeError as exc:
                row["evidence_error"] = str(exc)
                if str(exc) == "Policy load not corroborated before trial":
                    load = study_clock._timestamp(record["supervisor"][0])
                    delta = (load - record["start"]["wall_ns"]) / 1e6
                    row["evidence_error"] = (f"Politika yükleme zaman damgası oturum başlangıcından "
                                             f"{delta:.1f} ms sonra görünüyor.").replace(".0 ms", " ms")
        return row
    try:
        check_turn(job["method"], meta, event, ip, before["task"]["query"])
        study_audit.check_observed(before, data, None)
        study2_audit.check_trace(record, ip)
    except (RuntimeError, LookupError, TypeError, ValueError, AttributeError) as exc:
        row["evidence_error"] = str(exc)
        return row
    row.update(status="PASS" if result["ok"] else "FAIL", errors=result["errors"],
               reason="exact" if result["ok"] else
                      "invalid_report" if row["reported"] is None else "wrong_diagnosis")
    return row


def compare(rows):
    pairs = []
    for a, b in zip(rows[::2], rows[1::2], strict=True):
        v1, v2 = sorted([a, b], key=lambda r: r["method"])
        require([v1["method"], v2["method"]] == ["V1", "V2"]
                and all(v1[k] == v2[k] for k in ("scenario", "arm", "policy_hash", "grants")),
                "Mismatched comparison")
        same = bool(a["data_digest"]) and a["data_digest"] == b["data_digest"]
        verified = same and all(r["status"] != "INCONCLUSIVE" for r in (a, b))
        verdict = "inconclusive"
        if verified:
            if v1["status"] == v2["status"]:
                verdict = "both_pass" if v1["status"] == "PASS" else "both_fail"
            else:
                verdict = "V1_only" if v1["status"] == "PASS" else "V2_only"
        pairs.append({"scenario": a["scenario"], "arm": a["arm"], "first": a["method"],
                      "slots": [a["index"], b["index"]], "same_input": same, "outcome": verdict})
    return pairs


def recurrence(rows, prior):
    """Match the old V2 extras by scenario, grant set and all three report fields."""
    def keys(comp):
        return Counter(tuple(item[k] for k in fixture.FIELDS) for item in comp["extra"])

    old = {(r["scenario"], r["arm"]): r for r in prior if not r["removed"]}
    for row in rows:
        previous = old[row["scenario"], row["arm"]]
        require(previous["policy_hash"] == row["policy_hash"], "Reference grants differ")
        if previous["status"] == "INCONCLUSIVE" or previous["comparison"] is None:
            continue
        expected = keys(previous["comparison"])
        row["previous_v2_fp"] = expected.total()
        if row["status"] != "INCONCLUSIVE" and row["comparison"] is not None:
            current = keys(row["comparison"])
            row["repeated_v2_fp"] = (expected & current).total()
            row["new_fp"] = (current - expected).total()


def audit(path):
    root = Path(path)
    files = sorted(root.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Unexpected non-file")
    manifest = "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
    require(manifest == (root / "SHA256SUMS").read_text(), "Manifest mismatch")
    prior, old, cases, clients = paired.originals(root.parent)
    plan = read(root / "plan.json")
    plan_hash = sha(root / "plan.json")
    require(plan["run"] == root.name and plan["criteria"] == paired.RULES
            and plan["prior"] == paired.MANIFESTS and plan["cases"] == cases
            and plan["clients"] == clients and plan["slots"] == paired.schedule(cases)
            and all(plan[k] == prior[k] for k in ("ip", "policies", "environment"))
            and plan["code"] == {p: sha(HERE / p) for p in paired.CODE}, "Plan drift")
    name, ip = plan["sandbox"]["name"], plan["ip"]
    tracked = {"plan.json", "finish.json", "SHA256SUMS", "cleanup-effective.json"}
    before = {}
    for case in cases:
        file = case + "-before.json"
        tracked.add(file)
        require(sha(root / file) == sha(root.parent / paired.SECOND / file), "Fixture drift")
        before[case] = read(root / file)
    rows, failed_starts, seen, loads = [], [], set(), set()
    last = plan["clock"]["monotonic_ns"]
    version = read(root.parent / paired.EXTRA / "cleanup-effective.json")["version"]
    for job in plan["slots"]:
        data = before[job["scenario"]]
        for attempt in (1, 2):
            label = paired.label(job, attempt)
            tracked.add(label + ".json")
            r = read(root / (label + ".json"))
            require(r["job"] == job and r["attempt"] == attempt and r["plan_hash"] == plan_hash
                    and r["before_hash"] == digest(data) and r["client_sha256"] == clients[job["method"]],
                    "Unexpected slot, fixture or client")
            require(last < r["start"]["monotonic_ns"] < r["end"]["monotonic_ns"], "Overlapping sessions")
            last = r["end"]["monotonic_ns"]
            policy = r["effective"]
            validate(r["barrier"], name, ip, ())
            validate(policy, name, ip, job["grants"])
            require(version < r["barrier"]["version"] < policy["version"]
                    and policy["hash"] == plan["policies"][job["arm"]], "Policy not freshly activated")
            version = policy["version"]
            if r.get("supervisor"):
                load = r["supervisor"][0]
                require(load not in loads, "Duplicate policy load")
                loads.add(load)
            marker = label + "-no-session.json"
            if (root / marker).is_file():
                tracked.add(marker)
                proof = read(root / marker)
                require(proof["prior_ids"] == sorted(seen) and paired.can_relaunch(r, proof["new_ids"]),
                        "Retry of live session")
                failed_starts.append(score(data, r, {}, ip))
                continue
            meta = {}
            meta_path = root / (label + "-agent.json")
            if meta_path.exists():
                tracked.add(meta_path.name)
                meta = read(meta_path)
                sid = meta["session"]
                require(sid and sid == r["session"] and sid not in seen | old, "Session reused")
                seen.add(sid)
            else:
                require(not r.get("session") and any(e[0] == "agent" for e in r["errors"]), "Missing turn")
            rows.append(score(data, r, meta, ip))
            break
    require(tracked == {p.name for p in files} and len(rows) == 24, "Unexpected study files")
    cleanup = read(root / "cleanup-effective.json")
    finish = read(root / "finish.json")
    validate(cleanup, name, ip, ())
    require(cleanup["version"] > version and finish["clock"]["monotonic_ns"] > last
            and finish["model_unchanged"] and finish["final_snapshots_unchanged"]
            and finish["actual_ids"] == sorted(seen) and finish["sessions"] == len(seen)
            and finish["launches"] == len(rows) + len(failed_starts), "Closing evidence mismatch")
    pairs = compare(rows)
    for pair in pairs:
        for slot in pair["slots"]:
            rows[slot - 1]["comparable"] = pair["outcome"] != "inconclusive"
    prior_results = paired.study2_gap.combine(root.parent / paired.SECOND, root.parent / paired.EXTRA)
    recurrence(rows, prior_results["rows"])
    return {"run": root.name, "started_at": plan["started_at"], "ended_at": finish["ended_at"],
            "model": plan["environment"]["model"]["name"], "plan_sha256": plan_hash,
            "verified_sessions": len(seen), "launches": finish["launches"],
            "pre_session_failures": failed_starts, "rows": rows, "pairs": pairs,
            "pair_counts": dict(Counter(p["outcome"] for p in pairs))}


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), ensure_ascii=False, indent=2))
