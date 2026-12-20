"""Verify the V3 cohort offline, including the original 84 sessions and the fixed routing plan."""
import json
from pathlib import Path
import re
import sys

from . import agent, paired_audit, study2_audit, study3, study3_ledger, study_audit, study_clock
from .enforcement import HERE, require, validate
from .experiment import digest
from .study import read, sha


def score(before, record, meta, ip):
    job = record["job"]
    control = job["arm"] == "control"
    require(job["arm"] in ("control", "wide", "minimum") and control == bool(job["removed"])
            and job["method"] == ("V2" if control else "V1"), "Protocol does not match arm")
    if control:
        row = study2_audit.score(before, record, meta, ip)
        row["attempt"] = record["attempt"]
        row["file"] = study3.label(job, record["attempt"]) + ".json"
    else:
        row = paired_audit.score(before, record, meta, ip)
        try:
            report = agent.parse_report(meta.get("final"))
        except (ValueError, TypeError, AttributeError):
            report = None
        row.update(control_ok=None, http_status=None, denied=None,
                   incomplete_answer=report == {"error": "incomplete"})
    return row


def check_preflight(record, last):
    evidence = record["preflight"]
    load = evidence["load"]
    _, observed, _ = study_clock._snapshot(evidence["observed"])
    wall, start, _ = study_clock._snapshot(record["start"])
    require(last < observed <= start < record["end"]["monotonic_ns"], "Overlapping sessions")
    require("CONFIG:LOADED" in load and f'[hash:{record["effective"]["hash"]}]' in load
            and study_clock._timestamp(load) <= wall, "Unconfirmed preflight")
    if record.get("fresh_load"):
        require(load == record["supervisor"][0], "Supervisor load differs from preflight")
    return load


def bind_session(row, record, prompt, entries):
    """Reconcile identities only. No fallback can turn an interrupted session into a pass."""
    entry = study3_ledger.identify(entries, record, prompt)
    row["agent_output"] = bool(record.get("session"))
    if not entry:
        return
    require(entry["index"] == row["index"] and entry["exec_rechecked"] is ("exec" in record)
            and re.fullmatch("[0-9a-f]{64}", entry["transcript_sha256"])
            and 0 <= entry["exec_results"] <= entry["exec_calls"], "Wrong session evidence")
    row["session"] = entry["session"]
    row["transcript_sha256"] = entry["transcript_sha256"]
    row["exec_results"] = entry["exec_results"]
    row["exec_rechecked"] = entry["exec_rechecked"]
    if entry["exec_rechecked"]:
        captured = len(record["exec"]["commands"]) if row["method"] == "V1" else 1
        require(row["agent_output"] and row["compressed"] == entry["compressed"]
                and captured == entry["exec_results"] == entry["exec_calls"], "Transcript changed")
    else:
        require(row["status"] == "INCONCLUSIVE", "Partial turn received a grade")
        row.update(command_count=entry["exec_calls"], compressed=entry["compressed"])
        row["evidence_error"] += (f' · OpenClaw kaydında {entry["exec_calls"]} komut çağrısı ve '
                                  f'{entry["exec_results"]} eşleşen komut sonucu var.')
        if not row["agent_output"]:
            row["evidence_error"] += " CLI çıktısı yok. Kimlik, zaman aralığı ve istem özetiyle eşleştirildi."


def empty_slots(primary, summary):
    """Retain every real turn. Only a provably empty first launch can be completed."""
    entries = read(study3_ledger.sidecar(primary))["entries"]
    jobs = []
    for row in summary["rows"]:
        if row["session"]:
            continue
        raw = read(primary / row["file"])
        require(row["status"] == "INCONCLUSIVE" and not row["agent_output"]
                and study3.can_relaunch(raw, [])
                and not any(raw["start"]["wall_ns"] // 1_000_000 <= e["start_ms"]
                            <= raw["end"]["wall_ns"] // 1_000_000 for e in entries),
                "Slot lacks proof of empty launch")
        jobs.append(raw["job"])
    require(len(jobs) + summary["verified_sessions"] == 30, "Unexplained session count")
    return jobs


def supplement(primary, summary):
    return {"primary": primary.name, "manifest": sha(primary / "SHA256SUMS"),
            "ledger": summary["ledger_sha256"], "original_ids": sorted(r["session"] for r in summary["rows"]
                                                                     if r["session"]),
            "code": {p: sha(HERE / p) for p in ("study3_gap.sh", "study3_gap.py", "study3_ledger.py",
                                                "study3_audit.py")}}


def _review(path, primary=None, summary=None):
    root = Path(path)
    files = sorted(root.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Unexpected non-file")
    manifest = "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
    require(manifest == (root / "SHA256SUMS").read_text(), "Manifest mismatch")
    prior, old, cases, clients = study3.originals(root.parent)
    plan = read(root / "plan.json")
    plan_hash = sha(root / "plan.json")
    evidence = study3_ledger.sidecar(root)
    ledger = read(evidence)
    entries = ledger["entries"]
    require(evidence.is_file() and not evidence.is_symlink()
            and ledger["run"] == root.name and ledger["manifest_sha256"] == sha(root / "SHA256SUMS")
            and len(entries) == len({e["session"] for e in entries}), "Ledger mismatch")
    slots = study3.schedule(cases)
    baseline = root.parent / study3.AB
    if primary is None:
        require("supplement" not in plan, "Unexpected supplemental plan")
    else:
        slots = empty_slots(primary, summary)
        require(primary.parent == root.parent and slots and plan["supplement"] == supplement(primary, summary)
                and plan["clock"]["monotonic_ns"] > read(primary / "finish.json")["clock"]["monotonic_ns"],
                "Different supplemental protocol")
        old.update(plan["supplement"]["original_ids"])
        baseline = primary
    require(plan["run"] == root.name and plan["criteria"] == study3.RULES
            and plan["prior"] == study3.MANIFESTS and plan["cases"] == cases
            and plan["clients"] == clients and plan["slots"] == slots
            and all(plan[k] == prior[k] for k in ("ip", "policies", "environment"))
            and plan["code"] == {p: sha(HERE / p) for p in study3.CODE}, "Plan drift")
    previous = read(root.parent / study3.AB / "plan.json")
    require(plan["model_config_sha256"] == previous["model_config_sha256"]
            and plan["sandbox"]["name"] == previous["sandbox"]["name"], "Lab settings drift")
    name, ip = plan["sandbox"]["name"], plan["ip"]
    tracked = {"plan.json", "finish.json", "SHA256SUMS", "cleanup-effective.json"}
    before = {}
    for case in cases:
        file = case + "-before.json"
        tracked.add(file)
        require(sha(root / file) == sha(root.parent / study3.SECOND / file), "Fixture drift")
        before[case] = read(root / file)
    rows, failed_starts, seen, loads, exported = [], [], set(), set(), set()
    last = plan["clock"]["monotonic_ns"]
    version = read(baseline / "cleanup-effective.json")["version"]
    for job in plan["slots"]:
        data = before[job["scenario"]]
        for attempt in ((1, 2) if primary is None else (2,)):
            label = study3.label(job, attempt)
            tracked.add(label + ".json")
            r = read(root / (label + ".json"))
            require(r["job"] == job and r["attempt"] == attempt and r["plan_hash"] == plan_hash
                    and r["before_hash"] == digest(data) and r["client_sha256"] == clients[job["method"]],
                    "Unexpected slot, fixture or client")
            load = check_preflight(r, last)
            require(load not in loads, "Duplicate policy load")
            loads.add(load)
            last = r["end"]["monotonic_ns"]
            policy = r["effective"]
            validate(r["barrier"], name, ip, ())
            validate(policy, name, ip, job["grants"])
            require(version < r["barrier"]["version"] < policy["version"]
                    and policy["hash"] == plan["policies"][job["removed"] or job["arm"]], "Policy not freshly activated")
            version = policy["version"]
            marker = label + "-no-session.json"
            if (root / marker).is_file():
                tracked.add(marker)
                proof = read(root / marker)
                require(not (root / (label + "-agent.json")).exists()
                        and proof["prior_ids"] == sorted(exported) and study3.can_relaunch(r, proof["new_ids"])
                        and not any(r["start"]["wall_ns"] // 1_000_000 <= e["start_ms"]
                                    <= r["end"]["wall_ns"] // 1_000_000 for e in entries),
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
                exported.add(sid)
            else:
                require(not r.get("session") and any(e[0] == "agent" for e in r["errors"]), "Missing turn")
            row = score(data, r, meta, ip)
            prompt = study3.spec(job["method"], ip, data["task"]["query"])[0]
            bind_session(row, r, prompt, entries)
            if row["session"]:
                require(row["session"] not in seen | old, "Duplicate or historical session")
                seen.add(row["session"])
            rows.append(row)
            break
    require(tracked == {p.name for p in files} and len(rows) == len(slots), "Unexpected study files")
    cleanup = read(root / "cleanup-effective.json")
    finish = read(root / "finish.json")
    validate(cleanup, name, ip, ())
    require(cleanup["version"] > version and finish["clock"]["monotonic_ns"] > last
            and finish["model_unchanged"] and finish["final_snapshots_unchanged"]
            and finish["actual_ids"] == sorted(seen) == sorted(e["session"] for e in entries)
            and finish["sessions"] == len(exported)
            and finish["launches"] == len(rows) + len(failed_starts), "Closing evidence mismatch")
    return {
        "run": plan["run"], "source_run": study3.AB, "model": plan["environment"]["model"]["name"],
        "started_at": plan["started_at"], "ended_at": finish["ended_at"], "plan_sha256": plan_hash,
        "elapsed_ns": finish["clock"]["monotonic_ns"] - plan["clock"]["monotonic_ns"],
        "launches": finish["launches"], "pre_session_failures": failed_starts,
        "ledger_sha256": sha(evidence), "agent_outputs": len(exported),
        "ledger_only": sorted(seen - exported),
        "verified_sessions": len(seen), **metrics(rows),
    }


def metrics(rows):
    return {
        "rows": rows, "task_counts": study_audit.counts(rows),
        "verified_controls": sum(r["control_ok"] is True for r in rows),
        "observed_denials": sum(r["http_status"] == 403 for r in rows),
        "compressed_sessions": sum(bool(r["compressed"]) for r in rows),
        "clock_warnings": sum(r["clock_warning"] for r in rows),
        "clock_reversals": sum(bool(r["backward_ns"]) for r in rows),
    }


def audit(path, extra=None):
    primary = Path(path)
    summary = _review(primary)
    if not extra:
        return summary
    additional = _review(Path(extra), primary, summary)
    rows = summary["rows"].copy()
    missing = summary["pre_session_failures"].copy()
    for index, row in enumerate(additional["rows"], 1):
        position = row["index"] - 1
        require(not rows[position]["session"] and row["session"], "Incomplete or repeated extra turn")
        missing.append(rows[position])
        rows[position] = {**row, "evidence_run": additional["run"], "launch_index": summary["launches"] + index}
    require(len(set(r["session"] for r in rows)) == 30 and all(r["session"] for r in rows),
            "Expected 30 distinct V3 sessions")
    return {
        **summary, **metrics(rows), "ended_at": additional["ended_at"],
        "elapsed_ns": read(Path(extra) / "finish.json")["clock"]["monotonic_ns"]
                      - read(primary / "plan.json")["clock"]["monotonic_ns"],
        "additional_run": additional["run"], "additional_plan_sha256": additional["plan_sha256"],
        "additional_ledger_sha256": additional["ledger_sha256"], "original_counts": summary["task_counts"],
        "verified_sessions": 30, "launches": summary["launches"] + additional["launches"],
        "pre_session_failures": missing, "agent_outputs": summary["agent_outputs"] + additional["agent_outputs"],
        "ledger_only": sorted(summary["ledger_only"] + additional["ledger_only"]),
    }


if __name__ == "__main__":
    print(json.dumps(audit(*sys.argv[1:]), indent=2, ensure_ascii=False))
