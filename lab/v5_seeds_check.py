"""Read-only verification of both frozen V5 cohorts against the isolated OpenClaw DB."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from . import agent, holdout_check, seed_audit, seed_transport, study3, v5_audit, v5_ledger, v5_review, v5_seeds
from .enforcement import require
from .experiment import digest
from .study import read, sha
from .study4_audit import check_output


def check_plan(root, plan, lock, seed, previous):
    settings = lock["settings"][str(seed)]
    require(plan["run"] == root.name and plan["previous"] == previous
            and plan["seed"] == seed and plan["seeds"] == lock["seeds"]
            and plan["temperature"] == lock["temperature"] and plan["guard"] == lock["guard"]
            and plan["freeze_sha256"] == v5_seeds.FREEZE and plan["originals_sha256"] == v5_seeds.ORIGINALS
            and plan["slots"] == lock["slots"] and plan["fixtures"] == lock["fixtures"],
            "Unexpected cohort or freeze")
    require(digest(seed_transport.config(seed)) == plan["model_config_sha256"] == settings["first"]
            and digest(v5_review.config(seed)) == plan["review_config_sha256"] == settings["review"]
            and digest(agent.config()) == plan["baseline_config_sha256"] == lock["baseline_config_sha256"],
            "Unexpected lab config")


def check_gap(db, root, job, seen):
    stem = study3.label(job)
    marker = root / (stem + "-no-session.json")
    if not marker.exists():
        return False
    proof = read(marker)
    record = read(root / (stem + ".json"))
    require(record["job"] == job and proof["prior_ids"] == sorted(seen)
            and study3.can_relaunch(record, proof["new_ids"])
            and not read(root / (stem + "-sampling.json"))["requests"]
            and not (root / (stem + "-agent.json")).exists(), "Unproven empty launch")
    limits = tuple(record[k]["wall_ns"] // 1_000_000 for k in ("start", "end"))
    require(limits[0] <= limits[1], "Invalid launch window")
    for sql in ("SELECT count(*) FROM session_nodes WHERE session_started_at BETWEEN ? AND ?",
                "SELECT count(*) FROM transcript_events WHERE created_at BETWEEN ? AND ?"):
        require(db.execute(sql, limits).fetchone() == (0,), "Database activity during empty launch")
    return True


def check_slot(root, plan, job, attempt, entry):
    stem = study3.label(job, attempt)
    before = read(root / (job["scenario"] + "-before.json"))
    record = read(root / (stem + ".json"))
    require(record["job"] == job and record["attempt"] == attempt and entry["index"] == job["index"]
            and (not record.get("session") or record["session"] == entry["session"]), "Slot mismatch")
    meta_path = root / (stem + "-agent.json")
    meta = read(meta_path) if meta_path.exists() else {}
    sample = read(root / (stem + "-sampling.json"))
    verification = root / (stem + "-verification.json")
    first = check_output(before, record, meta, plan["ip"], verification)
    raw, checked = seed_audit.score_attempt(before, record, meta, plan, first, sample)
    raw["review_file"] = stem + "-review.json"
    review = read(root / raw["review_file"])
    require(review["first_sha256"] == sha(verification), "First verification changed")
    if review["triggered"] and review.get("key_sha256"):
        key = v5_review.session_key(entry["session"])
        require(review["key_sha256"] == v5_review.text_hash(key), "Session key changed")
    calls = review["requests"]
    if calls:
        require(review["triggered"] and len(calls) == 1 and type(calls[0].get("system_updates")) is int
                and calls[0]["system_updates"] >= 0, "Missing corrected review gate")
        # Even failed reviews must have consistent native sampling metadata.
        seed_audit.sampling({**plan, "model_config_sha256": plan["review_config_sha256"]},
                            {**record, "start": review["start"], "end": review["end"]}, review, review)
    second, _ = v5_audit.grade_review(before, record, first, raw, checked, plan, review,
                                      read(root / (stem + "-final.json")), entry)
    return {"first_requests": raw["model_requests"], "first_native_requests": raw["native_requests"],
            "review_requests": len(calls), "review_native_requests": sum(e["native"] for e in calls),
            "sampling_verified": raw["sampling_verified"], "triggered_reviews": second["triggered"],
            "verified_reviews": second["status"] in ("PASS", "FAIL"),
            "controls": job["arm"] == "control", "observed_denials": raw["http_status"] == 403,
            "verified_controls": raw["control_ok"] is True}


def check_cohort(db, root, lock, seed, previous, prior):
    plan = read(root / "plan.json")
    check_plan(root, plan, lock, seed, previous)
    ledger = v5_ledger.collect(root)
    sidecar = v5_ledger.sidecar(root)
    require(ledger == read(sidecar), "Transcript ledger mismatch")
    entries = ledger["entries"]
    fresh = {e["session"] for e in entries}
    require(len(entries) == len(fresh) == len(plan["slots"]) == 30 and all(fresh)
            and prior.isdisjoint(fresh), "Missing, historical or duplicate session")
    rows, gaps, seen = [], [], set()
    for job, entry in zip(plan["slots"], entries, strict=True):
        sid = entry["session"]
        require(holdout_check.transcript_hash(db, sid) == entry["transcript_sha256"], "New transcript mismatch")
        gap = check_gap(db, root, job, seen)
        if gap:
            gaps.append(job["index"])
        rows.append(check_slot(root, plan, job, 2 if gap else 1, entry))
        seen.add(sid)
    finish = read(root / "finish.json")
    require(finish["launches"] == len(rows) + len(gaps) and finish["actual_ids"] == sorted(fresh)
            and len(list(root.glob("*-no-session.json"))) == len(gaps)
            and len(list(root.glob("*-review.json"))) == len(rows), "Launch or review count mismatch")
    counts = {k: sum(row[k] for row in rows) for k in rows[0]}
    return fresh, {"run": root.name, "seed": seed, "ledger_sha256": sha(sidecar),
                   "model_config_sha256": plan["model_config_sha256"],
                   "review_config_sha256": plan["review_config_sha256"],
                   "distinct_sessions": len(fresh), "launch_gaps": gaps, "launches": finish["launches"],
                   "matched_answers": sum(e["first_sha256"] is not None for e in entries),
                   "matched_reviews": sum(e["review_matched"] is True for e in entries),
                   "exec_rechecked": sum(e["exec_rechecked"] for e in entries), **counts,
                   "model_requests": counts["first_requests"] + counts["review_requests"],
                   "native_requests": counts["first_native_requests"] + counts["review_native_requests"]}


def check(paths):
    require(Path.home() == agent.LAB / "home" and agent.LAB.name == "clawtrim-lab", "Use lab/isolated")
    roots = [Path(p) for p in paths]
    require(len(roots) == len(set(roots)) == 2 and roots[0].parent == roots[1].parent,
            "Expected two distinct cohort directories")
    parent = roots[0].parent
    lock = v5_seeds.frozen(parent)
    snapshot = parent.parent / "submit-local" / (v5_seeds.OUTPUT + "-original264.json")
    require(sha(snapshot) == v5_seeds.ORIGINALS, "Original snapshot changed")
    history = read(snapshot)
    require(sha(agent.LAB / "agent.json") == lock["config_file_sha256"], "Isolated config changed")
    db_path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        prior = holdout_check.originals(db, history)
        require(len(prior) == 264, "Expected 264 historical sessions")
        seen, cohorts, previous = set(prior), [], v5_seeds.REFERENCE
        for root, seed in zip(roots, v5_seeds.SEEDS, strict=True):
            fresh, cohort = check_cohort(db, root, lock, seed, previous, seen)
            cohorts.append(cohort)
            seen.update(fresh)
            previous = root.name
    return {"prior_transcripts_unchanged": len(prior), "prior_files_unchanged": len(history) - len(prior),
            "total_distinct_sessions": len(seen), "prior_snapshot_sha256": v5_seeds.ORIGINALS,
            "freeze_sha256": v5_seeds.FREEZE, "seeds": list(v5_seeds.SEEDS),
            "temperature": lock["temperature"], "cohorts": cohorts}


if __name__ == "__main__":
    print(json.dumps(check(sys.argv[1:]), indent=2))
