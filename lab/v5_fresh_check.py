"""Read-only OpenClaw reconciliation of the G01–G10 V5 holdout and 324 prior sessions."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from . import agent, holdout_check, seed_transport, v5_fresh as experiment, v5_ledger, v5_review
from .enforcement import require
from .experiment import digest
from .study import read, sha
from .v5_seeds_check import check_gap, check_slot


def check_plan(root, plan, lock):
    seed = experiment.SEED
    cases = [f"G{i:02}" for i in range(1, 11)]
    settings = lock["settings"][str(seed)]
    require(plan["run"] == root.name and plan["previous"] == experiment.PREVIOUS
            and plan["seed"] == seed and plan["seeds"] == lock["seeds"] == [seed]
            and plan["temperature"] == lock["temperature"] == seed_transport.TEMPERATURE
            and plan["guard"] == lock["guard"] == "v5_delivery.ReviewRequest"
            and all(plan[k] == lock[k] for k in ("environment", "clients", "policies", "previous_proof"))
            and plan["freeze_sha256"] == experiment.FREEZE
            and plan["originals_sha256"] == lock["originals_sha256"] == experiment.ORIGINALS,
            "Unexpected cohort or freeze")
    require(plan["cases"] == cases and plan["slots"] == lock["slots"]
            and [j["index"] for j in plan["slots"]] == list(range(1, 31))
            and {(j["scenario"], j["arm"]) for j in plan["slots"]}
            == {(case, arm) for case in cases for arm in ("wide", "minimum", "control")},
            "Expected 30 G01–G10 slots")
    require(plan["fixtures"] == {case: sha(root / (case + "-before.json")) for case in cases},
            "Grafana snapshot changed")
    require(digest(seed_transport.config(seed)) == plan["model_config_sha256"] == settings["first"]
            and digest(v5_review.config(seed)) == plan["review_config_sha256"] == settings["review"]
            and digest(agent.config()) == plan["baseline_config_sha256"] == lock["baseline_config_sha256"],
            "Unexpected lab config")


def check_cohort(db, root, plan, prior):
    sidecar = v5_ledger.sidecar(root)
    ledger = v5_ledger.collect(root)
    require(not sidecar.is_symlink() and ledger == read(sidecar), "Transcript ledger mismatch")
    entries = ledger["entries"]
    fresh = {entry["session"] for entry in entries}
    require(len(entries) == len(fresh) == 30 and all(fresh) and prior.isdisjoint(fresh),
            "Missing, historical or duplicate session")
    seen, gaps, rows = set(), [], []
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
    return {"run": root.name, "seed": plan["seed"], "ledger_sha256": sha(sidecar),
            "model_config_sha256": plan["model_config_sha256"],
            "review_config_sha256": plan["review_config_sha256"],
            "distinct_sessions": len(fresh), "launch_gaps": gaps, "launches": finish["launches"],
            "matched_answers": sum(e["first_sha256"] is not None for e in entries),
            "matched_reviews": sum(e["review_matched"] is True for e in entries),
            "exec_rechecked": sum(e["exec_rechecked"] for e in entries), **counts,
            "model_requests": counts["first_requests"] + counts["review_requests"],
            "native_requests": counts["first_native_requests"] + counts["review_native_requests"]}


def check(root):
    require(Path.home() == agent.LAB / "home" and agent.LAB.name == "clawtrim-lab", "Use lab/isolated")
    lock = experiment.frozen(root.parent)
    snapshot = root.parent.parent / "submit-local" / (experiment.OUTPUT + "-original324.json")
    require(not snapshot.is_symlink() and sha(snapshot) == experiment.ORIGINALS, "Original snapshot changed")
    require(sha(agent.LAB / "agent.json") == lock["config_file_sha256"], "Isolated config changed")
    plan, history = read(root / "plan.json"), read(snapshot)
    check_plan(root, plan, lock)
    db_path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        prior = holdout_check.originals(db, history)
        require(len(prior) == 324, "Expected 324 historical sessions")
        cohort = check_cohort(db, root, plan, prior)
    return {"prior_transcripts_unchanged": len(prior), "prior_files_unchanged": len(history) - len(prior),
            "total_distinct_sessions": len(prior) + cohort["distinct_sessions"],
            "prior_snapshot_sha256": experiment.ORIGINALS, "freeze_sha256": experiment.FREEZE,
            "seeds": plan["seeds"], "temperature": plan["temperature"], "cohorts": [cohort]}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 -B -m lab.v5_fresh_check evidence/<run>")
    print(json.dumps(check(Path(sys.argv[1])), indent=2))
