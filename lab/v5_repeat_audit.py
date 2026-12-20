"""Reconcile the 2026 G repeat with the frozen, independently audited G and V5 inputs."""
import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from . import agent, holdout_check, v5_fresh_audit, v5_fresh_cases as suite, v5_fresh_check
from . import v5_repeat as repeat, v5_repeat_pins as pins
from .enforcement import require
from .study import read, sha

RUN = "20261220T194044Z-v5-review-2dc6b8"
PLAN = "35ac2a1fea0c704729b1c75047b68d79aac710e83b16b832acebc88497e29a19"
ROOT = Path("evidence") / RUN

# The first G run generated dashboard UIDs from its run name. This repeat reads
# those existing dashboards, while all session and policy evidence belongs to RUN.
class FixedBoards:
    CASES = suite.CASES
    schedule = staticmethod(suite.schedule)

    @staticmethod
    def validate_suite(run, history):
        require(run == RUN, "Unexpected run")
        suite.validate_suite(repeat.REFERENCE, history)

    @staticmethod
    def check(run, case, before, inventory):
        require(run == RUN, "Unexpected run")
        suite.check(repeat.REFERENCE, case, before, inventory)


def protocol():
    return SimpleNamespace(**{k: getattr(repeat, k) for k in (
        "SEED", "PREVIOUS", "REFERENCE", "RULES", "CODE", "originals", "frozen", "history")},
        FREEZE=pins.FREEZE, ORIGINALS=pins.ORIGINALS)


def inputs():
    require(sha(ROOT / "plan.json") == PLAN, "Plan differs from pre-dispatch hash")
    plan = read(ROOT / "plan.json")
    ref = repeat.reference(ROOT.parent)
    lock = repeat.frozen(ROOT.parent)
    require(plan["fixtures"] == ref["fixtures"] == lock["fixtures"]
            and plan["code"] == lock["runner"] and plan["criteria"] == repeat.RULES
            and plan["slots"] == ref["slots"] and plan["run"] == RUN
            and plan["started_at"] > lock["created"] >
            read(ROOT.parent / repeat.REFERENCE / "finish.json")["ended_at"], "Unexpected plan")
    prior = ROOT.parent / repeat.REFERENCE
    history = repeat.history(ROOT.parent)
    FixedBoards.validate_suite(RUN, history)
    for k, h in ref["fixtures"].items():
        path = ROOT / (k + "-before.json")
        require(path.read_bytes() == (prior / path.name).read_bytes() and sha(path) == h, "Fixture drift")
        FixedBoards.check(RUN, k, read(path), history[0]["state"]["datasources"])
    return plan, lock


def audit():
    inputs()
    # Keep the original G replay, policy transitions, clock gates, and grading.
    with patch.object(v5_fresh_audit, "experiment", protocol()), patch.object(v5_fresh_audit, "suite", FixedBoards):
        result = v5_fresh_audit.audit(ROOT)
    require(result["raw"]["verified_sessions"] == 30 and result["raw"]["plan_sha256"] == PLAN, "Missing records")
    return result


def check():
    plan, lock = inputs()
    require(sha(agent.LAB / "agent.json") == lock["config_file_sha256"], "Config not restored")
    with patch.object(v5_fresh_check, "experiment", protocol()):
        v5_fresh_check.check_plan(ROOT, plan, lock)
    snapshot = read(repeat.SNAPSHOT)
    with repeat.database() as db:
        prior = holdout_check.originals(db, snapshot)
        require(len(prior) == 354, "Historical session count drift")
        cohort = v5_fresh_check.check_cohort(db, ROOT, plan, prior)
        all_ids = repeat.db_ids(db)
        fresh = set(read(ROOT / "finish.json")["actual_ids"])
        require(fresh <= all_ids and fresh.isdisjoint(prior) and len(fresh) == 30
                and repeat.hashed_ids(all_ids - fresh) == lock["prior_db_ids_sha256"], "Database delta mismatch")
    return {"prior_transcripts_unchanged": len(prior), "prior_files_unchanged": len(snapshot) - len(prior),
            "total_distinct_sessions": len(prior | fresh), "other_lab_sessions_excluded": len(all_ids - fresh - prior),
            "prior_snapshot_sha256": pins.ORIGINALS, "freeze_sha256": pins.FREEZE, "plan_sha256": PLAN,
            "frozen_v5_sha256": lock["frozen_v5_sha256"], "identical_g_snapshots": len(plan["fixtures"]),
            "config_restored": True, "seeds": plan["seeds"], "temperature": plan["temperature"], "cohorts": [cohort]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inputs", "audit", "check"))
    args = parser.parse_args()
    if args.action == "inputs":
        plan, lock = inputs()
        print(PLAN, len(plan["slots"]), "jobs", len(lock["fixtures"]), "identical G snapshots")
    else:
        result = check() if args.action == "check" else audit()
        target = repeat.DEST / (repeat.OUTPUT + ("-db" if args.action == "check" else "") + ".json")
        if target.exists():
            require(read(target) == result, "Existing audit differs")
        else:
            repeat.create(target, result)
        print(json.dumps(result if args.action == "check" else {
            v: result[v].get("task_counts", result[v].get("counts")) for v in ("raw", "verified", "review", "final")
        }, indent=2))
