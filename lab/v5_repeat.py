"""Repeat the locked G fixtures once with seed 2026 and the original corrected V5."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch

from . import agent, fixture, holdout_check, seed_transport, study2_gap, study_clock
from . import v5, v5_delivery, v5_fresh as first, v5_fresh_cases as suite, v5_ledger, v5_review, v5_seeds
from .enforcement import HERE, require
from .experiment import digest, save
from .study import now, read, sha

REFERENCE = PREVIOUS = "20261220T081019Z-v5-review-324eec"
REFERENCE_PLAN = "b6998603b65d5f5cb6026e27275c5cf91578021fee6c4ca2c3d19473785c7ea1"
OUTPUT = "ClawTrim-V5-Repeat"
SEED = 2026
CODE = (*first.CODE, "v5_fresh_audit.py", "v5_fresh_check.py", "v5_seeds_check.py", "v5_seeds_audit.py",
        "v5_repeat.py", "v5_repeat.sh")
RULES = {
    **first.RULES,
    "selection": "Repeat the same 30 slots on the ten G snapshots from seed 7, with identical scope, "
                 "UIDs, data, routing and order. Preserve all 354 previous sessions. No pooling or replacement.",
    "sampling": "Seed 2026, temperature 0.3. Verify each model request including optional review.",
    "time": "Use UTC to order cohorts across restarts. Monotonic clocks within this run. Keep all warnings.",
}
history = first.history
DEST = Path("submit-local")
SNAPSHOT = DEST / (OUTPUT + "-original354.json")
LOCK = DEST / (OUTPUT + "-freeze.json")
DB = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"


def database():
    require(agent.LAB.name == "clawtrim-lab" and Path.home() == agent.LAB / "home", "Use lab/isolated")
    return closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True))


def db_ids(db):
    return {sid for sid, in db.execute("SELECT DISTINCT session_id FROM transcript_events")}


def hashed_ids(ids):
    return sorted(sha256(s.encode()).hexdigest() for s in ids)


def create(path, data):
    with path.open("x", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")


def reference(parent):
    root = parent / REFERENCE
    require(sha(root / "plan.json") == REFERENCE_PLAN, "G reference plan changed")
    ref = read(root / "plan.json")
    require(ref["seed"] == 7 and ref["freeze_sha256"] == first.FREEZE
            and ref["code"] == {p: sha(HERE / p) for p in first.CODE}
            and ref["slots"] == suite.schedule() and ref["cases"] == list(suite.CASES)
            and ref["fixtures"] == {k: sha(root / (k + "-before.json")) for k in suite.CASES},
            "G design, code or snapshots changed")
    return ref


def seal(parent):
    from . import v5_fresh_audit
    require(not LOCK.exists() and not SNAPSHOT.exists(), "Already sealed")
    root = parent / REFERENCE
    ref = reference(parent)
    require(v5_fresh_audit.audit(root) == read(DEST / (first.OUTPUT + ".json")), "Seed 7 audit mismatch")
    snapshot = read(DEST / (first.OUTPUT + "-original324.json"))
    for path in [*root.iterdir(), v5_ledger.sidecar(root), *DEST.glob(first.OUTPUT + "*")]:
        require(path.is_file() and not path.is_symlink() and str(path) not in snapshot, "Unexpected source")
        snapshot[str(path)] = sha(path)
    for e in read(v5_ledger.sidecar(root))["entries"]:
        snapshot["session:" + e["session"]] = e["transcript_sha256"]
    with database() as db:
        original = holdout_check.originals(db, snapshot)
        existing = db_ids(db)
        require(len(original) == 354 and original <= existing, "Prior transcripts missing")
    lock = first.frozen(parent)
    require(sha(agent.LAB / "agent.json") == lock["config_file_sha256"], "Lab settings changed")
    create(SNAPSHOT, snapshot)
    lock.update(created=now(), criteria=RULES, scope="G01-G10 paired repetition, seed 2026",
                reference=REFERENCE, previous=PREVIOUS, reference_sha256=REFERENCE_PLAN,
                previous_proof=v5_seeds.previous_proof(parent, PREVIOUS), previous_freeze=first.FREEZE,
                fixtures=ref["fixtures"], originals_sha256=sha(SNAPSHOT), seeds=[SEED],
                prior_db_ids_sha256=hashed_ids(existing), runner={p: sha(HERE / p) for p in CODE},
                settings={str(SEED): v5_seeds.frozen(parent)["settings"][str(SEED)]})
    create(LOCK, lock)
    print("LOCK", sha(LOCK), "SNAPSHOT", sha(SNAPSHOT), "HISTORY", len(original),
          "FILES", len(snapshot)-len(original), "ALL LAB TRANSCRIPTS", len(existing))


def frozen(parent):
    from .v5_repeat_pins import FREEZE, ORIGINALS
    old, ref = first.frozen(parent), reference(parent)
    require(sha(LOCK) == FREEZE and sha(SNAPSHOT) == ORIGINALS, "Repeat pins changed")
    lock = read(LOCK)
    require(lock["originals_sha256"] == ORIGINALS and lock["previous_freeze"] == first.FREEZE
            and lock["runner"] == {p: sha(HERE / p) for p in CODE}
            and lock["reference_sha256"] == REFERENCE_PLAN and lock["fixtures"] == ref["fixtures"]
            and lock["reference"] == lock["previous"] == REFERENCE
            and lock["previous_proof"] == v5_seeds.previous_proof(parent, PREVIOUS)
            and lock["criteria"] == RULES and lock["seeds"] == [SEED]
            and lock["settings"][str(SEED)] == v5_seeds.frozen(parent)["settings"][str(SEED)]
            and all(lock[k] == old[k] for k in ("code", "guard", "policies", "clients", "environment",
                    "temperature", "config_file_sha256", "baseline_config_sha256", "slots", "design_sha256",
                    "cases", "decoy", "frozen_v5_sha256")), "G repeat drift")
    return lock


def originals(parent):
    frozen(parent)
    prior, old, _ = first.originals(parent)
    snapshot = read(SNAPSHOT)
    sessions = {k[8:] for k in snapshot if k.startswith("session:")}
    last = read(v5_ledger.sidecar(parent / REFERENCE))["entries"]
    require(read(DEST / (first.OUTPUT + "-original324.json")).items() <= snapshot.items()
            and len(sessions) == 354 and old | {e["session"] for e in last} == sessions
            and all(snapshot["session:" + e["session"]] == e["transcript_sha256"] for e in last),
            "Unexpected session history")
    return prior, sessions, reference(parent)


def prepare(box, root, prior, ref, seed, previous):
    from .v5_repeat_pins import FREEZE, ORIGINALS
    lock = frozen(root.parent)
    require(seed == SEED and previous == PREVIOUS and v5_review.SingleRequest is v5_delivery.ReviewRequest,
            "Unexpected run or review gate")
    study2_gap.verify_environment(box, prior)
    require(digest(seed_transport.BASE_CONFIG()) == lock["baseline_config_sha256"]
            and agent.config() == seed_transport.config(seed) and box.initial["name"] == ref["sandbox"]["name"]
            and digest(agent.config()) == lock["settings"][str(seed)]["first"]
            and digest(v5_review.config(seed)) == lock["settings"][str(seed)]["review"]
            and all(prior[k] == ref[k] == lock[k] for k in ("environment", "policies")), "Lab drift")
    old = history(root.parent)
    suite.validate_suite(REFERENCE, old)
    first.check_history(box.graf, root.parent)
    for case in suite.CASES:
        path = root.parent / REFERENCE / (case + "-before.json")
        before = read(path)
        suite.check(REFERENCE, case, before, old[0]["state"]["datasources"])
        require(fixture.snapshot(box.graf, before["task"]) == before["state"], "G series changed")
        (root / path.name).write_bytes(path.read_bytes())
        require(sha(root / path.name) == lock["fixtures"][case], "Copied snapshot changed")
    plan = {k: ref[k] for k in ("clients", "environment", "baseline_config_sha256", "policies",
                                 "prior", "ledgers", "fixtures", "cases", "slots")}
    plan.update(run=root.name, started_at=now(), clock=study_clock.capture(), criteria=RULES,
                ip=box.ip, sandbox=box.initial, seed=seed, temperature=lock["temperature"], seeds=[seed],
                model_config_sha256=digest(agent.config()), review_config_sha256=digest(v5_review.config(seed)),
                guard=lock["guard"], previous=previous, previous_proof=lock["previous_proof"],
                freeze_sha256=FREEZE, originals_sha256=ORIGINALS, code=lock["runner"])
    require(plan["started_at"] > lock["created"] > read(root.parent / previous / "finish.json")["ended_at"],
            "Unexpected UTC timeline")
    save(root / "plan.json", plan)
    print("PLAN", root, sha(root / "plan.json"), "SEED", seed, flush=True)
    return plan


def main(parent):
    prior, historical, ref = originals(parent)
    lock = frozen(parent)
    cfg = agent.LAB / "agent.json"
    require(sha(cfg) == lock["config_file_sha256"], "Config changed")
    with database() as db:
        existing = db_ids(db)
        require(hashed_ids(existing) == lock["prior_db_ids_sha256"] and historical <= existing,
                "Laboratory already used after freeze")
    original = cfg.read_bytes()
    try:
        with patch.object(v5_review, "SingleRequest", v5_delivery.ReviewRequest), \
                patch.object(v5, "holdout_cases", suite), patch.object(v5, "prepare", prepare), \
                patch.object(v5, "check_history", first.check_history), patch.object(v5, "frozen", frozen), \
                seed_transport.observe(SEED) as events:
            path, seen = v5.cohort(parent, prior, existing, ref, SEED, PREVIOUS, events)
    finally:
        cfg.write_bytes(original)
    require(sha(cfg) == lock["config_file_sha256"] and existing.isdisjoint(seen)
            and len(seen) == 30, "Unexpected restoration or session count")
    print("REPEAT_DONE", path, len(seen), "sessions", len(historical | seen), "total", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--seal"]:
        seal(Path("evidence"))
    elif not sys.argv[1:]:
        main(Path("evidence"))
    else:
        raise SystemExit("Use --seal once or no arguments to run.")
