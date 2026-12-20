"""Two prospective cohorts of the fixed V5 implementation using the exact H01-H10 snapshots."""
from pathlib import Path
from unittest.mock import patch

from . import agent, holdout, holdout_cases, seed_transport, study2_gap, study3_ledger
from . import v5, v5_delivery, v5_delivery_audit, v5_review, v5_run
from .enforcement import HERE, require
from .experiment import digest, save
from .study import now, read, sha


SEEDS = (7, 2026)
REFERENCE = "20261220T063108Z-v5-review-dd4826"
DELIVERY = REFERENCE + "-delivery"
OUTPUT = "ClawTrim-V5-Seeds"
FREEZE = "b391772b4b8e9f5b610eb1f84f79c396e0effa344266febe479c8816cd1a18be"
ORIGINALS = "d50618c7c82bbab931f8e536159ef5e7384f404ebe96cd5eec9b694200feb299"
CODE = (*v5_run.CODE, "v5_check.py", "v5_audit.py", "v5_delivery_audit.py",
        "datasources.yaml", "backend.mjs", "gateway.sh", "v5_seeds.py", "v5_seeds.sh")
RULES = {
    **v5.RULES,
    "selection": "All H01-H10 triplets twice. Preserve 264 original sessions. Do not replace started sessions.",
    "sampling": "Seed 7 then 2026, both at 0.3. Check actual model requests, including reviews.",
    "delivery": "Frozen v5_delivery.ReviewRequest. No manual delivery, no second review. "
                "Retain inconclusive results. Compare the final result with the same session's V4 filter.",
    "time": "Compare wall clocks across the previous WSL restart. Enforce monotonic order inside this run.",
}


def frozen(parent):
    dest = parent.parent / "submit-local"
    file = dest / (OUTPUT + "-freeze.json")
    require(sha(file) == FREEZE, "Freeze record changed")
    lock = read(file)
    require(lock["reference"] == REFERENCE and lock["originals_sha256"] == ORIGINALS
            and lock["seeds"] == list(SEEDS) == list(seed_transport.SEEDS)
            and lock["temperature"] == seed_transport.TEMPERATURE and lock["criteria"] == v5.RULES
            and lock["guard"] == "v5_delivery.ReviewRequest"
            and lock["slots"] == holdout_cases.schedule()
            and set(v5_run.CODE) <= set(lock["code"])
            and all(sha(HERE / p) == h for p, h in lock["code"].items()), "Frozen V5 drift")
    return lock


def originals(parent):
    lock = frozen(parent)
    file = parent.parent / "submit-local" / (OUTPUT + "-original264.json")
    require(sha(file) == ORIGINALS, "Previous snapshot changed")
    checks = read(file)
    ids = {k[8:] for k in checks if k.startswith("session:")}
    require(len(ids) == 264, "Expected 264 prior sessions")
    for path in (parent / REFERENCE, parent / DELIVERY):
        require(sha(path / "SHA256SUMS") == checks["evidence/" + path.name + "/SHA256SUMS"], "Historical drift")
    previous = v5_delivery_audit.audit(parent / REFERENCE)
    old = {r["session"] for r in previous["final"]["rows"]}
    require(len(old) == 30 and old <= ids, "Original V5 sessions missing")
    ref = read(parent / REFERENCE / "plan.json")
    require(all(ref[k] == lock[k] for k in ("slots", "clients", "fixtures", "environment", "policies",
                "baseline_config_sha256")), "V5 reference changed")
    return read(parent / v5.SECOND / "plan.json"), ids, ref


def previous_proof(parent, previous):
    source = parent / previous
    return {"manifest": sha(source / "SHA256SUMS"), "ledger": sha(study3_ledger.sidecar(source)),
            "delivery": sha(parent / DELIVERY / "SHA256SUMS") if previous == REFERENCE else None}


def prepare(box, root, prior, reference, seed, previous):
    lock = frozen(root.parent)
    require(v5_review.SingleRequest is v5_delivery.ReviewRequest, "Corrected review gate required")
    study2_gap.verify_environment(box, prior)
    require(digest(seed_transport.BASE_CONFIG()) == lock["baseline_config_sha256"]
            and agent.config() == seed_transport.config(seed) and box.initial["name"] == reference["sandbox"]["name"]
            and digest(agent.config()) == lock["settings"][str(seed)]["first"]
            and digest(v5_review.config(seed)) == lock["settings"][str(seed)]["review"]
            and prior["environment"] == lock["environment"] and prior["policies"] == lock["policies"],
            "Model or lab changed")
    old = v5.history(root.parent)
    holdout_cases.validate_suite(v5.REFERENCE, old)
    v5.check_history(box.graf, root.parent)
    for case in reference["cases"]:
        file = case + "-before.json"
        original = root.parent / REFERENCE / file
        before = read(original)
        holdout_cases.check(v5.REFERENCE, case, before, old[0]["state"]["datasources"])
        require(sha(original) == lock["fixtures"][case]
                and v5.fixture.snapshot(box.graf, before["task"]) == before["state"], "H-series fixture drift")
        (root / file).write_bytes(original.read_bytes())
    plan = {k: reference[k] for k in ("clients", "cases", "fixtures", "slots", "environment",
                                      "baseline_config_sha256", "policies", "prior", "ledgers")}
    plan.update(run=root.name, started_at=now(), clock=v5.study_clock.capture(), criteria=RULES,
                ip=box.ip, sandbox=box.initial, seed=seed, temperature=lock["temperature"], seeds=list(SEEDS),
                guard=lock["guard"], model_config_sha256=digest(agent.config()),
                review_config_sha256=digest(v5_review.config(seed)), previous=previous,
                previous_proof=previous_proof(root.parent, previous), freeze_sha256=FREEZE,
                originals_sha256=ORIGINALS, code={p: sha(HERE / p) for p in CODE})
    save(root / "plan.json", plan)
    print("PLAN", root, sha(root / "plan.json"), "SEED", seed, flush=True)
    return plan


def main():
    parent = Path("evidence")
    prior, historical, reference = originals(parent)
    cfg = agent.LAB / "agent.json"
    original = cfg.read_bytes()
    require(sha(cfg) == frozen(parent)["config_file_sha256"], "Isolated config changed")
    previous = REFERENCE
    for seed in SEEDS:
        try:
            with patch.object(v5_review, "SingleRequest", v5_delivery.ReviewRequest), \
                    patch.object(v5, "prepare", prepare), seed_transport.observe(seed) as events:
                path, seen = v5.cohort(parent, prior, historical, reference, seed, previous, events)
        finally:
            cfg.write_bytes(original)
        require(sha(cfg) == frozen(parent)["config_file_sha256"] and historical.isdisjoint(seen),
                "Restoration or new sessions check failed")
        previous = path.name
        historical.update(seen)
        print("V5_SEED_DONE", seed, path, len(seen), "sessions", len(historical), "total", flush=True)


if __name__ == "__main__":
    main()
