"""One prospective G01–G10 evaluation with the frozen, corrected V5 runner."""
from pathlib import Path
from unittest.mock import patch

from . import agent, fixture, holdout_cases, seed_transport, study2_gap, study_clock
from . import v5, v5_delivery, v5_review, v5_seeds, v5_fresh_cases as suite
from .enforcement import HERE, require
from .experiment import digest, save
from .study import now, read, sha


SEED = 7
REFERENCE = "20261220T072146Z-v5-review-b65bd4"
PREVIOUS = "20261220T073919Z-v5-review-f95c2d"
OUTPUT = "ClawTrim-V5-Fresh"
ORIGINALS = "4d940e740b3e2f6b3d4d0eb3d6c56236326409015abc1087f930d2f9167ddcfa"
FREEZE = "1044238915d99e2e0d3a4c8c5b25db780535180b1cdc5f248a80f9b6e57558bb"
CODE = (*v5_seeds.CODE, "v5_fresh_cases.py", "v5_fresh.py", "v5_fresh.sh")
RULES = {
    **v5_seeds.RULES,
    "selection": "G01-G10 unseen paired dashboards. Preserve the 324 previous sessions, all three arms and original order. No replacements or pooling.",
    "sampling": "Seed 7, temperature 0.3. Check each actual first-turn and review request.",
    "time": "Require monotonic ordering from prior cohort close through the new cohort. Preserve all clock warnings.",
}


def frozen(parent):
    previous = v5_seeds.frozen(parent)
    path = parent.parent / "submit-local" / (OUTPUT + "-freeze.json")
    require(sha(path) == FREEZE, "Fresh holdout freeze changed")
    lock = read(path)
    require(lock["frozen_v5_sha256"] == v5_seeds.FREEZE and lock["originals_sha256"] == ORIGINALS
            and lock["previous"] == PREVIOUS and lock["reference"] == REFERENCE
            and lock["reference_sha256"] == sha(parent / REFERENCE / "plan.json")
            and lock["previous_proof"] == v5_seeds.previous_proof(parent, PREVIOUS)
            and lock["design_sha256"] == sha(HERE / "v5_fresh_cases.py")
            and digest(lock["cases"]) == digest(suite.CASES) and digest(lock["decoy"]) == digest(suite.DECOY)
            and lock["slots"] == suite.schedule() and lock["criteria"] == RULES
            and lock["seeds"] == [SEED] and lock["settings"][str(SEED)] == previous["settings"][str(SEED)]
            and all(lock[k] == previous[k] for k in ("code", "guard", "policies", "clients", "environment",
                     "temperature", "config_file_sha256", "baseline_config_sha256")), "V5 or G-series drift")
    for old, new in zip(previous["slots"], lock["slots"], strict=True):
        require(old.keys() == new.keys() and all(new[k] == old[k] for k in old if k not in ("scenario", "name")),
                "Changed experiment arm or method")
    return lock


def history(parent):
    return v5.history(parent) + [read(parent / PREVIOUS / (k + "-before.json")) for k in holdout_cases.CASES]


def check_history(ip, parent):
    for before in history(parent):
        require(fixture.snapshot(ip, before["task"]) == before["state"], "Historical Grafana drift")


def originals(parent):
    lock = frozen(parent)
    snapshot = parent.parent / "submit-local" / (OUTPUT + "-original324.json")
    require(sha(snapshot) == ORIGINALS, "Historical snapshot changed")
    checks = read(snapshot)
    ids = {k[8:] for k in checks if k.startswith("session:")}
    historical = read(snapshot.with_name(v5_seeds.OUTPUT + "-original264.json"))
    require(len(ids) == 324 and historical.items() <= checks.items(), "Historical records changed")
    recent = set()
    for name in (REFERENCE, PREVIOUS):
        root = parent / name
        ledger = v5.study3_ledger.sidecar(root)
        for path in (ledger, root / "plan.json", root / "SHA256SUMS", root / "finish.json",
                     root / "cleanup-effective.json"):
            require(sha(path) == checks["evidence/" + path.name if path == ledger else
                                        "evidence/" + name + "/" + path.name], "Previous cohort changed")
        for e in read(ledger)["entries"]:
            key = "session:" + e["session"]
            require(key not in historical and checks[key] == e["transcript_sha256"], "Transcript drift")
            recent.add(e["session"])
    require(len(recent) == 60 and sha(snapshot.with_name(v5_seeds.OUTPUT + "-original264.json"))
            == v5_seeds.ORIGINALS, "Overlapping sessions")
    ref = read(parent / REFERENCE / "plan.json")
    require(ref["seed"] == SEED and ref["model_config_sha256"] == lock["settings"][str(SEED)]["first"]
            and ref["review_config_sha256"] == lock["settings"][str(SEED)]["review"]
            and all(sha(parent / PREVIOUS / (k + "-before.json")) == h for k, h in ref["fixtures"].items()),
            "Prior settings or snapshots changed")
    return read(parent / v5.SECOND / "plan.json"), ids, ref


def prepare(box, root, prior, reference, seed, previous):
    lock = frozen(root.parent)
    require(seed == SEED and previous == PREVIOUS and v5_review.SingleRequest is v5_delivery.ReviewRequest,
            "Unexpected cohort or gate")
    study2_gap.verify_environment(box, prior)
    require(digest(seed_transport.BASE_CONFIG()) == lock["baseline_config_sha256"]
            and agent.config() == seed_transport.config(seed) and box.initial["name"] == reference["sandbox"]["name"]
            and digest(agent.config()) == lock["settings"][str(seed)]["first"]
            and digest(v5_review.config(seed)) == lock["settings"][str(seed)]["review"]
            and all(prior[k] == lock[k] for k in ("environment", "policies")), "Lab changed")
    old = history(root.parent)
    suite.validate_suite(root.name, old)
    check_history(box.graf, root.parent)
    for case in suite.CASES:
        before = suite.provision(box.graf, root.name, case, old[0]["state"]["datasources"])
        save(root / (case + "-before.json"), before)
    check_history(box.graf, root.parent)
    plan = {k: reference[k] for k in ("clients", "environment", "baseline_config_sha256", "policies",
                                      "prior", "ledgers", "model_config_sha256", "review_config_sha256")}
    plan.update(run=root.name, started_at=now(), clock=study_clock.capture(), criteria=RULES, cases=list(suite.CASES),
                fixtures={k: sha(root / (k + "-before.json")) for k in suite.CASES}, slots=suite.schedule(),
                ip=box.ip, sandbox=box.initial, seed=seed, temperature=lock["temperature"], seeds=[seed],
                guard=lock["guard"], previous=previous, previous_proof=lock["previous_proof"],
                freeze_sha256=FREEZE, originals_sha256=ORIGINALS, code={p: sha(HERE / p) for p in CODE})
    require(plan["clock"]["monotonic_ns"] > read(root.parent / previous / "finish.json")["clock"]["monotonic_ns"]
            and plan["started_at"] > lock["created"], "Unexpected timeline")
    save(root / "plan.json", plan)
    print("PLAN", root, sha(root / "plan.json"), "SEED", seed, flush=True)
    return plan


def main():
    parent = Path("evidence")
    prior, historical, reference = originals(parent)
    cfg = agent.LAB / "agent.json"
    require(Path.home() == agent.LAB / "home" and sha(cfg) == frozen(parent)["config_file_sha256"],
            "Isolated environment required")
    original = cfg.read_bytes()
    try:
        # Only the fixture source, preparation and history checks change for this run.
        with patch.object(v5_review, "SingleRequest", v5_delivery.ReviewRequest), \
                patch.object(v5, "holdout_cases", suite), patch.object(v5, "prepare", prepare), \
                patch.object(v5, "check_history", check_history), patch.object(v5, "frozen", frozen), \
                seed_transport.observe(SEED) as events:
            path, seen = v5.cohort(parent, prior, historical, reference, SEED, PREVIOUS, events)
    finally:
        cfg.write_bytes(original)
    require(sha(cfg) == frozen(parent)["config_file_sha256"] and historical.isdisjoint(seen),
            "Restoration or new sessions check failed")
    print("FRESH_DONE", path, len(seen), "sessions", len(historical | seen), "total", flush=True)


if __name__ == "__main__":
    main()
