"""One prospective cohort of unseen Grafana data. Run only inside lab/isolated."""
import datetime as dt
from pathlib import Path
import time
import uuid

from . import agent, fixture, holdout_cases, seed_audit, seed_study, seed_transport
from . import study2_gap, study3, study3_ledger, study4, study_clock
from .enforcement import HERE, Sandbox, require
from .experiment import digest, save
from .paired import SECOND, can_relaunch, label
from .seed_study import collect
from .study import now, read, sha


FIRST = "20261220T052353Z-v4-seed7-18f1d6"
REFERENCE = "20261220T053441Z-v4-seed2026-0dedf0"
SEED = 7
FREEZE = "c6da7ea48e096420faf3f3cb249976779aaeea3ec2c03ea4a6b0f5a8f6486961"
OUTPUT = "ClawTrim-V4-Holdout"
MANIFESTS = {
    **seed_study.MANIFESTS,
    FIRST: "4d1c6d0268d23b864868d031b69242791e0a804b7d89b0069cb78045c1b5218a",
    REFERENCE: "2f1568698c96ac0245b3be203e5a390e15da97c0336171c4c93ea56b020b1b90",
}
LEDGERS = {
    **seed_study.LEDGERS,
    FIRST: "f7b2efe148fa70e9c22807a3dff02d7f7545667e17766cc036c8cd6842ebcb8c",
    REFERENCE: "26d09d28f19da13b1253e3b9e0c343246ff1f266bfd5bfd7938bc6a7f4118f13",
}
CODE = (*seed_study.CODE, "seed_audit.py", "seed_check.py", "holdout_cases.py", "holdout.py", "holdout.sh")
RULES = {
    **study4.RULES,
    "selection": "H01-H10 are new paired dashboards. Preserve original routing, order and control rotation. "
                 "Use all 30 slots. No replacement of a started session, including inconclusive ones.",
    "sampling": "Reuse the first previous sampling configuration, seed 7 at temperature 0.3. "
                "Check every request. No pooling with prior data.",
}


def frozen(parent):
    path = parent.parent / "submit-local" / (OUTPUT + "-freeze.json")
    require(sha(path) == FREEZE, "Freeze record changed")
    baseline = read(path)
    first = parent / FIRST / "plan.json"
    source = read(first)
    require(sha(first) == baseline["reference_sha256"] and baseline["reference"] == FIRST
            and baseline["code"] == source["code"] == {p: sha(HERE / p) for p in seed_study.CODE}
            and all(source[k] == baseline[k] for k in ("policies", "clients", "environment", "seed",
                    "temperature", "model_config_sha256", "baseline_config_sha256"))
            and all(RULES[k] == v == source["criteria"][k] for k, v in baseline["criteria"].items())
            and baseline["seed"] == SEED and baseline["temperature"] == seed_transport.TEMPERATURE,
            "Frozen protocol changed")
    return baseline


def originals(parent):
    lock = frozen(parent)
    for name in (FIRST, REFERENCE):
        require(sha(parent / name / "SHA256SUMS") == MANIFESTS[name]
                and sha(study3_ledger.sidecar(parent / name)) == LEDGERS[name], "Prior evidence drift")
    previous = seed_audit.audit(parent / FIRST, parent / REFERENCE)
    ids = {read(file)["session"] for name in study3.MANIFESTS
           for file in (parent / name).glob("*-agent.json")}
    for name in LEDGERS:
        ids.update(e["session"] for e in read(study3_ledger.sidecar(parent / name))["entries"])
    checks = parent.parent / "submit-local" / (OUTPUT + "-original204.json")
    require(sha(checks) == lock["originals_sha256"]
            and ids == {k[8:] for k in read(checks) if k.startswith("session:")}
            and len(ids) == 204 and None not in ids
            and all(c["raw"]["verified_sessions"] == 30 for c in previous["cohorts"]),
            "Historical count drift")
    return read(parent / SECOND / "plan.json"), ids, read(parent / REFERENCE / "plan.json")


def history(parent):
    return [read(parent / SECOND / (key + "-before.json")) for key in fixture.SCENARIOS]


def check_history(ip, parent):
    for before in history(parent):
        require(fixture.snapshot(ip, before["task"]) == before["state"], "Historical Grafana drift")


def prepare(box, root, prior, reference, seed, previous):
    cases, clients = list(holdout_cases.CASES), reference["clients"]
    lock = frozen(root.parent)
    study2_gap.verify_environment(box, prior)
    require(digest(seed_transport.BASE_CONFIG()) == reference["baseline_config_sha256"]
            and agent.config() == seed_transport.config(seed) and box.initial["name"] == reference["sandbox"]["name"]
            and digest(agent.config()) == lock["model_config_sha256"]
            and lock["clients"] == clients and prior["policies"] == lock["policies"]
            and prior["environment"] == lock["environment"], "Historical settings changed")
    old = history(root.parent)
    holdout_cases.validate_suite(root.name, old)
    check_history(box.graf, root.parent)
    for case in cases:
        before = holdout_cases.provision(box.graf, root.name, case, old[0]["state"]["datasources"])
        save(root / (case + "-before.json"), before)
    check_history(box.graf, root.parent)
    plan = {"run": root.name, "started_at": now(), "clock": study_clock.capture(), "prior": MANIFESTS,
            "criteria": RULES, "clients": clients, "ip": box.ip, "sandbox": box.initial,
            "environment": prior["environment"], "model_config_sha256": digest(agent.config()),
            "policies": prior["policies"], "cases": cases, "slots": holdout_cases.schedule(), "ledgers": LEDGERS,
            "code": {p: sha(HERE / p) for p in CODE}}
    plan.update(seed=seed, temperature=seed_transport.TEMPERATURE, seeds=[seed],
                previous=previous, baseline_config_sha256=lock["baseline_config_sha256"],
                freeze_sha256=FREEZE, fixtures={k: sha(root / (k + "-before.json")) for k in cases})
    save(root / "plan.json", plan)
    print("PLAN", root, sha(root / "plan.json"), flush=True)
    return plan


def cohort(parent, prior, old_ids, reference, seed, previous, events):
    cases = list(holdout_cases.CASES)
    box = Sandbox()
    root = parent / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") +
                     "-v4-holdout-" + uuid.uuid4().hex[:6])
    root.mkdir()
    seen, exported, launches = set(), set(), 0
    try:
        plan = prepare(box, root, prior, reference, seed, previous)
        for job in plan["slots"]:
            record = collect(box, root, plan, job, 1, events)
            launches += 1
            if not record.get("session"):
                created = set(study2_gap.actual_ids(root)) - seen
                require(len(created) <= 1 and created.isdisjoint(old_ids), "Unexpected new sessions")
                if can_relaunch(record, created) and not read(root / (label(job) + "-sampling.json"))["requests"]:
                    save(root / (label(job) + "-no-session.json"), {"prior_ids": sorted(seen), "new_ids": []})
                    time.sleep(3)
                    record = collect(box, root, plan, job, 2, events)
                    launches += 1
            sid = record.get("session")
            if sid:
                require(sid not in old_ids | seen, "Reused session")
                exported.add(sid)
                seen.add(sid)
            else:
                created = set(study2_gap.actual_ids(root)) - seen
                require(len(created) <= 1 and created.isdisjoint(old_ids), "Unexpected ledger entry")
                seen.update(created)
        require(agent.model_info() == plan["environment"]["model"]
                and digest(agent.config()) == plan["model_config_sha256"], "Model drift")
        for key in cases:
            before = read(root / (key + "-before.json"))
            require(fixture.snapshot(box.graf, before["task"]) == before["state"], "Final Grafana drift")
        check_history(box.graf, parent)
        frozen(parent)
        save(root / "finish.json", {"ended_at": now(), "clock": study_clock.capture(), "launches": launches,
                                    "sessions": len(exported), "actual_ids": study2_gap.actual_ids(root),
                                    "original_snapshots_unchanged": True,
                                    "final_snapshots_unchanged": True, "model_unchanged": True})
    finally:
        save(root / "cleanup-effective.json", box.apply(()))
    (root / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(root.iterdir())))
    ledger = study3_ledger.collect(root)
    require({e["session"] for e in ledger["entries"]} == seen, "Ledger mismatch")
    save(study3_ledger.sidecar(root), ledger)
    print("COLLECTED", len(seen), "sessions", root, "CLI", len(exported))
    return root, seen


def main():
    parent = Path("evidence")
    prior, historical, reference = originals(parent)
    previous = REFERENCE
    cfg = agent.LAB / "agent.json"
    original = cfg.read_bytes()
    try:
        with seed_transport.observe(SEED) as events:
            _, seen = cohort(parent, prior, historical, reference, SEED, previous, events)
        historical.update(seen)
    finally:
        cfg.write_bytes(original)
    require(cfg.read_bytes() == original, "Isolated config not restored")
    print("HOLDOUT_DONE", len(historical), "distinct IDs")


if __name__ == "__main__":
    main()
