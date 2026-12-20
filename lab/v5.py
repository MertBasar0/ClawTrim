"""Repeat the exact H01-H10 fixtures with one optional same-session, tool-free review."""
import datetime as dt
from pathlib import Path
import time
import uuid

from . import agent, fixture, holdout, holdout_audit, holdout_cases, seed_transport
from . import study2_gap, study3, study3_ledger, study_clock, v5_ledger, v5_review
from .enforcement import HERE, Sandbox, require
from .experiment import digest, save
from .holdout import SEED, check_history, frozen, history
from .paired import SECOND, can_relaunch, label
from .seed_study import collect
from .study import now, read, sha


REFERENCE = holdout_audit.RECORDED_RUN
ORIGINALS = "1f879ee6972838413f5d1357e36324c86d20d9b507c3243b1de5bca747f158b0"
OUTPUT = "ClawTrim-V5"
MANIFESTS = {**holdout.MANIFESTS, REFERENCE: "2458a833bc243a84dd6bc341446b34439fbc73ca2bfd302da8103e5d270d9bf0"}
LEDGERS = {**holdout.LEDGERS, REFERENCE: "4e483d4ef216fbdc2daa29d911793c25cf548fdb40e97554c5cdc8eee8fcbf8d"}
CODE = (*holdout.CODE, "holdout_audit.py", "holdout_check.py", "v5_ledger.py", "v5_review.py", "v5.py", "v5.sh")
RULES = {
    **holdout.RULES,
    "selection": "Repeat the exact ten held-out Grafana snapshots, routing and order. Preserve all 234 prior sessions.",
    "review": "Only incomplete V4 diagnoses with verified sampling and intact first-turn evidence. One OpenClaw "
              "follow-up in the original session with tools denied, one model request, unchanged observations. "
              "No expected counts, missing triples, answer key or other fixtures supplied. Never review controls.",
    "accounting": "Grade first answer and optional second answer separately. Retain all V4-supported first claims, "
                  "then add unique supported claims actually supplied by the second answer. No inferred additions. "
                  "Missing evidence cannot improve a result. Keep the V4-only score separately for comparison.",
}


def originals(parent):
    require(sha(parent / REFERENCE / "SHA256SUMS") == MANIFESTS[REFERENCE]
            and sha(study3_ledger.sidecar(parent / REFERENCE)) == LEDGERS[REFERENCE], "V4 evidence drift")
    previous = holdout_audit.audit(parent / REFERENCE)
    ids = {read(file)["session"] for name in study3.MANIFESTS
           for file in (parent / name).glob("*-agent.json")}
    for name in LEDGERS:
        ids.update(e["session"] for e in read(study3_ledger.sidecar(parent / name))["entries"])
    checks = parent.parent / "submit-local" / (OUTPUT + "-original234.json")
    require(sha(checks) == ORIGINALS and ids == {k[8:] for k in read(checks) if k.startswith("session:")}
            and len(ids) == 234 and None not in ids and previous["raw"]["verified_sessions"] == 30,
            "Historical count drift")
    return read(parent / SECOND / "plan.json"), ids, read(parent / REFERENCE / "plan.json")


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
    holdout_cases.validate_suite(REFERENCE, old)
    check_history(box.graf, root.parent)
    for case in cases:
        file = case + "-before.json"
        original = root.parent / REFERENCE / file
        before = read(original)
        holdout_cases.check(REFERENCE, case, before, old[0]["state"]["datasources"])
        require(sha(original) == reference["fixtures"][case]
                and fixture.snapshot(box.graf, before["task"]) == before["state"], "H-series fixture drift")
        (root / file).write_bytes(original.read_bytes())
    check_history(box.graf, root.parent)
    plan = {"run": root.name, "started_at": now(), "clock": study_clock.capture(), "prior": MANIFESTS,
            "criteria": RULES, "clients": clients, "ip": box.ip, "sandbox": box.initial,
            "environment": prior["environment"], "model_config_sha256": digest(agent.config()),
            "policies": prior["policies"], "cases": cases, "slots": holdout_cases.schedule(), "ledgers": LEDGERS,
            "code": {p: sha(HERE / p) for p in CODE}}
    plan.update(seed=seed, temperature=seed_transport.TEMPERATURE, seeds=[seed],
                previous=previous, baseline_config_sha256=lock["baseline_config_sha256"],
                freeze_sha256=holdout.FREEZE, originals_sha256=ORIGINALS,
                review_config_sha256=digest(v5_review.config(seed)),
                fixtures={k: sha(root / (k + "-before.json")) for k in cases})
    save(root / "plan.json", plan)
    print("PLAN", root, sha(root / "plan.json"), flush=True)
    return plan


def cohort(parent, prior, old_ids, reference, seed, previous, events):
    cases = list(holdout_cases.CASES)
    box = Sandbox()
    root = parent / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") +
                     "-v5-review-" + uuid.uuid4().hex[:6])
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
            v5_review.run(box, root, plan, record, events)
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
    ledger = v5_ledger.collect(root)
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
    print("V5_DONE", len(historical), "distinct IDs")


if __name__ == "__main__":
    main()
