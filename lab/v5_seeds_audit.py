"""Offline, paired audit of two consecutive corrected V5 cohorts. Never call the model."""
import json
from pathlib import Path
import sys

from . import holdout, holdout_cases, seed_transport, study3, study3_ledger, v5, v5_seeds as experiment
from .enforcement import HERE, require, validate
from .experiment import digest
from .seed_audit import check_transition, score_attempt
from .study import read, sha
from .study3_audit import bind_session, check_preflight, metrics
from .study4_audit import check_output
from .v5_audit import grade_review


# Printed by the isolated runner before slot 1 of each measured series.
RECORDED_PLANS = {
    "20261220T072146Z-v5-review-b65bd4": "f39990d2c2e4a17f372ff2dc22ed6bf94dd770c2706fc11df9d68627e39f374d",
    "20261220T073919Z-v5-review-f95c2d": "a9686ed4db6fa5884ba2ddde9cb55ef6a206c9bc59e4ee0fe7d201cf2952a650",
}


def check_lineage(row, entry, review):
    """Link every scored first turn and every forwarded review to its evidence."""
    if row["status"] != "INCONCLUSIVE":
        require(entry and entry["first_sha256"] and entry["first_sha256"] == row["raw_sha256"],
                "Uncorroborated first answer")
    calls = review["requests"]
    if calls:
        require(review["triggered"] and len(calls) == 1
                and type(calls[0].get("system_updates")) is int and calls[0]["system_updates"] >= 0,
                "Missing corrected review gate")


def cohort(root, seed, baseline, prior, old, reference):
    lock = experiment.frozen(root.parent)
    files = sorted(root.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Unexpected non-file")
    manifest = "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
    require(manifest == (root / "SHA256SUMS").read_text(), "Manifest mismatch")
    cases, clients = list(holdout_cases.CASES), reference["clients"]
    plan = read(root / "plan.json")
    plan_hash = sha(root / "plan.json")
    require(root.name not in RECORDED_PLANS or plan_hash == RECORDED_PLANS[root.name], "Recorded plan changed")
    evidence = study3_ledger.sidecar(root)
    ledger = read(evidence)
    entries = ledger["entries"]
    require(evidence.is_file() and not evidence.is_symlink()
            and ledger["run"] == root.name and ledger["manifest_sha256"] == sha(root / "SHA256SUMS")
            and len(entries) == len({e["session"] for e in entries}), "Ledger mismatch")
    slots = holdout_cases.schedule()
    settings = lock["settings"][str(seed)]
    initial = seed == experiment.SEEDS[0]
    preceding = root.parent / experiment.DELIVERY if initial else baseline
    start_clock = "wall_ns" if initial else "monotonic_ns"
    require(plan["freeze_sha256"] == experiment.FREEZE and lock["created"] < plan["started_at"]
            and plan["originals_sha256"] == experiment.ORIGINALS and plan["slots"] == reference["slots"]
            and plan["fixtures"] == reference["fixtures"] == {k: sha(root / (k + "-before.json")) for k in cases}
            and plan["guard"] == lock["guard"], "Frozen V5 inputs differ")
    require(plan["previous"] == baseline.name and baseline.parent == root.parent
            and plan["previous_proof"] == experiment.previous_proof(root.parent, baseline.name)
            and plan["seed"] == seed and plan["seeds"] == list(experiment.SEEDS)
            and plan["temperature"] == seed_transport.TEMPERATURE
            and plan["clock"][start_clock] > read(preceding / "finish.json")["clock"][start_clock],
            "Seed, temperature, or launch order mismatch")
    require(plan["run"] == root.name and plan["criteria"] == experiment.RULES
            and plan["ledgers"] == reference["ledgers"] and plan["prior"] == reference["prior"]
            and plan["cases"] == cases and plan["clients"] == clients and plan["slots"] == slots
            and all(plan[k] == prior[k] for k in ("ip", "policies", "environment"))
            and plan["code"] == {p: sha(HERE / p) for p in experiment.CODE}, "Plan drift")
    require(plan["baseline_config_sha256"] == lock["baseline_config_sha256"]
            and plan["model_config_sha256"] == settings["first"]
            and plan["review_config_sha256"] == settings["review"]
            and plan["sandbox"]["name"] == reference["sandbox"]["name"], "Lab settings drift")
    name, ip = plan["sandbox"]["name"], plan["ip"]
    tracked = {"plan.json", "finish.json", "SHA256SUMS", "cleanup-effective.json"}
    history = holdout.history(root.parent)
    holdout_cases.validate_suite(v5.REFERENCE, history)
    before = {}
    for case in cases:
        file = case + "-before.json"
        tracked.add(file)
        before[case] = read(root / file)
        holdout_cases.check(v5.REFERENCE, case, before[case], history[0]["state"]["datasources"])
    filtered, reviews, finals = [], [], []
    rows, failed_starts, seen, loads, exported = [], [], set(), set(), set()
    last = plan["clock"]["monotonic_ns"]
    cleanup_before = read(preceding / ("empty-policy.json" if initial else "cleanup-effective.json"))
    handoff = None
    if not initial:
        require(plan["sandbox"] == read(baseline / "plan.json")["sandbox"], "Different live sandbox")
        handoff = cleanup_before
    version = cleanup_before["version"]
    validate(cleanup_before, name, ip, ())
    for job in plan["slots"]:
        data = before[job["scenario"]]
        for attempt in (1, 2):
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
            check_transition(version, r["barrier"], policy, handoff)
            handoff = None
            require(policy["hash"] == plan["policies"][job["removed"] or job["arm"]], "Policy mismatch")
            version = policy["version"]
            verification = root / (label + "-verification.json")
            sample = root / (label + "-sampling.json")
            tracked.update([verification.name, sample.name])
            receipt = read(sample)
            marker = label + "-no-session.json"
            if (root / marker).is_file():
                tracked.add(marker)
                proof = read(root / marker)
                require(not receipt["requests"] and not (root / (label + "-agent.json")).exists()
                        and proof["prior_ids"] == sorted(seen) and study3.can_relaunch(r, proof["new_ids"])
                        and not any(r["start"]["wall_ns"] // 1_000_000 <= e["start_ms"]
                                    <= r["end"]["wall_ns"] // 1_000_000 for e in entries),
                        "Retry of live session")
                out = check_output(data, r, {}, ip, verification)
                failed_starts.append(score_attempt(data, r, {}, plan, out, receipt)[0])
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
            out = check_output(data, r, meta, ip, verification)
            row, checked = score_attempt(data, r, meta, plan, out, receipt)
            prompt = study3.spec(job["method"], ip, data["task"]["query"])[0]
            bind_session(row, r, prompt, entries)
            bind_session(checked, r, prompt, entries)
            review_file = label + "-review.json"
            final_file = label + "-final.json"
            tracked.update([review_file, final_file])
            review = read(root / review_file)
            require(review["first_sha256"] == sha(verification), "First verification changed")
            for stage in (row, checked):
                stage.update(review_file=review_file, final_file=final_file)
            entry = next((e for e in entries if e["session"] == row["session"]), None)
            check_lineage(row, entry, review)
            review_row, final_row = grade_review(data, r, out, row, checked, plan, review, read(root / final_file), entry)
            if review["triggered"]:
                last = review["end"]["monotonic_ns"]
            reviews.append(review_row)
            finals.append(final_row)
            filtered.append(checked)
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
            and finish["original_snapshots_unchanged"]
            and finish["actual_ids"] == sorted(seen) == sorted(e["session"] for e in entries)
            and finish["sessions"] == len(exported)
            and finish["launches"] == len(rows) + len(failed_starts), "Closing evidence mismatch")
    common = {
        "run": plan["run"], "source_run": experiment.REFERENCE, "seed": seed,
        "temperature": plan["temperature"], "model_config_sha256": plan["model_config_sha256"], "model": plan["environment"]["model"]["name"],
        "started_at": plan["started_at"], "ended_at": finish["ended_at"], "plan_sha256": plan_hash,
        "elapsed_ns": finish["clock"]["monotonic_ns"] - plan["clock"]["monotonic_ns"],
        "launches": finish["launches"], "pre_session_failures": failed_starts,
        "ledger_sha256": sha(evidence), "agent_outputs": len(exported),
        "ledger_only": sorted(seen - exported),
        "verified_sessions": len(seen), "manifest_sha256": ledger["manifest_sha256"],
    }
    return {"run": root.name, "seed": seed, "temperature": plan["temperature"],
            "raw": {**common, "view": "raw", **metrics(rows)},
            "verified": {**common, "view": "verified", **metrics(filtered)},
            "review": {"run": root.name, "view": "review", "rows": reviews,
                       "triggered": sum(r["triggered"] for r in reviews),
                       "counts": {k: sum(r["status"] == k for r in reviews)
                                  for k in ("PASS", "FAIL", "INCONCLUSIVE", "SKIPPED")}},
            "final": {**common, "view": "final", **metrics(finals)}}


def audit(*paths):
    roots = [Path(p) for p in paths]
    require(len(roots) == 2 and roots[0] != roots[1] and roots[0].parent == roots[1].parent,
            "Two independent V5 cohorts required")
    parent = roots[0].parent
    prior, ids, reference = experiment.originals(parent)
    baseline = parent / experiment.REFERENCE
    cohorts = []
    for root, seed in zip(roots, experiment.SEEDS, strict=True):
        result = cohort(root, seed, baseline, prior, ids, reference)
        cohorts.append(result)
        ids.update(row["session"] for row in result["raw"]["rows"] if row["session"])
        baseline = root
    return {"seeds": list(experiment.SEEDS), "temperature": seed_transport.TEMPERATURE, "cohorts": cohorts}


if __name__ == "__main__":
    print(json.dumps(audit(*sys.argv[1:]), indent=2, ensure_ascii=False))
