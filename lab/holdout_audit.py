"""Offline audit of a prospective Grafana suite with unchanged seeded V4 scoring."""
import json
from pathlib import Path
import sys

from . import holdout, holdout_cases, seed_transport, study3, study3_ledger
from .enforcement import HERE, require, validate
from .experiment import digest
from .seed_audit import check_transition, score_attempt
from .study import read, sha
from .study3_audit import bind_session, check_preflight, metrics
from .study4_audit import check_output


# Captured from the PLAN line emitted before dispatching slot 1.
RECORDED_RUN = "20261220T060112Z-v4-holdout-198182"
RECORDED_PLAN = "3038a0861ee47ecbf02dcdec9fdbf2eb0d6d03762f2adcb6cec9c7d55695f60d"


def audit(path):
    root = Path(path)
    prior, old, reference = holdout.originals(root.parent)
    seed, baseline = holdout.SEED, root.parent / holdout.REFERENCE
    lock = holdout.frozen(root.parent)
    files = sorted(root.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Unexpected non-file")
    manifest = "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
    require(manifest == (root / "SHA256SUMS").read_text(), "Manifest mismatch")
    cases, clients = list(holdout_cases.CASES), reference["clients"]
    plan = read(root / "plan.json")
    plan_hash = sha(root / "plan.json")
    evidence = study3_ledger.sidecar(root)
    ledger = read(evidence)
    entries = ledger["entries"]
    require(evidence.is_file() and not evidence.is_symlink()
            and ledger["run"] == root.name and ledger["manifest_sha256"] == sha(root / "SHA256SUMS")
            and len(entries) == len({e["session"] for e in entries}), "Ledger mismatch")
    slots = holdout_cases.schedule()
    require(plan["freeze_sha256"] == holdout.FREEZE and lock["created"] < plan["started_at"]
            and plan["fixtures"] == {k: sha(root / (k + "-before.json")) for k in cases}
            and (root.name != RECORDED_RUN or plan_hash == RECORDED_PLAN), "Holdout plan drift")
    require(plan["previous"] == baseline.name and baseline.parent == root.parent
            and plan["seed"] == seed and plan["seeds"] == [seed]
            and plan["temperature"] == seed_transport.TEMPERATURE
            and plan["clock"]["monotonic_ns"] > read(baseline / "finish.json")["clock"]["monotonic_ns"],
            "Seed, temperature, or launch order mismatch")
    require(plan["run"] == root.name and plan["criteria"] == holdout.RULES and plan["ledgers"] == holdout.LEDGERS
            and plan["prior"] == holdout.MANIFESTS and plan["cases"] == cases
            and plan["clients"] == clients and plan["slots"] == slots
            and all(plan[k] == prior[k] for k in ("ip", "policies", "environment"))
            and plan["code"] == {p: sha(HERE / p) for p in holdout.CODE}, "Plan drift")
    require(plan["baseline_config_sha256"] == lock["baseline_config_sha256"]
            and plan["model_config_sha256"] == lock["model_config_sha256"]
            and plan["sandbox"]["name"] == reference["sandbox"]["name"], "Lab settings drift")
    name, ip = plan["sandbox"]["name"], plan["ip"]
    tracked = {"plan.json", "finish.json", "SHA256SUMS", "cleanup-effective.json"}
    history = holdout.history(root.parent)
    holdout_cases.validate_suite(root.name, history)
    before = {}
    for case in cases:
        file = case + "-before.json"
        tracked.add(file)
        before[case] = read(root / file)
        holdout_cases.check(root.name, case, before[case], history[0]["state"]["datasources"])
    filtered = []
    rows, failed_starts, seen, loads, exported = [], [], set(), set(), set()
    last = plan["clock"]["monotonic_ns"]
    cleanup_before = read(baseline / "cleanup-effective.json")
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
            check_transition(version, r["barrier"], policy)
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
        "run": plan["run"], "source_run": holdout.REFERENCE, "seed": seed,
        "temperature": plan["temperature"], "model_config_sha256": plan["model_config_sha256"], "model": plan["environment"]["model"]["name"],
        "started_at": plan["started_at"], "ended_at": finish["ended_at"], "plan_sha256": plan_hash,
        "elapsed_ns": finish["clock"]["monotonic_ns"] - plan["clock"]["monotonic_ns"],
        "launches": finish["launches"], "pre_session_failures": failed_starts,
        "ledger_sha256": sha(evidence), "agent_outputs": len(exported),
        "ledger_only": sorted(seen - exported),
        "verified_sessions": len(seen), "manifest_sha256": ledger["manifest_sha256"],
    }
    return {"run": root.name,
            "raw": {**common, "view": "raw", **metrics(rows)},
            "verified": {**common, "view": "verified", **metrics(filtered)}}


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2, ensure_ascii=False))
