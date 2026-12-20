"""Offline check of two sealed, non-overlapping V4 cohorts and the actual model sampling receipts."""
import json
from pathlib import Path
import re
import sys

from . import agent, seed_study, seed_transport, study3, study3_ledger
from .study4_audit import _bag
from .enforcement import HERE, require, validate
from .experiment import digest
from .study import read, sha
from .study3_audit import bind_session, check_preflight, metrics
from .study4_audit import check_output, grades


def hash_value(value):
    return isinstance(value, str) and bool(re.fullmatch("[a-f0-9]{64}", value))


def sampling(plan, record, meta, receipt):
    """An unverifiable sampler must not contribute either diagnosis or control credit."""
    calls = receipt["requests"]
    seed = plan["seed"]
    require(receipt["config_hash"] == plan["model_config_sha256"]
            and receipt["index"] == record["job"]["index"] and receipt["session"] == record.get("session")
            and receipt["attempt"] == record["attempt"] and receipt["seed"] == seed, "Sampling receipt mismatch")
    last = record["start"]["monotonic_ns"]
    ok = bool(calls) and len(calls) == meta.get("turns")
    for event in calls:
        incoming = event["incoming"]
        require(set(incoming) == {"seed", "temperature"}
                and all(x is None or type(x) in (int, float) for x in (*incoming.values(), event["top_p"]))
                and hash_value(event["options_hash"]) and hash_value(event["other_options_hash"])
                and type(event["stream"]) is bool and type(event["native"]) is bool
                and event["native"] == (type(incoming["seed"]) is int and incoming["seed"] == seed
                                         and incoming["temperature"] == plan["temperature"]),
                "Inconsistent sampling metadata")
        ok = (ok and event["model"] == agent.MODEL and type(event["seed"]) is int
              and event["seed"] == seed and event["temperature"] == plan["temperature"]
              and event["http_status"] == 200 and event["stream"]
              and event["complete"] is True and event["error"] is False
              and last <= event["start_ns"] <= event.get("response_ns", -1) <= record["end"]["monotonic_ns"])
        last = event["start_ns"]
    return ok


def score_attempt(before, record, meta, plan, output, receipt):
    raw, filtered = grades(before, record, meta, plan["ip"], output)
    sampled = sampling(plan, record, meta, receipt)
    requests = receipt["requests"]
    sampling_file = Path(raw["file"]).stem + "-sampling.json"
    for row in (raw, filtered):
        row.update(seed=plan["seed"], temperature=plan["temperature"], sampling_file=sampling_file,
                   sampling_verified=sampled, model_requests=len(requests),
                   native_requests=sum(e["native"] for e in requests))
        if not sampled and row["status"] != "INCONCLUSIVE":
            row.update(status="INCONCLUSIVE", reason="incomplete_evidence", verification_state="unavailable",
                       rejected=[], missing=[], control_ok=None, denied=None, http_status=None,
                       evidence_error="Model isteği veya örnekleme ayarları doğrulanamadı.")
            if "filtered_report" in row:
                row["filtered_report"] = None
    return raw, filtered


def check_transition(previous, barrier, active, handoff=None):
    """An unchanged, already-empty policy may span the boundary of the two live cohorts."""
    reused_empty = (handoff is not None and barrier == handoff and barrier["version"] == previous)
    require((previous < barrier["version"] or reused_empty) and barrier["version"] < active["version"],
            "Policy not freshly activated")


def cohort(path, prior, old, reference, seed, baseline):
    root = Path(path)
    files = sorted(root.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Unexpected non-file")
    manifest = "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
    require(manifest == (root / "SHA256SUMS").read_text(), "Manifest mismatch")
    cases, clients = reference["cases"], reference["clients"]
    plan = read(root / "plan.json")
    plan_hash = sha(root / "plan.json")
    evidence = study3_ledger.sidecar(root)
    ledger = read(evidence)
    entries = ledger["entries"]
    require(evidence.is_file() and not evidence.is_symlink()
            and ledger["run"] == root.name and ledger["manifest_sha256"] == sha(root / "SHA256SUMS")
            and len(entries) == len({e["session"] for e in entries}), "Ledger mismatch")
    slots = study3.schedule(cases)
    require(plan["previous"] == baseline.name and baseline.parent == root.parent
            and plan["seed"] == seed and plan["seeds"] == list(seed_transport.SEEDS)
            and plan["temperature"] == seed_transport.TEMPERATURE
            and plan["clock"]["monotonic_ns"] > read(baseline / "finish.json")["clock"]["monotonic_ns"],
            "Seed, temperature, or launch order mismatch")
    require(plan["run"] == root.name and plan["criteria"] == seed_study.RULES and plan["ledgers"] == seed_study.LEDGERS
            and plan["prior"] == seed_study.MANIFESTS and plan["cases"] == cases
            and plan["clients"] == clients and plan["slots"] == slots
            and all(plan[k] == prior[k] for k in ("ip", "policies", "environment"))
            and plan["code"] == {p: sha(HERE / p) for p in seed_study.CODE}, "Plan drift")
    require(plan["baseline_config_sha256"] == reference["model_config_sha256"]
            and hash_value(plan["model_config_sha256"])
            and plan["model_config_sha256"] != reference["model_config_sha256"]
            and plan["sandbox"]["name"] == reference["sandbox"]["name"], "Lab settings drift")
    name, ip = plan["sandbox"]["name"], plan["ip"]
    tracked = {"plan.json", "finish.json", "SHA256SUMS", "cleanup-effective.json"}
    before = {}
    for case in cases:
        file = case + "-before.json"
        tracked.add(file)
        require(sha(root / file) == sha(root.parent / study3.SECOND / file), "Fixture drift")
        before[case] = read(root / file)
    filtered = []
    rows, failed_starts, seen, loads, exported = [], [], set(), set(), set()
    last = plan["clock"]["monotonic_ns"]
    cleanup_before = read(baseline / "cleanup-effective.json")
    version = cleanup_before["version"]
    handoff = None
    if seed == seed_transport.SEEDS[1]:
        require(plan["sandbox"] == read(baseline / "plan.json")["sandbox"], "Sandbox changed between seeds")
        validate(cleanup_before, name, ip, ())
        handoff = cleanup_before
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
            and finish["actual_ids"] == sorted(seen) == sorted(e["session"] for e in entries)
            and finish["sessions"] == len(exported)
            and finish["launches"] == len(rows) + len(failed_starts), "Closing evidence mismatch")
    common = {
        "run": plan["run"], "source_run": seed_study.REFERENCE, "seed": seed,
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
            "verified": {**common, "view": "verified", **metrics(filtered)}}


def compare(left, right):
    """Match identical trial inputs. Ignore ordering of findings but preserve multiplicity."""
    compared = []
    for a, b, x, y in zip(left["raw"]["rows"], right["raw"]["rows"],
                          left["verified"]["rows"], right["verified"]["rows"], strict=True):
        keys = ("index", "scenario", "arm", "method", "grants", "removed", "policy_hash")
        require(all(a[k] == b[k] == x[k] == y[k] for k in keys), "Conditions differ between seeds")
        same = bool(a["observations_sha256"]) and a["observations_sha256"] == b["observations_sha256"]
        valid = same and all(r["status"] != "INCONCLUSIVE" for r in (a, b, x, y))
        item = {"index": a["index"], "scenario": a["scenario"], "arm": a["arm"],
                "same_input": same, "verified_evidence": valid, "same_text": None,
                "same_raw_findings": None, "same_filtered_findings": None}
        if valid:
            item["same_text"] = a["raw_text"] == b["raw_text"]
            if a["arm"] != "control" and all(r["comparison"] is not None for r in (a, b, x, y)):
                lhs, rhs = (agent.parse_report(r["raw_text"]) for r in (a, b))
                item["same_raw_findings"] = _bag(lhs["findings"]) == _bag(rhs["findings"])
                item["same_filtered_findings"] = (_bag(x["filtered_report"]["findings"]) ==
                                                   _bag(y["filtered_report"]["findings"]))
        compared.append(item)
    return compared


def audit(*paths):
    roots = [Path(p) for p in paths]
    require(len(roots) == len(seed_transport.SEEDS), "Expected one full cohort per seed")
    parent = roots[0].parent
    prior, old, reference = seed_study.originals(parent)
    baseline = parent / seed_study.REFERENCE
    cohorts = []
    for root, seed in zip(roots, seed_transport.SEEDS, strict=True):
        bundle = cohort(root, prior, old, reference, seed, baseline)
        cohorts.append(bundle)
        old.update(row["session"] for row in bundle["raw"]["rows"] if row["session"])
        baseline = root
    require(len({b["raw"]["model_config_sha256"] for b in cohorts}) == len(cohorts),
            "Cohorts used identical configuration")
    return {"seeds": list(seed_transport.SEEDS), "temperature": seed_transport.TEMPERATURE,
            "cohorts": cohorts, "pairs": compare(*cohorts)}


if __name__ == "__main__":
    print(json.dumps(audit(*sys.argv[1:]), indent=2, ensure_ascii=False))
