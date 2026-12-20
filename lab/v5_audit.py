"""Offline audit of the frozen first pass, single optional review and V5 result."""
import json
from pathlib import Path
import sys

from . import agent, fixture, study2_audit, v5, v5_review, v5_run
from . import holdout, holdout_cases, seed_transport, study3, study3_ledger
from .enforcement import HERE, require, validate
from .experiment import digest
from .seed_audit import check_transition, score_attempt
from .study import read, sha
from .study3_audit import bind_session, check_preflight, metrics
from .study4_audit import check_output


# Captured from the PLAN line emitted before dispatching slot 1.
RECORDED_RUN = "20261220T063108Z-v5-review-dd4826"
RECORDED_PLAN = "bae21312e90bb5bc02950d38b363b0eccf3a96630daa2d86720486dd39a08596"


def grade_review(before, record, first, raw, checked, plan, review, stored, entry):
    """Grade the second answer by itself, then separately grade the supported union."""
    data = record.get("exec", {}).get("result")
    trigger = v5_review.eligible(record, first, raw["sampling_verified"])
    require(review["triggered"] is trigger and review["index"] == raw["index"]
            and review["session"] == record.get("session") and review["attempt"] == record["attempt"]
            and review["observations_sha256"] == first["observations_sha256"]
            and review["seed"] == plan["seed"], "Unplanned review")
    if entry and record.get("session") and entry["first_sha256"]:
        require(entry["first_sha256"] == first["raw_sha256"], "First answer changed")
    second = {k: raw[k] for k in ("index", "scenario", "name", "arm", "session", "expected", "review_file")}
    reason = "control" if raw["arm"] == "control" else (
        "not_needed" if checked["status"] == "PASS" else "not_eligible")
    second.update(triggered=trigger, status="SKIPPED", reason=reason, raw_text=review["raw_text"],
                  comparison=None, model_requests=len(review["requests"]), duration_ms=review.get("duration_ms"))
    output = dict(checked, added=[], review_triggered=trigger)
    if not trigger:
        require(review["prompt"] is None and review["raw_text"] is None and not review["requests"]
                and (not entry or entry["review_matched"] is None)
                and stored == v5_review.final(first, data), "Unexpected second answer")
        return second, output
    require(review["prompt"] == v5_review.prompt(data) and entry is not None
            and review["start"]["monotonic_ns"] > record["end"]["monotonic_ns"]
            and review["end"]["monotonic_ns"] > review["start"]["monotonic_ns"],
            "Review did not use precisely the observed data in the planned window")
    trusted = v5_review.valid(review, plan, record)
    reply = review["raw_text"]
    require(stored == v5_review.final(first, data, reply, trusted=trusted), "Final output changed")
    if entry["review_matched"]:
        require(entry["review_prompt_sha256"] == v5_review.text_hash(review["prompt"])
                and entry["review_sha256"] == v5_review.text_hash(reply), "Second answer changed")
    if not trusted or not entry["review_matched"] or checked["status"] == "INCONCLUSIVE":
        second.update(status="INCONCLUSIVE", reason="incomplete_evidence")
        output.update(status="INCONCLUSIVE", reason="incomplete_evidence", comparison=None,
                      verification_state="unavailable", answer_exact=False, filtered_report=None,
                      evidence_error="İkinci değerlendirme kanıtı doğrulanamadı.", reported=None)
        return second, output
    if stored["review"]["state"] == "invalid":
        second.update(status="FAIL", reason="invalid_report")
    else:
        parsed = agent.parse_report(reply)
        standalone = fixture.verify(before["task"], before["state"], record["after"], parsed)
        second.update(status="PASS" if standalone["ok"] else "FAIL",
                      reason="exact" if standalone["ok"] else "wrong_diagnosis",
                      comparison=study2_audit.comparison(before, parsed["findings"]))
    result = stored["result"]
    report = result["report"]
    wanted = fixture.verify(before["task"], before["state"], record["after"], report)
    claims = checked["filtered_report"]["findings"]
    candidates = (stored["review"]["report"] or {}).get("findings", [])
    require(report["findings"] == claims + [item for item in candidates if item not in claims]
            and stored["added"] == [item for item in candidates if item not in claims]
            and (result["state"] == "verified") == wanted["ok"], "Unsupported final claim")
    output.update(status="PASS" if wanted["ok"] else "FAIL", reason="exact" if wanted["ok"] else "wrong_diagnosis",
                  verification_state=result["state"], rejected=result["rejected"], missing=result["missing"],
                  filtered_report=report, errors=wanted["errors"], answer_exact=wanted["ok"],
                  comparison=study2_audit.comparison(before, report["findings"]), reported=len(report["findings"]),
                  answer_digest=digest(report), added=stored["added"])
    return second, output


def audit(path):
    root = Path(path)
    prior, old, reference = v5.originals(root.parent)
    seed, baseline = holdout.SEED, root.parent / v5.REFERENCE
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
    code = v5.CODE if root.name == RECORDED_RUN else v5_run.CODE
    require(plan["freeze_sha256"] == holdout.FREEZE and lock["created"] < plan["started_at"]
            and plan["originals_sha256"] == v5.ORIGINALS and plan["slots"] == reference["slots"]
            and plan["fixtures"] == reference["fixtures"] == {k: sha(root / (k + "-before.json")) for k in cases}
            and (root.name != RECORDED_RUN or plan_hash == RECORDED_PLAN), "Holdout plan drift")
    require(plan["previous"] == baseline.name and baseline.parent == root.parent
            and plan["seed"] == seed and plan["seeds"] == [seed]
            and plan["temperature"] == seed_transport.TEMPERATURE
            and plan["clock"]["monotonic_ns"] > read(baseline / "finish.json")["clock"]["monotonic_ns"],
            "Seed, temperature, or launch order mismatch")
    require(plan["run"] == root.name and plan["criteria"] == v5.RULES and plan["ledgers"] == v5.LEDGERS
            and plan["prior"] == v5.MANIFESTS and plan["cases"] == cases
            and plan["clients"] == clients and plan["slots"] == slots
            and all(plan[k] == prior[k] for k in ("ip", "policies", "environment"))
            and plan["code"] == {p: sha(HERE / p) for p in code}, "Plan drift")
    require(plan["baseline_config_sha256"] == lock["baseline_config_sha256"]
            and plan["model_config_sha256"] == lock["model_config_sha256"]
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
            review_file = label + "-review.json"
            final_file = label + "-final.json"
            tracked.update([review_file, final_file])
            review = read(root / review_file)
            require(review["first_sha256"] == sha(verification), "First verification changed")
            for stage in (row, checked):
                stage.update(review_file=review_file, final_file=final_file)
            entry = next((e for e in entries if e["session"] == row["session"]), None)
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
        "run": plan["run"], "source_run": v5.REFERENCE, "seed": seed,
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
            "verified": {**common, "view": "verified", **metrics(filtered)},
            "review": {"run": root.name, "view": "review", "rows": reviews,
                       "triggered": sum(r["triggered"] for r in reviews),
                       "counts": {k: sum(r["status"] == k for r in reviews)
                                  for k in ("PASS", "FAIL", "INCONCLUSIVE", "SKIPPED")}},
            "final": {**common, "view": "final", **metrics(finals)}}


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2, ensure_ascii=False))
