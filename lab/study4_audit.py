"""Reproduce each sealed V4 decision and grade the two views of the same trial separately."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import agent, fixture, study2_audit, study3, study3_ledger, study4
from .enforcement import HERE, require, validate
from .experiment import digest
from .study import read, sha
from .study3_audit import bind_session, check_preflight, metrics, score


def _bag(items):
    return Counter(tuple(row[f] for f in fixture.FIELDS) for row in items)


def check_output(before, record, meta, ip, path):
    """Recompute using the same inputs. Never derive the released answer from the fixture."""
    out = study4.verification(record, meta, ip, before["task"]["query"])
    serialized = (json.dumps(out, indent=2, ensure_ascii=False) + "\n").encode()
    require(path.read_bytes() == serialized, "Verification evidence altered")
    return out


def grades(before, record, meta, ip, out):
    """Apply the independent evidence gates to both columns. Declining to answer earns no credit."""
    try:
        raw = score(before, record, meta, ip)
    except RecursionError:
        raw = score(before, record, {**meta, "final": ""}, ip)
    state = out["state"] if raw["status"] != "INCONCLUSIVE" else "unavailable"
    usable = state in ("verified", "incomplete")
    raw.update(verification_file=Path(raw["file"]).stem + "-verification.json",
               verification_state=state, rejected=out["rejected"] if usable else [],
               missing=out["missing"] if usable else [], raw_sha256=out["raw_sha256"],
               observations_sha256=out["observations_sha256"])
    if state == "unavailable":
        raw.update(status="INCONCLUSIVE", reason=raw["reason"] if raw["reason"] == "runtime_error"
                   else "incomplete_evidence", evidence_error=raw["evidence_error"] or "Incomplete observations")
    elif state == "invalid":
        raw.update(status="FAIL", reason="invalid_report", comparison=None,
                   answer_exact=False, errors=["Invalid finding report"])
    if not usable:
        require(state in ("unavailable", "invalid", "control"), "Unknown verification state")
        return {**raw, "raw_text": meta.get("final")}, {**raw, "filtered_report": None}

    require(raw["arm"] != "control" and raw["comparison"] is not None, "Unexpected filter input")
    claims = agent.parse_report(meta["final"])["findings"]
    report = out["report"]
    kept = report["findings"]
    result = fixture.verify(before["task"], before["state"], record["after"], report)
    require(_bag(claims) == _bag(kept) + _bag(item["finding"] for item in out["rejected"]),
            "Unaccounted finding added or removed")
    require(_bag(kept) + _bag(out["missing"]) == _bag(result["expected"]["findings"])
            and (state == "verified") == result["ok"], "Verifier and reference disagree")
    verified = {**raw, "status": "PASS" if result["ok"] else "FAIL",
                "reason": "exact" if result["ok"] else "wrong_diagnosis", "errors": result["errors"],
                "answer_digest": digest(report), "filtered_report": report, "answer_exact": result["ok"],
                "comparison": study2_audit.comparison(before, kept), "reported": len(kept)}
    return {**raw, "raw_text": meta.get("final")}, verified


def audit(path):
    root = Path(path)
    files = sorted(root.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Unexpected non-file")
    manifest = "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
    require(manifest == (root / "SHA256SUMS").read_text(), "Manifest mismatch")
    prior, old, cases, clients = study4.originals(root.parent)
    plan = read(root / "plan.json")
    plan_hash = sha(root / "plan.json")
    evidence = study3_ledger.sidecar(root)
    ledger = read(evidence)
    entries = ledger["entries"]
    require(evidence.is_file() and not evidence.is_symlink()
            and ledger["run"] == root.name and ledger["manifest_sha256"] == sha(root / "SHA256SUMS")
            and len(entries) == len({e["session"] for e in entries}), "Ledger mismatch")
    slots = study3.schedule(cases)
    baseline = root.parent / study4.EXTRA
    require(plan["run"] == root.name and plan["criteria"] == study4.RULES and plan["ledgers"] == study4.LEDGERS
            and plan["prior"] == study4.MANIFESTS and plan["cases"] == cases
            and plan["clients"] == clients and plan["slots"] == slots
            and all(plan[k] == prior[k] for k in ("ip", "policies", "environment"))
            and plan["code"] == {p: sha(HERE / p) for p in study4.CODE}, "Plan drift")
    previous = read(root.parent / study4.EXTRA / "plan.json")
    require(plan["model_config_sha256"] == previous["model_config_sha256"]
            and plan["sandbox"]["name"] == previous["sandbox"]["name"], "Lab settings drift")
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
    version = read(baseline / "cleanup-effective.json")["version"]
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
            require(version < r["barrier"]["version"] < policy["version"]
                    and policy["hash"] == plan["policies"][job["removed"] or job["arm"]], "Policy not freshly activated")
            version = policy["version"]
            verification = root / (label + "-verification.json")
            tracked.add(verification.name)
            marker = label + "-no-session.json"
            if (root / marker).is_file():
                tracked.add(marker)
                proof = read(root / marker)
                require(not (root / (label + "-agent.json")).exists()
                        and proof["prior_ids"] == sorted(seen) and study3.can_relaunch(r, proof["new_ids"])
                        and not any(r["start"]["wall_ns"] // 1_000_000 <= e["start_ms"]
                                    <= r["end"]["wall_ns"] // 1_000_000 for e in entries),
                        "Retry of live session")
                out = check_output(data, r, {}, ip, verification)
                failed_starts.append(grades(data, r, {}, ip, out)[0])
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
            row, checked = grades(data, r, meta, ip, out)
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
        "run": plan["run"], "source_run": study4.EXTRA, "model": plan["environment"]["model"]["name"],
        "started_at": plan["started_at"], "ended_at": finish["ended_at"], "plan_sha256": plan_hash,
        "elapsed_ns": finish["clock"]["monotonic_ns"] - plan["clock"]["monotonic_ns"],
        "launches": finish["launches"], "pre_session_failures": failed_starts,
        "ledger_sha256": sha(evidence), "agent_outputs": len(exported),
        "ledger_only": sorted(seen - exported),
        "verified_sessions": len(seen), "manifest_sha256": ledger["manifest_sha256"],
    }
    return {"run": root.name, "raw": {**common, "view": "raw", **metrics(rows)},
            "verified": {**common, "view": "verified", **metrics(filtered)}}


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2, ensure_ascii=False))
