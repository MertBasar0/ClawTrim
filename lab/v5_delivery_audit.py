"""Verify separately recorded delivery after a failed local check and no model request."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import sys

from . import agent, holdout_check, v5, v5_audit, v5_delivery, v5_ledger, v5_review
from .enforcement import HERE, require, validate
from .study import read, sha
from .study3_audit import metrics


def verify_db(root):
    """Original entries must match byte-for-byte up to their recorded sequence boundary."""
    require(agent.LAB.name == "clawtrim-lab" and agent.LAB / "home" == Path.home(), "Use lab/isolated")
    target = root.with_name(root.name + "-delivery")
    snapshot = Path("submit-local") / (v5.OUTPUT + "-original234.json")
    require(sha(snapshot) == v5.ORIGINALS, "Previous evidence snapshot changed")
    baseline = read(v5_ledger.sidecar(root))
    current = v5_ledger.collect(root)
    db_path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        old = holdout_check.originals(db, read(snapshot))
        sessions = {e["session"] for e in current["entries"]}
        require(len(old) == 234 and len(sessions) == 30 and old.isdisjoint(sessions), "Changed session set")
        require(not db.execute("SELECT 1 FROM session_nodes WHERE session_started_at >= ? LIMIT 1",
                               (read(target / "plan.json")["clock"]["wall_ns"]//1_000_000,)).fetchone(),
                "New session instead of a follow-up")
        matched = []
        for stem in read(target / "plan.json")["targets"]:
            report = read(target / (stem + "-review.json"))
            proof = read(target / (stem + "-empty.json"))
            entry = next(e for e in baseline["entries"] if e["session"] == report["session"])
            prior_rows = [r for r in v5_delivery.records(db, entry["session"]) if r[0] <= proof["last_seq"]]
            require(v5_delivery.empty_attempt(prior_rows, entry, read(root / (stem + "-review.json"))) == proof,
                    "Failed dispatch evidence mismatch")
            match = v5_delivery.confirm(db, proof, report)
            require(match == read(target / (stem + "-match.json"))
                    and v5_review.text_hash(v5_review.session_key(report["session"])) == report["key_sha256"],
                    "Different prompt, key or answer")
            entry.update(transcript_sha256=match["transcript_sha256"])
            matched.append(report["index"])
        require(current == baseline, "Unrelated transcript changes")
    return {"run": root.name, "prior_transcripts_unchanged": len(old), "distinct_sessions": len(sessions),
            "total_distinct_sessions": len(old | sessions), "matched_deliveries": matched,
            "new_sessions_during_delivery": 0, "original_transcript_prefixes_unchanged": True}


def audit(root):
    result = v5_audit.audit(root)
    target = root.with_name(root.name + "-delivery")
    plan, extra = read(root / "plan.json"), read(target / "plan.json")
    finish = read(target / "finish.json")
    ledger = read(v5_ledger.sidecar(root))
    files = sorted(target.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files) and
            "".join(f"{sha(p)}  {p.name}\n" for p in files if p.name != "SHA256SUMS")
            == (target / "SHA256SUMS").read_text(), "Delivery manifest mismatch")
    require(extra["run"] == root.name and extra["manifest_sha256"] == sha(root / "SHA256SUMS")
            and extra["ledger_sha256"] == sha(v5_ledger.sidecar(root))
            and extra["code"] == {k: sha(HERE / k) for k in ("v5_delivery.py", "v5_delivery.sh", "v5_check.py")}
            and finish["model_unchanged"] and finish["ip"] == plan["ip"]
            and finish["runtime"]["name"] == plan["sandbox"]["name"]
            and extra["clock"]["monotonic_ns"] > read(root / "finish.json")["clock"]["monotonic_ns"],
            "Unexpected delivery environment or chronology")
    validate(read(target / "empty-policy.json"), plan["sandbox"]["name"], plan["ip"], ())
    pending = [r["review_file"].removesuffix("-review.json") for r in result["review"]["rows"]
               if r["triggered"] and r["model_requests"] == 0]
    require(pending == extra["targets"] and pending, "Missing or additional review")
    result["initial_review"] = deepcopy(result["review"])
    result["initial_final"] = deepcopy(result["final"])
    previous = extra["clock"]["monotonic_ns"]
    for stem in pending:
        rejected = read(root / (stem + "-review.json"))
        idx = rejected["index"]
        raw, filtered = [result[s]["rows"][idx - 1] for s in ("raw", "verified")]
        original = next(e for e in ledger["entries"] if e["index"] == idx)
        proof = read(target / (stem + "-empty.json"))
        match = read(target / (stem + "-match.json"))
        record = read(root / (stem + ".json"))
        review = read(target / (stem + "-review.json"))
        require(not original["review_matched"] and rejected["requests"] == [] and rejected["request_attempts"] == 1
                and rejected["error"] == "CalledProcessError" and rejected["no_new_decisions"]
                and proof["tokens"] == 0 and proof["http"] == 400
                and proof["original_sha256"] == original["transcript_sha256"] and match["review_matched"]
                and all(review[k] == rejected[k] for k in ("session", "prompt", "index", "observations_sha256",
                                                           "first_sha256", "seed", "attempt", "config_hash"))
                and previous < review["start"]["monotonic_ns"]
                and v5_review.valid(review, plan, record), "Review ineligible or incomplete")
        previous = review["end"]["monotonic_ns"]
        second, final = v5_audit.grade_review(
            read(root / (raw["scenario"] + "-before.json")), record, read(root / (stem + "-verification.json")),
            raw, filtered, plan, review, read(target / (stem + "-final.json")), {**original, **match})
        second["delivery_run"] = final["delivery_run"] = target.name
        final["transcript_sha256"] = match["transcript_sha256"]
        result["review"]["rows"][idx-1] = second
        result["final"]["rows"][idx-1] = final
    require(finish["clock"]["monotonic_ns"] > previous, "Delivery window drift")
    result["review"]["counts"] = {k: sum(r["status"] == k for r in result["review"]["rows"])
                                   for k in ("PASS", "FAIL", "INCONCLUSIVE", "SKIPPED")}
    result["final"].update(metrics(result["final"]["rows"]))
    result["delivery"] = {"run": target.name, "targets": pending, "manifest_sha256": sha(target / "SHA256SUMS")}
    return result


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    print(json.dumps(verify_db(folder) if "--db" in sys.argv else audit(folder), indent=2, ensure_ascii=False))
