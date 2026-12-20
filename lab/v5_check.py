"""Read-only V5 verification against the isolated OpenClaw database."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from . import agent, holdout, holdout_check, seed_transport, v5, v5_ledger, v5_review
from .enforcement import require
from .experiment import digest
from .study import read, sha


def check(root):
    require(Path.home() == agent.LAB / "home" and agent.LAB.name == "clawtrim-lab", "Use lab/isolated")
    holdout.frozen(root.parent)
    snapshot = root.parent.parent / "submit-local" / (v5.OUTPUT + "-original234.json")
    require(sha(snapshot) == v5.ORIGINALS, "Original snapshot changed")
    history = read(snapshot)
    plan = read(root / "plan.json")
    require(plan["seed"] == v5.SEED and digest(seed_transport.config(v5.SEED)) == plan["model_config_sha256"]
            and digest(v5_review.config(v5.SEED)) == plan["review_config_sha256"]
            and digest(agent.config()) == plan["baseline_config_sha256"], "Unexpected lab config")
    ledger = v5_ledger.collect(root)
    require(ledger == read(v5_ledger.sidecar(root)), "Transcript ledger mismatch")
    entries = ledger["entries"]
    db_path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        prior = holdout_check.originals(db, history)
        fresh = {r["session"] for r in entries}
        require(len(prior) == 234 and prior.isdisjoint(fresh) and len(entries) == len(fresh),
                "Historical or duplicate identifier found")
        require(all(holdout_check.transcript_hash(db, r["session"]) == r["transcript_sha256"] for r in entries),
                "New transcript mismatch")
        gaps = []
        for path in root.glob("*-no-session.json"):
            record = read(root / path.name.replace("-no-session.json", ".json"))
            limits = tuple(record[k]["wall_ns"] // 1_000_000 for k in ("start", "end"))
            for sql in ("SELECT count(*) FROM session_nodes WHERE session_started_at BETWEEN ? AND ?",
                        "SELECT count(*) FROM transcript_events WHERE created_at BETWEEN ? AND ?"):
                require(db.execute(sql, limits).fetchone() == (0,), "Database activity during empty launch")
            gaps.append(record["job"]["index"])
        for path in root.glob("*-review.json"):
            receipt = read(path)
            if receipt["triggered"] and receipt.get("key_sha256"):
                key = v5_review.session_key(receipt["session"])
                require(receipt["key_sha256"] == v5_review.text_hash(key), "Session key changed")
    return {"run": root.name, "seed": plan["seed"], "ledger_sha256": sha(v5_ledger.sidecar(root)),
            "distinct_sessions": len(fresh), "launch_gaps": sorted(gaps),
            "matched_answers": sum(e["first_sha256"] is not None for e in entries),
            "matched_reviews": sum(e["review_matched"] is True for e in entries),
            "exec_rechecked": sum(e["exec_rechecked"] for e in entries),
            "prior_transcripts_unchanged": len(prior), "prior_files_unchanged": len(history) - len(prior),
            "total_distinct_sessions": len(prior | fresh), "prior_snapshot_sha256": sha(snapshot),
            "freeze_sha256": holdout.FREEZE}


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1])), indent=2))
