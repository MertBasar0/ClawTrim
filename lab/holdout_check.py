"""Read-only post-run verification against the isolated database and historical files."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from . import agent, holdout, seed_check, study3_ledger
from .enforcement import require
from .study import read, sha


def transcript_hash(db, session):
    digest = sha256()
    count = 0
    for seq, plain, blob in db.execute(
            "SELECT seq, event_json, event_zstd FROM transcript_events WHERE session_id=? ORDER BY seq",
            (session,)):
        digest.update(str(seq).encode() + b":" + (blob or plain.encode()) + b"\n")
        count += 1
    require(count > 0, "Missing transcript")
    return digest.hexdigest()


def originals(db, snapshot):
    sessions = set()
    for item, wanted in snapshot.items():
        if item.startswith("session:"):
            session = item.removeprefix("session:")
            sessions.add(session)
            require(transcript_hash(db, session) == wanted, "Prior transcript changed")
        else:
            file = Path(item)
            require(file.parts[0] in ("evidence", "submit-local") and ".." not in file.parts
                    and file.is_file() and not file.is_symlink() and sha(file) == wanted,
                    "Prior file changed")
    return sessions


def check(root):
    require(Path.home() == agent.LAB / "home" and agent.LAB.name == "clawtrim-lab", "Use lab/isolated")
    baseline = holdout.frozen(root.parent)
    snapshot = root.parent.parent / "submit-local" / (holdout.OUTPUT + "-original204.json")
    require(sha(snapshot) == baseline["originals_sha256"], "Original snapshot changed")
    history = read(snapshot)
    db_path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        prior = originals(db, history)
        cohort = seed_check.check_cohort(db, root, holdout.SEED)
        entries = read(study3_ledger.sidecar(root))["entries"]
        fresh = {r["session"] for r in entries}
        require(len(prior) == 204 and prior.isdisjoint(fresh) and len(entries) == len(fresh),
                "Historical or duplicate identifier found")
        require(all(transcript_hash(db, r["session"]) == r["transcript_sha256"] for r in entries),
                "New transcript mismatch")
    return {**cohort, "prior_transcripts_unchanged": len(prior),
            "prior_files_unchanged": len(history) - len(prior),
            "total_distinct_sessions": len(prior | fresh),
            "prior_snapshot_sha256": sha(snapshot), "freeze_sha256": holdout.FREEZE}


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1])), indent=2))
