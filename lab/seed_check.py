"""Read-only cross-check of the sealed results against the dedicated OpenClaw database."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from . import agent, seed_transport, study3_ledger, study_events
from .enforcement import require
from .experiment import digest
from .study import read, sha


def last_answer(db, sid):
    answers = []
    for row in db.execute("""SELECT seq, message_role, event_json, event_zstd, event_utf8_bytes
                             FROM transcript_events WHERE session_id=? AND message_role='assistant'
                             ORDER BY seq""", (sid,)):
        message = study_events._message(row, [])
        if message.get("stopReason") == "stop":
            answers.append("".join(p.get("text", "") for p in message["content"] if p["type"] == "text"))
    return answers[-1] if answers else None


def check_cohort(db, root, seed):
    plan = read(root / "plan.json")
    require(plan["seed"] == seed and digest(seed_transport.config(seed)) == plan["model_config_sha256"]
            and digest(seed_transport.BASE_CONFIG()) == plan["baseline_config_sha256"], "Unexpected lab config")
    ledger = study3_ledger.collect(root)
    require(ledger == read(study3_ledger.sidecar(root)), "Transcript ledger mismatch")
    answers, gaps = [], []
    for file in sorted(root.glob("*-agent.json")):
        meta = read(file)
        text = last_answer(db, meta["session"])
        require(text is not None and text == meta["final"], "CLI and final assistant text differ")
        checksum = sha256(text.encode()).hexdigest()
        name = file.name.removesuffix("-agent.json")
        require(checksum == read(root / (name + "-verification.json"))["raw_sha256"], "Response hash differs")
        answers.append({"session": meta["session"], "raw_sha256": checksum})
    for path in root.glob("*-no-session.json"):
        record = read(root / path.name.replace("-no-session.json", ".json"))
        limits = tuple(record[k]["wall_ns"] // 1_000_000 for k in ("start", "end"))
        for sql in ("SELECT count(*) FROM session_nodes WHERE session_started_at BETWEEN ? AND ?",
                    "SELECT count(*) FROM transcript_events WHERE created_at BETWEEN ? AND ?"):
            require(db.execute(sql, limits).fetchone() == (0,), "Database activity during empty launch")
        gaps.append(record["job"]["index"])
    return {"run": root.name, "seed": seed, "ledger_sha256": sha(study3_ledger.sidecar(root)),
            "config_sha256": plan["model_config_sha256"], "launch_gaps": sorted(gaps),
            "distinct_sessions": len(ledger["entries"]), "matched_answers": answers,
            "exec_rechecked": sum(e["exec_rechecked"] for e in ledger["entries"])}


def check(paths):
    require(Path.home() == agent.LAB / "home" and agent.LAB.name == "clawtrim-lab", "Use lab/isolated")
    db_path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        return [check_cohort(db, Path(p), seed) for p, seed in zip(paths, seed_transport.SEEDS, strict=True)]


if __name__ == "__main__":
    print(json.dumps(check(sys.argv[1:]), indent=2))
