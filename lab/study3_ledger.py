"""Bind all real session IDs to the sealed V3 run, including interrupted CLI turns.

Only identifiers, digests and counts leave the isolated database. No recovered
session is allowed to acquire a grade from partial observations.
"""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from . import agent, study2_gap, study3, study_events
from .enforcement import require
from .study import read, sha


def sidecar(root):
    return root.with_name(root.name + "-sessions.json")


def prompt_hash(text, frame, size):
    require((text is None) != (frame is None), "Ambiguous prompt encoding")
    if text is None:
        require(0 < size <= study_events.MAX_BYTES and 0 < len(frame) <= study_events.MAX_BYTES
                and frame.startswith(b"\x28\xb5\x2f\xfd"), "Invalid compressed prompt")
        raw = subprocess.check_output(["zstd", "-dc", "-M8MB"], input=frame,
                                      stderr=subprocess.DEVNULL, timeout=5)
    else:
        raw = text.encode()
    require(0 < len(raw) <= study_events.MAX_BYTES and size in (None, len(raw)), "Bad prompt length")
    value = json.loads(raw)["message"]
    require(value["role"] == "user" and isinstance(value["content"], str), "Unknown prompt format")
    return sha256(value["content"].encode()).hexdigest()


def inspect_session(db, session):
    started, = db.execute("SELECT session_started_at FROM session_nodes WHERE current_session_id=?",
                          (session,)).fetchone()
    events = db.execute("""SELECT seq, message_role, event_json, event_zstd, event_utf8_bytes
                           FROM transcript_events WHERE session_id=? ORDER BY seq""", (session,))
    prompts, calls, results, frames = [], [], [], []
    total = sha256()
    for row in events:
        seq, role, text, frame, size = row
        total.update(str(seq).encode() + b":" + (frame or text.encode()) + b"\n")
        if role == "user":
            prompts.append(prompt_hash(text, frame, size))
        if role in ("assistant", "toolResult"):
            msg = study_events._message(row, frames)
            if role == "assistant":
                calls.extend(p["id"] for p in msg["content"] if p["type"] == "toolCall" and p["name"] == "exec")
            elif msg["toolName"] == "exec":
                results.append(msg["toolCallId"])
    require(len(prompts) == 1, "Missing or multiple user prompts")
    return {"session": session, "start_ms": started, "prompt_sha256": prompts[0],
            "transcript_sha256": total.hexdigest(), "exec_calls": len(calls),
            "exec_results": len(set(calls) & set(results)), "compressed": len(frames)}


def identify(entries, record, prompt):
    """A timestamp alone cannot identify an interrupted run."""
    first = record["start"]["wall_ns"] // 1_000_000
    last = record["end"]["wall_ns"] // 1_000_000
    key = sha256(prompt.encode()).hexdigest()
    matches = [e for e in entries if first <= e["start_ms"] <= last and e["prompt_sha256"] == key]
    if record.get("session"):
        require(len(matches) == 1 and matches[0]["session"] == record["session"], "CLI/ledger mismatch")
    else:
        require(len(matches) <= 1 and any(stage == "agent" for stage, _ in record["errors"]),
                "Ambiguous or unexplained session")
    return matches[0] if matches else None


def collect(root):
    plan, finish = read(root / "plan.json"), read(root / "finish.json")
    ids = study2_gap.actual_ids(root, finish["clock"]["wall_ns"] // 1_000_000)
    require(ids == finish["actual_ids"], "Different database session IDs")
    path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        entries = [inspect_session(db, sid) for sid in ids]
    for job in plan["slots"]:
        attempt = 2 if ("supplement" in plan or (root / (study3.label(job) + "-no-session.json")).exists()) else 1
        record = read(root / (study3.label(job, attempt) + ".json"))
        query = read(root / (job["scenario"] + "-before.json"))["task"]["query"]
        prompt, _, expected = study3.spec(job["method"], plan["ip"], query)
        entry = identify(entries, record, prompt)
        if entry is None:
            continue
        require("index" not in entry, "Repeated session")
        entry["index"] = job["index"]
        entry["exec_rechecked"] = "exec" in record
        if entry["exec_rechecked"]:
            require(record["exec"] == study3.read_turn(job["method"], entry["session"], expected),
                    "Transcript no longer matches captured tool events")
    require(all("index" in e for e in entries), "Orphan session")
    return {"run": root.name, "manifest_sha256": sha(root / "SHA256SUMS"),
            "entries": sorted(entries, key=lambda e: e["index"])}


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    ledger = collect(folder)
    dest = sidecar(folder)
    if dest.exists():
        require(read(dest) == ledger, "Ledger mismatch")
    else:
        with dest.open("x") as stream:
            json.dump(ledger, stream, indent=2)
            stream.write("\n")
    print(len(ledger["entries"]), dest, sha(dest))
