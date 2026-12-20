"""Recheck only this study's OpenClaw exec transcripts, without exporting the agent database."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from . import agent
from .enforcement import require
from .experiment import digest
from .study import read
from .study_audit import audit, cross_check, extractable


def tool_events(db, session):
    """Read only the selected session. Keep tool arguments and results; discard assistant text."""
    calls, results, compressed = [], [], []
    for seq, role, text, frame, size in db.execute("""
        SELECT seq, message_role, event_json, event_zstd, event_utf8_bytes FROM transcript_events
        WHERE session_id=? AND message_role IN ('assistant','toolResult') ORDER BY seq""", (session,)):
        if text is None:
            require(frame and 0 < size < 1048576, "Invalid compressed event")
            text = subprocess.check_output(["zstd", "-dc"], input=frame, timeout=5)
            require(len(text) == size, "Transcript size mismatch")
            compressed.append({"seq": seq, "bytes": size, "role": role, "sha256": sha256(frame).hexdigest()})
        msg = json.loads(text)["message"]
        if role == "assistant":
            calls.extend(c for c in msg["content"] if c["type"] == "toolCall")
        else:
            results.append(msg)
    require(len(calls) == len(results) and 1 <= len(calls) <= 2, "Unmatched transcript")
    commands, data = [], {}
    for call, msg, mode in zip(calls, results, ("panels", "sources")):
        args = call["arguments"]
        require(call["name"] == msg["toolName"] == "exec" and call["id"] == msg["toolCallId"]
                and not args.get("env") and not args.get("elevated")
                and msg["details"]["status"] == "completed", "Unexpected tool result")
        commands.append({"id": call["id"], "command": args["command"], "host": args["host"],
                         "exit_code": msg["details"]["exitCode"]})
        data[mode] = json.loads(msg["content"][0]["text"])
    return commands, data, compressed


def extract(root, row, ip, db):
    record = read(root / row["file"])
    extra = {k: row[k] for k in ("index", "session", "command_count")}
    if not extractable(row, record):
        return {**extra, "unavailable": True}
    meta = read(root / (Path(row["file"]).stem + "-agent.json"))
    before = read(root / (row["scenario"] + "-before.json"))
    commands, observations, compressed = tool_events(db, row["session"])
    if not record["errors"]:
        extra["observation_sha256"] = digest([observations, commands])
    else:
        extra.update(commands=commands, observations=observations, zstd=compressed)
    cross_check(row, record, meta, ip, before, extra)
    return extra


def capture(root):
    summary = audit(root)
    ip = read(root / "plan.json")["ip"]
    require(agent.LAB.name == "clawtrim-lab" and agent.LAB / "home" == Path.home(),
            "Run inside lab/isolated")
    path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        rows = [extract(root, row, ip, db) for row in summary["rows"]]
    return {"run": root.name, "plan_sha256": summary["plan_sha256"], "rows": rows}


if __name__ == "__main__":
    print(json.dumps(capture(Path(sys.argv[1])), indent=2, ensure_ascii=False))
