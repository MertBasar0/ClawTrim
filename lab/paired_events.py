"""Normalize one or two sandbox exec calls from a single isolated OpenClaw turn."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from . import agent
from .enforcement import require
from .study_events import _message


def read_turn(session, expected_commands):
    """Preserve call order even when batched exec results arrive in reverse order."""
    require(agent.LAB.name == "clawtrim-lab" and agent.LAB / "home" == Path.home(),
            "Run inside lab/isolated")
    require(isinstance(session, str) and session and isinstance(expected_commands, list)
            and len(expected_commands) in (1, 2)
            and all(isinstance(c, str) and c.strip() for c in expected_commands)
            and len(set(expected_commands)) == len(expected_commands), "Invalid session or commands")
    path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    commands, compressed, seq = [], [], []
    pending, seen = {}, set()
    outputs = [None] * len(expected_commands)
    previous = -1
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        for row in db.execute("""
            SELECT seq, message_role, event_json, event_zstd, event_utf8_bytes
            FROM transcript_events WHERE session_id=? AND message_role IN ('assistant','toolResult')
            ORDER BY seq""", (session,)):
            msg = _message(row, compressed)
            require(row[0] > previous, "Repeated transcript sequence")
            previous = row[0]
            if row[1] == "assistant":
                for part in msg["content"]:
                    if part["type"] != "toolCall":
                        continue
                    index = len(commands)
                    args, call_id = part["arguments"], part["id"]
                    require(index < len(expected_commands) and part["name"] == "exec"
                            and isinstance(call_id, str) and call_id.strip() and call_id not in seen
                            and args["command"] == expected_commands[index] and args["host"] == "sandbox"
                            and not args.get("env") and not args.get("elevated"),
                            "Unexpected or duplicate sandbox command")
                    seen.add(call_id)
                    pending[call_id] = index
                    commands.append({"id": call_id, "command": args["command"], "host": "sandbox"})
                    seq.append([row[0]])
            else:
                call_id, details = msg["toolCallId"], msg["details"]
                require(isinstance(call_id, str) and call_id in pending and msg["toolName"] == "exec"
                        and not msg.get("isError") and details["status"] == "completed"
                        and type(details["exitCode"]) is int and details["exitCode"] == 0,
                        "Missing, unmatched or failed exec")
                require(len(msg["content"]) == 1 and msg["content"][0]["type"] == "text",
                        "Expected one exec output")
                index = pending.pop(call_id)
                outputs[index] = json.loads(msg["content"][0]["text"])
                commands[index]["exit_code"] = details["exitCode"]
                seq[index].append(row[0])
    require(not pending and len(commands) == len(expected_commands), "Incomplete exec transcript")
    result = outputs[0] if len(outputs) == 1 else {"panels": outputs[0], "sources": outputs[1]}
    require(isinstance(result, dict) and set(result) == {"panels", "sources"}
            and all(isinstance(value, list) for value in result.values()), "Invalid paired observations")
    return {"commands": commands, "result": result, "compressed": compressed, "seq": seq}
