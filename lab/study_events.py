"""Read one paired exec and its JSON result from the isolated OpenClaw transcript."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess

from . import agent
from .enforcement import require


MAX_BYTES = 1 << 20


def _message(row, compressed):
    seq, role, text, frame, size = row
    require(type(seq) is int and seq >= 0, "Invalid transcript sequence")
    require((text is None) != (frame is None), "Missing or ambiguous transcript encoding")
    if frame is not None:
        require(type(size) is int and 0 < size <= MAX_BYTES and isinstance(frame, bytes)
                and 0 < len(frame) <= MAX_BYTES and frame.startswith(b"\x28\xb5\x2f\xfd"),
                "Invalid compressed transcript event")
        try:
            raw = subprocess.check_output(["zstd", "-dc", "-M8MB"], input=frame,
                                          stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("Could not decode compressed transcript event") from None
        compressed.append({"seq": seq, "role": role, "bytes": size, "sha256": sha256(frame).hexdigest()})
    else:
        require(isinstance(text, str), "Invalid plain transcript event")
        raw = text.encode("utf-8")
    require(0 < len(raw) <= MAX_BYTES and (size is None or len(raw) == size),
            "Transcript size mismatch")
    msg = json.loads(raw.decode("utf-8"))["message"]
    require(msg.get("role", role) == role and isinstance(msg["content"], list),
            "Invalid transcript message")
    return msg


def read_turn(session, expected_command):
    """Only export the exact command, tool output and frame metadata for this session."""
    require(agent.LAB.name == "clawtrim-lab" and agent.LAB / "home" == Path.home(),
            "Run inside lab/isolated")
    require(isinstance(session, str) and session and isinstance(expected_command, str)
            and expected_command, "Missing session or command")
    path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    compressed, seq = [], []
    command = result = None
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        for row in db.execute("""
            SELECT seq, message_role, event_json, event_zstd, event_utf8_bytes
            FROM transcript_events WHERE session_id=? AND message_role IN ('assistant','toolResult')
            ORDER BY seq""", (session,)):
            msg = _message(row, compressed)
            if row[1] == "assistant":
                for part in msg["content"]:
                    if part["type"] != "toolCall":
                        continue
                    args = part["arguments"]
                    require(command is None and part["name"] == "exec"
                            and isinstance(part["id"], str) and part["id"].strip()
                            and args["command"] == expected_command and args["host"] == "sandbox"
                            and not args.get("env") and not args.get("elevated"),
                            "Unexpected or duplicate sandbox command")
                    command = {"id": part["id"], "command": expected_command, "host": "sandbox"}
                    seq.append(row[0])
            else:
                require(command and result is None and row[0] > seq[0]
                        and msg["toolName"] == "exec" and msg["toolCallId"] == command["id"]
                        and not msg.get("isError") and msg["details"]["status"] == "completed"
                        and type(msg["details"]["exitCode"]) is int and msg["details"]["exitCode"] == 0,
                        "Missing, unmatched or failed exec")
                require(len(msg["content"]) == 1 and msg["content"][0]["type"] == "text",
                        "Expected one exec output")
                result = json.loads(msg["content"][0]["text"])
                require(isinstance(result, dict), "Expected JSON object from exec")
                command["exit_code"] = msg["details"]["exitCode"]
                seq.append(row[0])
    require(len(seq) == 2, "Incomplete exec transcript")
    return {"command": command, "result": result, "compressed": compressed, "seq": seq}
