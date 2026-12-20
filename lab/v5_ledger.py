"""Reconcile V5 sessions against the isolated, read-only OpenClaw event store.

The first turn owns the exec evidence. A review is an optional second user
message and one tool-free answer in the same session. Only hashes, identifiers
and counts leave the database.
"""
from contextlib import closing
from hashlib import sha256
import json
import sqlite3

from . import agent, study2_gap, study3, study_events
from .enforcement import require
from .study import read, sha
from .study3_ledger import identify, prompt_hash, sidecar


def _digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


def _answer(message):
    return "".join(p["text"] for p in message["content"] if p["type"] == "text")


def _inspect(db, session):
    started, = db.execute("SELECT session_started_at FROM session_nodes WHERE current_session_id=?",
                          (session,)).fetchone()
    rows = db.execute("""SELECT seq, message_role, event_json, event_zstd, event_utf8_bytes
                         FROM transcript_events WHERE session_id=? ORDER BY seq""", (session,))
    total = sha256()
    prompt, last = None, -1
    first, frames, calls, results, stops, review = [], [], [], [], [], []
    for row in rows:
        seq, role, text, frame, size = row
        require(type(seq) is int and seq > last and (text is None) != (frame is None),
                "Invalid transcript sequence or encoding")
        last = seq
        total.update(str(seq).encode() + b":" + (frame if frame is not None else text.encode()) + b"\n")
        if role not in ("user", "assistant", "toolResult"):
            continue
        if prompt is None:
            require(role == "user", "Missing initial prompt")
            prompt = prompt_hash(text, frame, size)
        elif review or role == "user":
            review.append(row)
        else:
            msg = study_events._message(row, frames)
            first.append((seq, role, msg))
            if role == "assistant":
                calls.extend(p["id"] for p in msg["content"] if p["type"] == "toolCall" and p["name"] == "exec")
                if msg.get("stopReason") == "stop":
                    stops.append((seq, _digest(_answer(msg))))
            elif msg["toolName"] == "exec":
                results.append(msg["toolCallId"])
    require(prompt is not None, "Missing initial prompt")
    entry = {"session": session, "start_ms": started, "prompt_sha256": prompt,
             "transcript_sha256": total.hexdigest(), "exec_calls": len(calls),
             "exec_results": len(set(calls) & set(results)), "compressed": len(frames),
             "first_sha256": None, "review_prompt_sha256": None, "review_sha256": None,
             "review_matched": None}
    return entry, (first, frames, stops, review)


def _review(entry, rows, review):
    """An uncorroborated review never supplies an answer or replaces the first turn."""
    require(type(review["triggered"]) is bool, "Invalid review flag")
    if not review["triggered"]:
        require(not rows, "Unplanned additional user prompt")
        return
    entry["review_matched"] = False
    if (not entry["first_sha256"] or review.get("session") != entry["session"]
            or not isinstance(review.get("prompt"), str) or not isinstance(review.get("raw_text"), str)
            or len(rows) != 2 or rows[1][1] != "assistant"):
        return
    try:
        prompt = prompt_hash(*rows[0][2:])
        answer = study_events._message(rows[1], [])
        if (prompt != _digest(review["prompt"]) or answer.get("stopReason") != "stop"
                or any(p["type"] == "toolCall" for p in answer["content"])):
            return
        text = _answer(answer)
        if text.strip() and text == review["raw_text"]:
            entry.update(review_matched=True, review_prompt_sha256=prompt, review_sha256=_digest(text))
    except (KeyError, ValueError, TypeError, RuntimeError):
        return


def _check_first_tools(first, frames, captured, method, expected):
    """Verify the first turn alone when a prohibited review tool prevents whole-session replay."""
    commands = captured["commands"] if method == "V1" else [captured["command"]]
    seqs = captured["seq"] if method == "V1" else [captured["seq"]]
    outputs = ([captured["result"][key] for key in ("panels", "sources")]
               if method == "V1" else [captured["result"]])
    require(frames == captured["compressed"] and len(commands) == len(seqs) == len(expected),
            "Transcript metadata mismatch")
    count, pending, seen = 0, {}, set()
    for seq, role, msg in first:
        if role == "assistant":
            for part in msg["content"]:
                if part["type"] != "toolCall":
                    continue
                key, args = part["id"], part["arguments"]
                require(count < len(expected) and part["name"] == "exec" and key and key not in seen
                        and args["host"] == "sandbox" and args["command"] == expected[count]
                        and not args.get("env") and not args.get("elevated")
                        and seq == seqs[count][0] and commands[count] == {
                            "host": "sandbox", "command": expected[count], "id": key, "exit_code": 0},
                        "Unexpected first-turn command")
                pending[key] = count
                seen.add(key)
                count += 1
        else:
            key = msg["toolCallId"]
            require(key in pending and msg["toolName"] == "exec" and not msg.get("isError")
                    and msg["details"]["status"] == "completed" and msg["details"]["exitCode"] == 0
                    and len(msg["content"]) == 1 and msg["content"][0]["type"] == "text",
                    "Unexpected first-turn result")
            index = pending.pop(key)
            require(seq == seqs[index][1] and json.loads(msg["content"][0]["text"]) == outputs[index],
                    "First-turn observation changed")
    require(not pending and count == len(expected), "Missing first-turn command")


def _bind(entry, evidence, root, stem, record, job, expected):
    first, frames, stops, review_rows = evidence
    require("index" not in entry, "Repeated session")
    entry.update(index=job["index"], exec_rechecked="exec" in record)
    if record.get("session"):
        meta = read(root / (stem + "-agent.json"))
        require(meta["session"] == entry["session"], "Agent output belongs to another session")
        if stops or meta.get("stop") == "stop":
            require(len(stops) == 1 and stops[0][0] == first[-1][0]
                    and stops[0][1] == _digest(meta["final"]), "First assistant answer mismatch")
            entry["first_sha256"] = stops[0][1]
    _review(entry, review_rows, read(root / (stem + "-review.json")))
    if entry["exec_rechecked"]:
        if review_rows and entry["review_matched"] is False:
            _check_first_tools(first, frames, record["exec"], job["method"], expected)
        else:
            actual = study3.read_turn(job["method"], entry["session"], expected)
            if review_rows:
                actual["compressed"] = [f for f in actual["compressed"] if f["seq"] < review_rows[0][0]]
            require(record["exec"] == actual, "Transcript no longer matches captured tool events")


def collect(root):
    plan, finish = read(root / "plan.json"), read(root / "finish.json")
    ids = study2_gap.actual_ids(root, finish["clock"]["wall_ns"] // 1_000_000)
    require(ids == finish["actual_ids"], "Different database session IDs")
    path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        inspected = [_inspect(db, sid) for sid in ids]
    entries = [entry for entry, _ in inspected]
    evidence = {e["session"]: data for e, data in inspected}
    for job in plan["slots"]:
        attempt = 2 if ("supplement" in plan or (root / (study3.label(job) + "-no-session.json")).exists()) else 1
        stem = study3.label(job, attempt)
        record = read(root / (stem + ".json"))
        query = read(root / (job["scenario"] + "-before.json"))["task"]["query"]
        prompt, _, expected = study3.spec(job["method"], plan["ip"], query)
        entry = identify(entries, record, prompt)
        if entry is not None:
            _bind(entry, evidence[entry["session"]], root, stem, record, job, expected)
    require(all("index" in e for e in entries), "Orphan session")
    return {"run": root.name, "manifest_sha256": sha(root / "SHA256SUMS"),
            "entries": sorted(entries, key=lambda e: e["index"])}
