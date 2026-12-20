"""Complete an undelivered review only after a local HTTP 400 with zero forwarded requests."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch

from . import agent, seed_transport, study_clock, study_events, v5, v5_check, v5_ledger, v5_review
from .enforcement import HERE, Sandbox, require
from .experiment import digest, save
from .study import read, sha


class ReviewRequest(v5_review.SingleRequest):
    """OpenClaw may append its tooling update after the real user message."""
    def __call__(self, body, seed):
        with self.lock:
            self.count += 1
            payload = json.loads(body)
            matches = [i for i, msg in enumerate(payload["messages"])
                       if msg["role"] == "user" and self.message in msg["content"]]
            require(self.count == 1 and payload.get("tools") in (None, []) and matches,
                    "Review requires one tool-free request containing the original message")
            suffix = payload["messages"][matches[-1]+1:]
            require(all("System prompt update." in msg["content"] for msg in suffix),
                    "Unrecognized messages after review prompt")
            wire, event = self.forward(body, seed)
            event.update(no_tools=True, prompt_sha256=v5_review.text_hash(self.message),
                         system_updates=len(suffix))
            return wire, event


def records(db, sid):
    return db.execute("""SELECT seq,message_role,event_json,event_zstd,event_utf8_bytes
                         FROM transcript_events WHERE session_id=? ORDER BY seq""", (sid,)).fetchall()


def fingerprint(rows):
    total = sha256()
    for seq, _, text, frame, _ in rows:
        total.update(str(seq).encode() + b":" + (frame or text.encode()) + b"\n")
    return total.hexdigest()


def empty_attempt(rows, entry, review):
    require(entry["review_matched"] is False and review["triggered"] is True
            and review["session"] == entry["session"] and review["requests"] == []
            and review["raw_text"] is None and review["request_attempts"] == 1
            and review["error"] == "CalledProcessError" and review["no_new_decisions"]
            and review["config_restored"] and review["same_runtime"], "A model invocation must never be repeated")
    require(fingerprint(rows) == entry["transcript_sha256"], "Session changed since collection")
    user = [row for row in rows if row[1] == "user"]
    require(len(user) == 2 and v5_ledger.prompt_hash(*user[-1][2:]) == v5_review.text_hash(review["prompt"]),
            "Unexpected failed prompt")
    rest = [r for r in rows if r[0] > user[-1][0] and r[1]]
    require(len(rest) == 1 and rest[0][1] == "assistant", "Unexpected review activity")
    error = study_events._message(rest[0], [])
    require(error["stopReason"] == "error" and error["errorMessage"].startswith("400 ")
            and error["usage"]["totalTokens"] == 0 and not error["content"], "Nonempty initial review")
    return {"last_seq": rows[-1][0], "http": 400, "tokens": 0, "original_sha256": entry["transcript_sha256"]}


def confirm(db, proof, review):
    all_rows = records(db, review["session"])
    require(fingerprint([r for r in all_rows if r[0] <= proof["last_seq"]]) == proof["original_sha256"],
            "Earlier transcript bytes changed")
    appended = [r for r in all_rows if r[0] > proof["last_seq"] and r[1]]
    require(len(appended) == 2 and appended[0][1] == "user" and appended[1][1] == "assistant",
            "Unexpected extra turn or tools")
    msg = study_events._message(appended[-1], [])
    prompt_hash = v5_ledger.prompt_hash(*appended[0][2:])
    text = "".join(p["text"] for p in msg["content"] if p["type"] == "text")
    require(prompt_hash == v5_review.text_hash(review["prompt"]) and text and text == review["raw_text"]
            and msg["stopReason"] == "stop" and not any(p["type"] == "toolCall" for p in msg["content"]),
            "Review transcript mismatch")
    return {"review_prompt_sha256": prompt_hash, "review_sha256": v5_review.text_hash(text),
            "review_matched": True, "transcript_sha256": fingerprint(all_rows)}


def deliver(db, box, root, target, plan, stem, entry, events):
    record, failed = read(root / (stem + ".json")), read(root / (stem + "-review.json"))
    first = read(root / (stem + "-verification.json"))
    sid = entry["session"]
    observations = record["exec"]["result"]
    require(sid == record["session"] and first["state"] == "incomplete" and record["job"]["arm"] != "control"
            and failed["prompt"] == v5_review.prompt(observations), "Review not eligible")
    proof = empty_attempt(records(db, sid), entry, failed)
    save(target / (stem + "-empty.json"), proof)
    review = {k: failed[k] for k in ("session", "index", "attempt", "seed", "prompt", "first_sha256",
                                      "triggered", "observations_sha256", "config_hash")}
    guard = ReviewRequest(review["prompt"])
    cfg = agent.LAB / "agent.json"
    require(digest(read(cfg)) == review["config_hash"] == plan["review_config_sha256"],
            "Review configuration changed")
    before, logs, index = box.effective(), set(box.logs()), len(events)
    require(before == read(target / "empty-policy.json"), "Unexpected permission")
    review["start"] = study_clock.capture()
    print("DELIVER", stem, "same session, no previous inference", flush=True)
    try:
        with patch.object(seed_transport, "sampling", guard):
            review.update(v5_review.invoke(sid, review["prompt"], cfg))
    finally:
        review.update(end=study_clock.capture(), requests=events[index:], request_attempts=guard.count,
                      no_new_decisions=not (set(box.logs()) - logs), config_restored=False,
                      same_runtime=box.identity() == box.initial and box.effective() == before)
        save(target / (stem + "-review.json"), review)
    matched = confirm(db, proof, review)
    save(target / (stem + "-match.json"), matched)
    outcome = v5_review.final(first, observations, review["raw_text"])
    save(target / (stem + "-final.json"), outcome)
    print("DELIVERED", stem, len(review["requests"]), outcome["result"]["state"], len(outcome["added"]))


def main(root):
    base = v5_check.check(root)
    require(base["distinct_sessions"] == 30 and base["total_distinct_sessions"] == 264, "Unexpected cohort")
    target = root.with_name(root.name + "-delivery")
    plan = read(root / "plan.json")
    targets = []
    for file in sorted(root.glob("*-review.json")):
        prior = read(file)
        if prior["triggered"] and not prior["requests"]:
            targets.append(file.name.removesuffix("-review.json"))
    require(targets and agent.model_info() == plan["environment"]["model"], "No pending reviews or model drift")
    target.mkdir()
    save(target / "plan.json", {"run": root.name, "ledger_sha256": base["ledger_sha256"],
         "manifest_sha256": sha(root / "SHA256SUMS"), "targets": targets, "clock": study_clock.capture(),
         "code": {name: sha(HERE / name) for name in ("v5_delivery.py", "v5_delivery.sh", "v5_check.py")},
         "rule": "Only a recorded HTTP 400 before any inference. Reuse session and identical observations, "
                 "no MCP grants, no tools, at most one forwarded inference. Preserve original outcome."})
    entries = {e["index"]: e for e in read(v5_ledger.sidecar(root))["entries"]}
    box = Sandbox()
    save(target / "empty-policy.json", box.apply(()))
    db_path = agent.LAB / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    cfg = agent.LAB / "agent.json"
    original = cfg.read_bytes()
    try:
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db, \
                seed_transport.observe(v5.SEED) as events:
            save(cfg, v5_review.config(v5.SEED))
            for stem in targets:
                job = read(root / (stem + ".json"))["job"]
                deliver(db, box, root, target, plan, stem, entries[job["index"]], events)
    finally:
        cfg.write_bytes(original)
    for stem in targets:
        path = target / (stem + "-review.json")
        report = read(path)
        report["config_restored"] = cfg.read_bytes() == original
        save(path, report)
        require(v5_review.valid(report, plan, read(root / (stem + ".json"))), "Incomplete delivery")
    save(target / "finish.json", {"clock": study_clock.capture(), "model_unchanged": agent.model_info() ==
                                  plan["environment"]["model"], "runtime": box.initial, "ip": box.ip})
    (target / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(target.iterdir())))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
