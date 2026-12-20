"""Synthetic two-turn OpenClaw transcripts and disposable study files only."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from lab import agent, fixture, study3, v5_ledger
from test_paired_events import assistant, call, response


IP = "172.19.0.3"
SID = "synthetic-session"
FIRST = '{"findings":[]}'
QUESTION = "İkinci değerlendirme\nUse the observations exactly."
ANSWER = '{"findings":[{"dashboard_uid":"a","panel":"Ödeme","datasource_uid":"missing"}]}'


def digest(text):
    return sha256(text.encode()).hexdigest()


def user(content):
    return {"role": "user", "content": content}


def stop(text):
    return {**assistant({"type": "text", "text": text[:3]}, {"type": "text", "text": text[3:]}),
            "stopReason": "stop"}


def unpack(args, *, input, **kwargs):
    """Stub the zstd boundary so frame handling is exercised on hosts without the CLI."""
    assert args[0] == "zstd" and input[:4] == b"\x28\xb5\x2f\xfd"
    return input[4:]


class V5LedgerTests(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = parent / "offline-run"
        self.root.mkdir()
        lab = parent / "clawtrim-lab"
        self.enterContext(patch.object(agent, "LAB", lab))
        self.enterContext(patch.object(Path, "home", return_value=lab / "home"))
        self.enterContext(patch("subprocess.check_output", side_effect=unpack))
        path = lab / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
        path.parent.mkdir(parents=True)
        self.db = sqlite3.connect(path)
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE session_nodes (current_session_id, session_started_at)")
        self.db.execute("INSERT INTO session_nodes VALUES (?, 15)", (SID,))
        self.db.execute("""CREATE TABLE transcript_events
                         (session_id, seq, message_role, event_json, event_zstd, event_utf8_bytes, created_at)""")
        self.db.commit()
        (self.root / "SHA256SUMS").write_text("synthetic manifest\n")
        self.write("finish", {"actual_ids": [SID], "clock": {"wall_ns": 80_000_000}})

    def write(self, name, data):
        (self.root / (name + ".json")).write_text(json.dumps(data))

    def populate(self, messages, compressed=()):
        total = sha256()
        self.db.execute("DELETE FROM transcript_events")
        for seq, msg in enumerate(messages, 1):
            text = json.dumps({"message": msg}, ensure_ascii=False)
            raw = text.encode()
            frame = b"\x28\xb5\x2f\xfd" + raw if seq in compressed else None
            total.update(str(seq).encode() + b":" + (frame or raw) + b"\n")
            self.db.execute("INSERT INTO transcript_events VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (SID, seq, msg["role"], None if frame else text, frame, len(raw), 15 + seq))
        self.db.commit()
        return total.hexdigest()

    def prepare(self, *, slot=1, triggered=True, compressed=(), attempt=1):
        job = study3.schedule(list(fixture.SCENARIOS))[slot - 1]
        self.stem = study3.label(job, attempt)
        if attempt == 2:
            self.write(study3.label(job) + "-no-session", {"new_ids": []})
        self.write("plan", {"slots": [job], "ip": IP, "clock": {"wall_ns": 1_000_000}})
        self.write(job["scenario"] + "-before", {"task": {"query": "CT-test"}})
        self.prompt, _, commands = study3.spec(job["method"], IP, "CT-test")
        data = {"panels": json.loads(ANSWER)["findings"], "sources": ["live"]}
        self.first = [user(self.prompt)]
        for n, cmd in enumerate(commands):
            output = list(data.values())[n] if len(commands) == 2 else data
            self.first.extend([assistant(call(str(n), cmd)), response(str(n), output)])
        self.first.append(stop(FIRST))
        self.populate(self.first, compressed)
        self.record = {"session": SID, "start": {"wall_ns": 10_000_000}, "end": {"wall_ns": 30_000_000},
                       "errors": [], "exec": study3.read_turn(job["method"], SID, commands)}
        self.write(self.stem, self.record)
        self.write(self.stem + "-agent", {"session": SID, "final": FIRST, "stop": "stop"})
        self.review = {"triggered": triggered, "session": SID, "prompt": QUESTION if triggered else None,
                       "raw_text": ANSWER if triggered else None}
        self.write(self.stem + "-review", self.review)
        self.second = [user(QUESTION), stop(ANSWER)] if triggered else []
        return self.populate(self.first + self.second, compressed)

    def entry(self):
        ledger = v5_ledger.collect(self.root)
        self.assertEqual(ledger["run"], self.root.name)
        self.assertEqual(ledger["manifest_sha256"], digest("synthetic manifest\n"))
        entry, = ledger["entries"]
        self.assertEqual(entry["session"], SID)
        self.assertEqual(entry["prompt_sha256"], digest(self.prompt))
        self.assertNotIn("private", json.dumps(entry))
        self.assertNotIn(QUESTION, json.dumps(entry, ensure_ascii=False))
        self.assertNotIn("Ödeme", json.dumps(entry, ensure_ascii=False))
        return entry

    def test_review_hashes_include_all_bytes_but_compression_counts_only_first_turn(self):
        full = self.prepare(compressed=(1, 2, 3, 6, 7, 8))
        entry = self.entry()
        self.assertEqual(entry["transcript_sha256"], full)
        self.assertEqual(entry["first_sha256"], digest(FIRST))
        self.assertEqual(entry["review_prompt_sha256"], digest(QUESTION))
        self.assertEqual(entry["review_sha256"], digest(ANSWER))
        self.assertIs(entry["review_matched"], True)
        self.assertIs(entry["exec_rechecked"], True)
        self.assertEqual((entry["exec_calls"], entry["exec_results"], entry["compressed"]), (2, 2, 3))
        self.assertEqual(self.entry(), entry)

    def test_untriggered_first_turn_v1_and_v2_and_pre_session_relaunch(self):
        for slot, count, attempt in ((1, 2, 1), (3, 1, 2)):
            with self.subTest(slot=slot):
                self.prepare(slot=slot, triggered=False, attempt=attempt)
                entry = self.entry()
                self.assertEqual(entry["index"], slot)
                self.assertEqual((entry["exec_calls"], entry["exec_results"]), (count, count))
                self.assertEqual(entry["first_sha256"], digest(FIRST))
                for key in ("review_matched", "review_prompt_sha256", "review_sha256"):
                    self.assertIsNone(entry[key])

    def test_incomplete_or_invalid_second_turn_never_supplies_verified_answer(self):
        self.prepare()
        prompt, answer = self.second
        for tail in ([], [prompt], [prompt, {**answer, "stopReason": "error"}],
                     [user(QUESTION + " "), answer], [prompt, stop(ANSWER + "\n")],
                     [prompt, answer, answer], [prompt, answer, prompt, answer],
                     [prompt, assistant(call("extra", "other")), response("extra", {}), answer],
                     [prompt, {**assistant(call("extra", "other")), "stopReason": "stop"}]):
            with self.subTest(count=len(tail)):
                total = self.populate(self.first + tail)
                entry = self.entry()
                self.assertEqual(entry["transcript_sha256"], total)
                self.assertEqual(entry["first_sha256"], digest(FIRST))
                self.assertEqual(entry["exec_calls"], 2)
                self.assertIs(entry["review_matched"], False)
                self.assertIsNone(entry["review_prompt_sha256"])
                self.assertIsNone(entry["review_sha256"])

    def test_mismatched_review_cli_or_missing_reply_not_credited(self):
        self.prepare()
        for bad in ({"session": "other"}, {"raw_text": None, "error": "timeout"}, {"prompt": None}):
            self.write(self.stem + "-review", {**self.review, **bad})
            entry = self.entry()
            self.assertIs(entry["review_matched"], False)
            self.assertIsNone(entry["review_sha256"])

    def test_first_answer_and_hidden_review_must_match_export(self):
        self.prepare(triggered=False)
        for events in (self.first[:-1], self.first[:-1] + [stop(ANSWER)], self.first + [stop(FIRST)],
                       self.first + [user(QUESTION), stop(ANSWER)]):
            self.populate(events)
            with self.assertRaises(RuntimeError):
                self.entry()

    def test_first_exec_is_rechecked_even_if_review_is_incomplete(self):
        self.prepare()
        self.record["exec"]["result"]["sources"] = ["tampered"]
        self.write(self.stem, self.record)
        for tail in (self.second, self.second[:1]):
            self.populate(self.first + tail)
            with self.assertRaises(RuntimeError):
                self.entry()

    def test_cli_failure_keeps_partial_session_without_claiming_a_match(self):
        self.prepare(triggered=False)
        self.record.pop("session")
        self.record.pop("exec")
        self.record["errors"] = [["agent", "CalledProcessError"]]
        self.write(self.stem, self.record)
        self.write(self.stem + "-review", {**self.review, "session": None})
        (self.root / (self.stem + "-agent.json")).unlink()
        self.populate(self.first[:4])
        entry = self.entry()
        self.assertEqual((entry["exec_calls"], entry["exec_results"]), (2, 1))
        self.assertIs(entry["exec_rechecked"], False)
        self.assertIsNone(entry["first_sha256"])
        self.assertIsNone(entry["review_matched"])
        self.populate([user("different prompt")])
        with self.assertRaisesRegex(RuntimeError, "Orphan"):
            self.entry()
