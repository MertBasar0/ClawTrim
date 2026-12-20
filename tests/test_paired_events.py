"""Offline paired transcript tests using a temporary synthetic OpenClaw database."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lab import agent, paired_events


V1 = [f"python3 -I /sandbox/ct.py 172.19.0.3 {mode} CT" for mode in ("panels", "sources")]
V2 = ["python3 -I /sandbox/ct.py 172.19.0.3 CT"]
PANELS, SOURCES = [{"panel": "Ödeme"}], ["north"]
OBSERVATIONS = {"panels": PANELS, "sources": SOURCES}


def call(key, command, **kwargs):
    return {"type": "toolCall", "name": "exec", "id": key,
            "arguments": {"host": "sandbox", "command": command, **kwargs}}


def assistant(*calls):
    return {"role": "assistant", "content": [{"type": "thinking", "thinking": "private"}, *calls]}


def response(key, data):
    return {"role": "toolResult", "toolCallId": key, "toolName": "exec",
            "details": {"status": "completed", "exitCode": 0}, "isError": False,
            "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}]}


class PairedEventTests(unittest.TestCase):
    def setUp(self):
        lab = Path(self.enterContext(tempfile.TemporaryDirectory())) / "clawtrim-lab"
        self.enterContext(patch.object(agent, "LAB", lab))
        self.enterContext(patch.object(Path, "home", return_value=lab / "home"))
        path = lab / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
        path.parent.mkdir(parents=True)
        self.db = sqlite3.connect(path)
        self.addCleanup(self.db.close)
        self.db.execute("""CREATE TABLE transcript_events
                        (session_id, seq, message_role, event_json, event_zstd, event_utf8_bytes)""")
        self.a, self.b = call("a", V1[0]), call("b", V1[1])
        self.ra, self.rb = response("a", PANELS), response("b", SOURCES)

    def populate(self, events, compressed=()):
        self.db.execute("DELETE FROM transcript_events")
        self.db.execute("INSERT INTO transcript_events VALUES ('other', 2, 'assistant', 'bad', NULL, 3)")
        frames = []
        for seq, msg in enumerate(events, 1):
            text = json.dumps({"message": msg}, ensure_ascii=False)
            raw, frame = text.encode(), None
            if seq in compressed:
                frame = subprocess.check_output(["zstd", "-qc"], input=raw, timeout=5)
                frames.append({"seq": seq, "role": msg["role"], "bytes": len(raw),
                               "sha256": sha256(frame).hexdigest()})
                text = None
            self.db.execute("INSERT INTO transcript_events VALUES ('s', ?, ?, ?, ?, ?)",
                            (seq, msg["role"], text, frame, len(raw)))
        self.db.commit()
        return frames

    def check_turn(self, commands, events, seq, compressed=()):
        frames = self.populate(events + [assistant({"type": "text", "text": "private"})], compressed)
        self.assertEqual(paired_events.read_turn("s", commands), {
            "commands": [{"id": key, "command": command, "host": "sandbox", "exit_code": 0}
                         for key, command in zip("ab", commands)],
            "result": OBSERVATIONS, "compressed": frames, "seq": seq})

    def test_sequential_and_single_exec_produce_same_observations(self):
        self.check_turn(V1, [assistant(self.a), self.ra, assistant(self.b), self.rb], [[1, 2], [3, 4]])
        self.check_turn(V2, [assistant(call("a", V2[0])), response("a", OBSERVATIONS)], [[1, 2]])

    def test_batched_results_use_id_instead_of_arrival_order(self):
        self.check_turn(V1, [assistant(self.a, self.b), self.rb, self.ra], [[1, 3], [1, 2]])
        self.check_turn(V1, [assistant(self.a), assistant(self.b), self.rb, self.ra], [[1, 4], [2, 3]])

    @unittest.skipUnless(shutil.which("zstd"), "zstd CLI required for frame round trips")
    def test_mixed_storage_and_frame_metadata(self):
        self.check_turn(V1, [assistant(self.a, self.b), self.rb, self.ra], [[1, 3], [1, 2]], (1, 3))
        self.check_turn(V2, [assistant(call("a", V2[0])), response("a", OBSERVATIONS)], [[1, 2]], (2,))

    def test_reject_reused_missing_extra_or_mismatched_ids_and_wrong_order(self):
        both = assistant(self.a, self.b)
        for events in ([both, self.ra], [both, self.ra, self.ra], [both, self.ra, response("z", SOURCES)],
                       [both, self.ra, self.rb, self.ra], [self.ra, both, self.rb],
                       [assistant(self.b, self.a), self.rb, self.ra],
                       [assistant(self.a), self.ra, assistant(call("a", V1[1])), response("a", SOURCES)],
                       [both, self.ra, self.rb, assistant(call("c", V1[1]))]):
            self.populate(events)
            with self.assertRaises(RuntimeError):
                paired_events.read_turn("s", V1)

    def test_reject_unexpected_commands_and_failed_exec(self):
        for target, changes in [
                (self.b, {"name": "other"}), (self.a, {"id": " "}),
                (self.a["arguments"], {"command": "other"}), (self.a["arguments"], {"env": {"x": "y"}}),
                (self.a["arguments"], {"host": "gateway"}), (self.b["arguments"], {"elevated": True}),
                (self.rb, {"isError": True}), (self.ra, {"toolName": "other"}),
                (self.rb["details"], {"exitCode": 1}), (self.ra["details"], {"exitCode": False}),
                (self.ra["details"], {"status": "running"}), (self.rb, {"content": self.rb["content"] * 2})]:
            with self.subTest(changes=changes), patch.dict(target, changes):
                self.populate([assistant(self.a, self.b), self.ra, self.rb])
                with self.assertRaises(RuntimeError):
                    paired_events.read_turn("s", V1)

    def test_reject_non_list_observations_and_extra_fields(self):
        for data in ([], {"panels": []}, {**OBSERVATIONS, "extra": 5}, {**OBSERVATIONS, "sources": {}}):
            self.populate([assistant(call("a", V2[0])), response("a", data)])
            with self.assertRaises(RuntimeError):
                paired_events.read_turn("s", V2)
        self.populate([assistant(self.a, self.b), self.ra, response("b", {"http_status": 403})])
        with self.assertRaises(RuntimeError):
            paired_events.read_turn("s", V1)

    def test_reject_wrong_session_home_or_command_count(self):
        self.populate([assistant(self.a, self.b), self.ra, self.rb])
        for session, commands in (("s", V2), ("s", []), ("s", V1 + V2), ("missing", V1)):
            with self.assertRaises(RuntimeError):
                paired_events.read_turn(session, commands)
        with patch.object(Path, "home", return_value=agent.LAB.parent), self.assertRaises(RuntimeError):
            paired_events.read_turn("s", V1)
