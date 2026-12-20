"""Offline transcript tests. All events and SQLite files are synthetic."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lab import agent, study_events


COMMAND = "python3 -I /sandbox/ct.py 172.19.0.3 observe CT"


class StudyEventTests(unittest.TestCase):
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
        self.call = {"type": "toolCall", "id": "one", "name": "exec",
                     "arguments": {"host": "sandbox", "command": COMMAND, "env": {}, "elevated": False}}
        self.output = {"panels": [{"panel": "Ücret"}], "sources": ["north"]}
        self.result = {"role": "toolResult", "toolName": "exec", "toolCallId": "one",
                       "details": {"status": "completed", "exitCode": 0}, "isError": False,
                       "content": [{"type": "text", "text": json.dumps(self.output, ensure_ascii=False)}]}
        self.events = [
            (4, {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "private marker"}, self.call]}),
            (5, self.result),
            (6, {"role": "assistant", "content": [{"type": "text", "text": "final marker"}]}),
        ]

    def populate(self, compressed=()):
        frames = []
        self.db.execute("DELETE FROM transcript_events")
        self.db.execute("INSERT INTO transcript_events VALUES ('other', 4, 'assistant', 'invalid', NULL, 7)")
        for seq, message in self.events:
            text = json.dumps({"message": message}, ensure_ascii=False)
            raw = text.encode()
            frame = None
            if seq in compressed:
                frame = subprocess.check_output(["zstd", "-qc"], input=raw, timeout=5)
                frames.append({"seq": seq, "role": message["role"], "sha256": sha256(frame).hexdigest(),
                               "bytes": len(raw)})
                text = None
            self.db.execute("INSERT INTO transcript_events VALUES ('s', ?, ?, ?, ?, ?)",
                            (seq, message["role"], text, frame, len(raw)))
        self.db.commit()
        return frames

    def assert_turn(self, compressed=()):
        frames = self.populate(compressed)
        self.assertEqual(study_events.read_turn("s", COMMAND), {
            "command": {"id": "one", "command": COMMAND, "host": "sandbox", "exit_code": 0},
            "result": self.output, "compressed": frames, "seq": [4, 5],
        })

    def test_plain_single_exec_excludes_all_assistant_text_and_other_sessions(self):
        self.assert_turn()
        with self.assertRaises(RuntimeError):
            study_events.read_turn("missing", COMMAND)
        with self.assertRaises(RuntimeError):
            study_events.read_turn("s", COMMAND + " extra")

    @unittest.skipUnless(shutil.which("zstd"), "zstd CLI required for real frame round trips")
    def test_plain_and_compressed_combinations_include_only_frame_metadata(self):
        for compressed in ((5,), (4,), (4, 5, 6)):
            with self.subTest(compressed=compressed):
                self.assert_turn(compressed)

    def test_ambiguous_missing_corrupt_and_wrong_size_payloads_are_rejected(self):
        for mutation in ("event_utf8_bytes=1", "event_json=NULL", "event_zstd=x'0102'",
                         "event_json=NULL, event_zstd=x'28b52ffd00'",
                         "event_json=NULL, event_zstd=x'28b52ffd00', event_utf8_bytes=2000000"):
            with self.subTest(mutation=mutation):
                self.populate()
                self.db.execute("UPDATE transcript_events SET " + mutation + " WHERE seq=5")
                self.db.commit()
                with self.assertRaises(RuntimeError):
                    study_events.read_turn("s", COMMAND)

    def test_only_one_ordered_pair_is_accepted(self):
        call, result, final = self.events
        for events in ([call], [result], [call, (5, call[1]), (6, result[1])],
                       [call, result, (6, result[1])], [(2, result[1]), call, final]):
            with self.subTest(sequences=[e[0] for e in events]):
                self.events = events
                self.populate()
                with self.assertRaises(RuntimeError):
                    study_events.read_turn("s", COMMAND)

    def test_tool_must_match_and_have_completed_successfully(self):
        for target, changes in [
                (self.call, {"name": "other"}), (self.call, {"id": ""}),
                (self.call["arguments"], {"env": {"EXTRA": "value"}}),
                (self.call["arguments"], {"host": "gateway"}), (self.call["arguments"], {"elevated": True}),
                (self.result, {"toolCallId": "wrong"}), (self.result, {"toolName": "other"}),
                (self.result, {"isError": True}), (self.result["details"], {"status": "failed"}),
                (self.result["details"], {"exitCode": 1}), (self.result["details"], {"exitCode": False}),
                (self.result, {"content": self.result["content"] * 2}),
                (self.result["content"][0], {"text": "[]"}), (self.result["content"][0], {"text": "{"})]:
            with self.subTest(changes=changes), patch.dict(target, changes):
                self.populate()
                with self.assertRaises((RuntimeError, ValueError)):
                    study_events.read_turn("s", COMMAND)

    def test_reject_unisolated_home(self):
        with patch.object(Path, "home", return_value=agent.LAB.parent):
            with self.assertRaisesRegex(RuntimeError, "lab/isolated"):
                study_events.read_turn("s", COMMAND)
