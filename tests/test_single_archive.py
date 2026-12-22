"""Private archive checks using only a small, disposable transcript database."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from lab.history_agent import SINGLE_PHASES
from lab.single_archive import verify_archive


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(Path, "home", return_value=home))
        self.root = home / "bundle"
        (self.root / "approval").mkdir(parents=True)
        archive = "ct-grant.01234567"
        self.path = home / ".local/share/clawtrim-lab/single" / archive / "openclaw-agent.sqlite"
        self.path.parent.mkdir(parents=True)
        self.save("scope", {"archive": archive})
        self.save("approval/decision", {"session": "history-key"})
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE session_nodes(session_key, current_session_id, session_started_at);
            CREATE TABLE transcript_events(session_id, seq, message_role, event_json, event_zstd, event_utf8_bytes);
        """)
        for i, session in enumerate(("first", "history", "last")):
            key = "history-key" if i == 1 else "agent:clawtrim:trial-" + str(i) * 32
            self.db.execute("INSERT INTO session_nodes VALUES (?,?,?)", (key, session, i))
        for label, session in (("diagnosis-before", "first"), ("diagnosis-after", "last")):
            self.turn(session, label, 0, [["panel"], ["source"]])
            self.save(label + "-verification", {"observations": {"panels": ["panel"], "sources": ["source"]}})
        self.report = {"diagnosis": [{"session": "first"}, {"session": "last"}], "session": "history"}

    def save(self, label, value):
        (self.root / (label + ".json")).write_text(json.dumps(value))

    def turn(self, session, stage, start, observations):
        model = {"provider": "ollama", "model": "test"}
        messages = [{"role": "user", "content": stage}]
        commands = []
        for i, obs in enumerate(observations):
            name = stage + str(i)
            args = {"host": "sandbox", "command": name}
            commands.append({"id": name, "exit_code": 0, **args})
            call = {"type": "toolCall", "id": name, "name": "exec", "arguments": args}
            messages.append({"role": "assistant", **model, "stopReason": "toolUse", "content": [call]})
            messages.append({"role": "toolResult", "toolName": "exec", "toolCallId": name,
                             "details": {"status": "completed", "exitCode": 0},
                             "content": [{"type": "text", "text": json.dumps(obs)}]})
        messages.append({"role": "assistant", **model, "stopReason": "stop",
                         "content": [{"type": "text", "text": "answer"}]})
        for seq, message in enumerate(messages, start):
            self.db.execute("INSERT INTO transcript_events VALUES (?,?,?,?,NULL,NULL)",
                            (session, seq, message["role"], json.dumps({"message": message})))
        self.save(stage + "-agent", {**model, "commands": commands, "final": "answer", "prompt": stage,
                                     "observation": observations[0], "compressed": [],
                                     "seq": list(range(start, start + len(messages)))})

    def history(self, decision="approved"):
        self.report["decision"] = decision
        stages = SINGLE_PHASES if decision == "approved" else ("before", "after")
        for i, stage in enumerate(stages):
            self.turn("history", stage, i * 4, [{"stage": stage}])
        self.db.commit()

    def test_complete_archive_and_read_only_audit(self):
        self.history()
        before = self.path.read_bytes()
        self.assertEqual(verify_archive(self.root, self.report), 9)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_refusal_requires_two_fresh_turns(self):
        self.history("declined")
        self.assertEqual(verify_archive(self.root, self.report), 6)
        self.turn("history", "repeat", 8, [{}])
        self.db.commit()
        with self.assertRaises(RuntimeError):
            verify_archive(self.root, self.report)

    def test_changed_prompt_model_result_or_session_cannot_verify(self):
        self.history()
        pristine = sqlite3.connect(":memory:")
        self.addCleanup(pristine.close)
        self.db.backup(pristine)
        for sql in (
            "DELETE FROM transcript_events WHERE session_id='history' AND seq=17",
            "UPDATE transcript_events SET event_json=replace(event_json,'panel','altered') WHERE session_id='first'",
            "UPDATE transcript_events SET event_json=replace(event_json,'test','other') WHERE session_id='last'",
            "UPDATE transcript_events SET event_json=replace(event_json,'repeat','other') WHERE seq=12",
            "UPDATE transcript_events SET event_json=replace(event_json,'answer','changed') WHERE seq=19",
            "UPDATE session_nodes SET session_key='unrelated' WHERE current_session_id='history'",
        ):
            with self.subTest(sql=sql):
                pristine.backup(self.db)
                self.db.execute(sql)
                self.db.commit()
                with self.assertRaises(RuntimeError):
                    verify_archive(self.root, self.report)

    def test_missing_or_ambiguous_archive(self):
        self.history()
        wal = self.path.with_name(self.path.name + "-wal")
        wal.touch()
        with self.assertRaises(RuntimeError):
            verify_archive(self.root, self.report)
        self.save("scope", {"archive": "../ct-grant.01234567"})
        with self.assertRaises(RuntimeError):
            verify_archive(self.root, self.report)
