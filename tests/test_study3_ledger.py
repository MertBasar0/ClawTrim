"""Read-only reconciliation must leave the raw CLI error ungraded."""
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import unittest

from lab import study3_audit, study3_ledger, study3_report
from test_study3_report import sample


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.r = {"errors": [["agent", "CalledProcessError"]],
                  "start": {"wall_ns": 10_000_000}, "end": {"wall_ns": 20_000_000}}
        self.prompt = "synthetic"
        self.entry = {"session": "s2", "start_ms": 16, "index": 2, "exec_calls": 2,
                      "exec_results": 1, "exec_rechecked": False, "compressed": 0,
                      "prompt_sha256": sha256(self.prompt.encode()).hexdigest(), "transcript_sha256": "a"*64}
        self.data = sample()
        self.row = self.data["rows"][1]
        self.row.update(session=None, reason="runtime_error", duration_ms=None, observations=0,
                        command_count=0, comparison=None, reported=None)

    def test_neither_clock_nor_prompt_alone_can_identify_a_session(self):
        e = self.entry
        self.assertIsNone(study3_ledger.identify([e], self.r, "other"))
        self.assertIsNone(study3_ledger.identify([dict(e, start_ms=21)], self.r, self.prompt))
        for entries in ([e, dict(e, session="other")],):
            with self.assertRaises(RuntimeError):
                study3_ledger.identify(entries, self.r, self.prompt)
        self.r["session"] = "other"
        with self.assertRaises(RuntimeError):
            study3_ledger.identify([e], self.r, self.prompt)

    def test_partial_session_shows_id_without_nonexistent_cli_link_or_credit(self):
        study3_audit.bind_session(self.row, self.r, self.prompt, [self.entry])
        self.assertEqual(self.row["session"], "s2")
        self.assertEqual(self.row["status"], "INCONCLUSIVE")
        self.assertEqual((self.row["command_count"], self.row["exec_results"]), (2, 1))
        page, raw = study3_report.build(self.data, Path("submit-local/data.json"), Path("submit-local/out"))
        self.assertIn("row%202.json", page)
        self.assertNotIn("row%202-agent.json", page)
        item = list(csv.DictReader(StringIO(raw.decode("utf-8-sig")), delimiter=";"))[1]
        self.assertEqual(item["Oturum kimliği"], "s2")
        self.assertEqual(item["Eşleşen komut sonucu"], "1")
        self.assertEqual(item["Ajan çıktısı"], "")
        self.assertEqual(item["Doğru bulgu (TP)"], "")

    def test_only_untouched_ungraded_turns_may_lack_exec(self):
        for grade in ("PASS", "FAIL"):
            with self.assertRaisesRegex(RuntimeError, "Partial turn"):
                study3_audit.bind_session(dict(self.row, status=grade), self.r, self.prompt, [self.entry])
        cli = dict(self.r, session="s2", errors=[], exec={"commands": [{}, {}]})
        with self.assertRaisesRegex(RuntimeError, "Transcript changed"):
            study3_audit.bind_session(self.row, cli, self.prompt, [dict(self.entry, exec_rechecked=True)])

    def test_unknown_ledger_index_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "Wrong session"):
            study3_audit.bind_session(self.row, self.r, self.prompt, [dict(self.entry, index=1)])

    def test_prompt_raw_message_size_checked(self):
        text = json.dumps({"message": {"role": "user", "content": self.prompt}})
        self.assertEqual(study3_ledger.prompt_hash(text, None, len(text)), self.entry["prompt_sha256"])
        with self.assertRaises(RuntimeError):
            study3_ledger.prompt_hash(text, None, 1)
