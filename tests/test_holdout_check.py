"""Read-only transcript integrity and protocol freeze checks with local test data."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from lab import holdout, holdout_check
from lab.study import sha


class HistoricalEvidence(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE transcript_events (session_id,seq,event_json,event_zstd)")
        self.db.executemany("INSERT INTO transcript_events VALUES (?,?,?,?)", [
            ("A", 3, None, b"\x01\x02"), ("B", 1, "unrelated", None), ("A", 1, "first", None)])
        self.snapshot = {"session:A": sha256(b"1:first\n3:\x01\x02\n").hexdigest()}

    def test_plain_and_compressed_bytes_in_sequence(self):
        self.assertEqual(holdout_check.originals(self.db, self.snapshot), {"A"})
        self.db.execute("UPDATE transcript_events SET event_zstd=? WHERE session_id='A' AND seq=3", (b"x",))
        with self.assertRaisesRegex(RuntimeError, "Prior transcript changed"):
            holdout_check.originals(self.db, self.snapshot)

    def test_missing_transcript_and_path_escape(self):
        with self.assertRaisesRegex(RuntimeError, "Missing transcript"):
            holdout_check.originals(self.db, {"session:unknown": sha256(b"").hexdigest()})
        with self.assertRaisesRegex(RuntimeError, "Prior file changed"):
            holdout_check.originals(self.db, {"evidence/../lab/holdout.py": sha(Path("lab/holdout.py"))})


class Freeze(unittest.TestCase):
    def test_changed_model_settings_or_frozen_file_block_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            prior = base / "evidence" / holdout.FIRST / "plan.json"
            prior.parent.mkdir(parents=True)
            freeze = base / "submit-local" / (holdout.OUTPUT + "-freeze.json")
            freeze.parent.mkdir()
            script = base / "study4_verify.py"
            script.write_text("unchanged")
            config = dict(policies={}, clients={}, environment={}, seed=7, temperature=0.3,
                          model_config_sha256="first", baseline_config_sha256="base", criteria={},
                          code={script.name: sha(script)})
            prior.write_text(json.dumps(config))
            freeze.write_text(json.dumps(dict(config, reference=holdout.FIRST, reference_sha256=sha(prior))))
            with patch.object(holdout, "HERE", base), patch.object(holdout, "FREEZE", sha(freeze)), \
                    patch.object(holdout.seed_study, "CODE", (script.name,)):
                parent = prior.parent.parent
                self.assertEqual(holdout.frozen(parent)["seed"], 7)
                script.write_text("different")
                with self.assertRaisesRegex(RuntimeError, "Frozen protocol"):
                    holdout.frozen(parent)
                script.write_text("unchanged")
                prior.write_text(json.dumps(dict(config, temperature=0)))
                with self.assertRaisesRegex(RuntimeError, "Frozen protocol"):
                    holdout.frozen(parent)
                freeze.write_text("{}")
                with self.assertRaisesRegex(RuntimeError, "Freeze record"):
                    holdout.frozen(parent)
