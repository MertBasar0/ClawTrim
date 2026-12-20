"""The repeat must reuse G inputs only. No network, live sessions or DB writes."""
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import v5_repeat as repeat, v5_repeat_audit as audit, v5_repeat_report as report
from lab.study import sha

if __package__:
    from .test_v5_fresh_report import sample
    from .test_v5_report import records
else:
    from test_v5_fresh_report import sample
    from test_v5_report import records


class RepeatProtocol(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.cfg = self.root / "agent.json"
        self.cfg.write_bytes(b"original")
        self.old = {"in series", "other lab"}
        self.lock = {"config_file_sha256": sha(self.cfg), "prior_db_ids_sha256": repeat.hashed_ids(self.old)}
        for target, attribute, result in (
            (repeat, "originals", ({}, {"in series"}, {})), (repeat, "database", nullcontext(None)),
            (repeat, "frozen", self.lock), (repeat, "db_ids", self.old),
            (repeat.seed_transport, "observe", nullcontext([])),
        ):
            self.enterContext(patch.object(target, attribute, return_value=result))
        self.enterContext(patch.object(repeat.agent, "LAB", self.root))

    def test_new_lab_session_between_freeze_and_start_blocks_run(self):
        self.old.add("unexpected")
        with patch.object(repeat.v5, "cohort") as cohort:
            with self.assertRaisesRegex(RuntimeError, "already used"):
                repeat.main(self.root)
            cohort.assert_not_called()

    def test_restore_on_interruption_and_exclude_every_historical_session(self):
        original_gate = repeat.v5_review.SingleRequest
        original_prepare = repeat.v5.prepare

        def fail(parent, prior, old, ref, seed, previous, events):
            self.assertEqual(old, self.old)
            self.assertEqual(seed, 2026)
            self.assertEqual(previous, repeat.REFERENCE)
            self.assertIs(repeat.v5_review.SingleRequest, repeat.v5_delivery.ReviewRequest)
            self.assertIs(repeat.v5.holdout_cases, repeat.suite)
            self.cfg.write_bytes(b"new")
            raise RuntimeError("interrupted")

        with patch.object(repeat.v5, "cohort", side_effect=fail) as cohort:
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                repeat.main(self.root)
            cohort.assert_called_once()
        self.assertEqual(self.cfg.read_bytes(), b"original")
        self.assertIs(repeat.v5_review.SingleRequest, original_gate)
        self.assertIs(repeat.v5.prepare, original_prepare)

    def test_cannot_count_other_lab_transcript_as_new(self):
        ids = {str(i) for i in range(29)} | {"other lab"}
        with patch.object(repeat.v5, "cohort", return_value=(self.root, ids)):
            with self.assertRaisesRegex(RuntimeError, "session count"):
                repeat.main(self.root)

    def test_no_new_fixture_tokens(self):
        with patch.object(repeat.suite, "check") as verify:
            audit.FixedBoards.check(audit.RUN, "G08", {}, [])
            verify.assert_called_once_with(repeat.REFERENCE, "G08", {}, [])
            with self.assertRaisesRegex(RuntimeError, "Unexpected run"):
                audit.FixedBoards.check("unknown", "G08", {}, [])


class RepeatReport(unittest.TestCase):
    def setUp(self):
        self.source = Path("submit-local") / (report.OUTPUT + ".json")
        self.current = sample()
        self.current.update(seed=2026, run="repeat")
        for view in report.fresh.VIEWS:
            data = self.current[view]
            data["run"] = "repeat"
            if view == "review":
                data["counts"] = dict(Counter(row["status"] for row in data["rows"]))
                data["triggered"] = sum(row["triggered"] for row in data["rows"])
            else:
                data["seed"] = 2026
            for row in data["rows"]:
                row["session"] = "new-" + row["session"]
                if view != "review":
                    row["seed"] = 2026

    def test_separate_denominators_and_filenames(self):
        page, files = report.build(self.current, self.source, self.source.with_suffix(""), sample())
        self.assertIn("ClawTrim-V5-Fresh.html#run-", page)
        self.assertIn("ClawTrim-V5-Repeat-freeze.json", page)
        self.assertIn('id="g08"', page)
        self.assertEqual(len(files), 6)
        for view in ("raw", "review", "final"):
            self.assertEqual(len(records(files, view)), 30)
        self.assertEqual(sum(r["Durum kodu"] != "SKIPPED" for r in records(files, "review")), 1)

    def test_mixed_sampling_rejected(self):
        self.current["final"]["rows"][22]["seed"] = 7
        with self.assertRaises(ValueError):
            report.checked_rows(self.current, "final")

    def test_no_reused_session_in_comparison(self):
        previous = sample()
        for view in report.fresh.VIEWS:
            previous[view]["rows"][22]["session"] = self.current[view]["rows"][22]["session"]
        with self.assertRaisesRegex(ValueError, "yinelenmiş"):
            report.build(self.current, self.source, self.source.with_suffix(""), previous)
