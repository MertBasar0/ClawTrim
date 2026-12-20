"""Synthetic G-series reconciliation. Only temporary files and in-memory SQLite."""
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import agent, holdout_check, seed_transport, study3, v5_fresh as experiment
from lab import v5_fresh_cases, v5_fresh_check as audit, v5_ledger, v5_review
from lab.experiment import digest, save
from lab.study import read, sha
from test_seed_audit import example
from test_study2_audit import IP
from test_v5_audit import synthetic


class FreshReconciliation(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        lab = directory / "clawtrim-lab"
        lab.mkdir()
        self.enterContext(patch.object(agent, "LAB", lab))
        self.enterContext(patch.object(Path, "home", return_value=lab / "home"))
        save(lab / "agent.json", agent.config())
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.execute("CREATE TABLE transcript_events(session_id, seq, event_json, event_zstd)")
        self.connect = self.enterContext(patch.object(sqlite3, "connect", return_value=self.db))
        self.snapshot = directory / "submit-local" / (experiment.OUTPUT + "-original324.json")
        self.snapshot.parent.mkdir()
        save(self.snapshot, {"session:old-" + str(i): self.transcript("old-" + str(i)) for i in range(324)})
        self.enterContext(patch.object(experiment, "ORIGINALS", sha(self.snapshot)))
        self.root = directory / "evidence" / "fresh"
        self.root.mkdir(parents=True)
        first, review = digest(seed_transport.config(7)), digest(v5_review.config(7))
        slots = v5_fresh_cases.schedule()
        self.lock = dict(seeds=[7], temperature=0.3, guard="v5_delivery.ReviewRequest",
                         environment={}, policies={}, clients={}, previous_proof={}, slots=slots,
                         originals_sha256=sha(self.snapshot),
                         baseline_config_sha256=digest(agent.config()), config_file_sha256=sha(lab / "agent.json"),
                         settings={"7": {"first": first, "review": review}})
        self.enterContext(patch.object(experiment, "frozen", return_value=self.lock))
        self.enterContext(patch.object(v5_review, "session_key", return_value="synthetic"))
        entries = [self.save_slot(job, first, review) for job in slots]
        fixtures = {key: sha(self.root / (key + "-before.json")) for key in v5_fresh_cases.CASES}
        self.plan = self.root / "plan.json"
        save(self.plan, dict(self.lock, run=self.root.name, ip=IP, previous=experiment.PREVIOUS,
                             seed=7, cases=list(fixtures), fixtures=fixtures, freeze_sha256=experiment.FREEZE,
                             model_config_sha256=first, review_config_sha256=review))
        save(self.root / "finish.json", {"launches": 30, "actual_ids": sorted(e["session"] for e in entries)})
        self.sidecar = v5_ledger.sidecar(self.root)
        save(self.sidecar, {"entries": entries})
        self.collect = self.enterContext(patch.object(v5_ledger, "collect", return_value=read(self.sidecar)))

    def transcript(self, sid):
        self.db.execute("INSERT INTO transcript_events VALUES (?, 1, '{}', NULL)", (sid,))
        return holdout_check.transcript_hash(self.db, sid)

    def save_slot(self, job, base_hash, review_hash):
        index = job["index"]
        before, record, meta, _, first, sample = example(slot=index)
        if job["arm"] == "control":
            meta["turns"] = 2
            sample["requests"] = sample["requests"][:2]
        if index == 1:
            before, record, first, _, _, _, review, stored, entry = synthetic()
            meta["final"] = '{"findings":[]}'
            review["requests"][0]["system_updates"] = 1
            review.update(config_hash=review_hash, key_sha256=v5_review.text_hash("synthetic"))
        else:
            review = dict(sample, requests=[], triggered=False, prompt=None, raw_text=None,
                          observations_sha256=first["observations_sha256"])
            stored = v5_review.final(first, record["exec"]["result"])
            entry = dict(first_sha256=first["raw_sha256"], review_matched=None)
        sid = f"new-{index}"
        for data in (record, meta, sample, first, review, entry):
            data["session"] = sid
        record["job"] = job
        sample["config_hash"] = base_hash
        stem = study3.label(job)
        save(self.root / (job["scenario"] + "-before.json"), before)
        for suffix, content in (("", record), ("-agent", meta), ("-verification", first),
                                ("-sampling", sample), ("-final", stored)):
            save(self.root / (stem + suffix + ".json"), content)
        review["first_sha256"] = sha(self.root / (stem + "-verification.json"))
        save(self.root / (stem + "-review.json"), review)
        return dict(entry, index=index, transcript_sha256=self.transcript(sid), exec_rechecked=True)

    def test_one_new_cohort_and_read_only_database(self):
        report = audit.check(self.root)
        self.assertEqual((report["prior_transcripts_unchanged"], report["total_distinct_sessions"]), (324, 354))
        self.assertEqual(report["seeds"], [7])
        cohort, = report["cohorts"]
        self.assertEqual((cohort["distinct_sessions"], cohort["matched_answers"], cohort["exec_rechecked"]),
                         (30, 30, 30))
        self.assertEqual((cohort["controls"], cohort["verified_controls"], cohort["observed_denials"]), (10, 10, 10))
        self.assertEqual((cohort["matched_reviews"], cohort["verified_reviews"], cohort["review_requests"]), (1, 1, 1))
        self.assertEqual((cohort["model_requests"], cohort["native_requests"], cohort["sampling_verified"]),
                         (81, 81, 30))
        self.assertTrue(self.connect.call_args.args[0].endswith("?mode=ro"))
        self.assertTrue(self.connect.call_args.kwargs["uri"])

    def test_no_corrupted_originals(self):
        self.db.execute("UPDATE transcript_events SET event_json='changed' WHERE session_id='old-323'")
        with self.assertRaisesRegex(RuntimeError, "Prior transcript changed"):
            audit.check(self.root)

    def test_no_edited_new_transcripts(self):
        self.db.execute("UPDATE transcript_events SET event_json='changed' WHERE session_id='new-30'")
        with self.assertRaisesRegex(RuntimeError, "New transcript mismatch"):
            audit.check(self.root)

    def test_no_historical_or_repeated_session(self):
        for sid in ("old-0", "new-2"):
            self.collect.return_value["entries"][0]["session"] = sid
            save(self.sidecar, self.collect.return_value)
            with self.subTest(sid=sid), self.assertRaisesRegex(RuntimeError, "historical or duplicate"):
                audit.check_cohort(self.db, self.root, read(self.plan), {"old-0"})

    def test_invalid_sampling_receipt_loses_control_credit(self):
        stem = study3.label(self.lock["slots"][2])
        path = self.root / (stem + "-sampling.json")
        receipt = read(path)
        receipt["requests"][0]["complete"] = False
        save(path, receipt)
        cohort, = audit.check(self.root)["cohorts"]
        self.assertEqual((cohort["verified_controls"], cohort["sampling_verified"]), (9, 29))

    def test_ledger_must_match_database(self):
        save(self.sidecar, {"entries": []})
        with self.assertRaisesRegex(RuntimeError, "Transcript ledger mismatch"):
            audit.check(self.root)

    def test_reject_setup_drift_before_opening_database(self):
        plan = read(self.plan)
        for field, value in (("previous", "unexpected"), ("seeds", [7, 2026]), ("temperature", 0),
                             ("review_config_sha256", "f"*64), ("environment", {"model": "unknown"}),
                             ("cases", ["H01"]), ("slots", plan["slots"][:-1]), ("fixtures", {})):
            save(self.plan, {**plan, field: value})
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                audit.check(self.root)
        save(self.plan, plan)
        save(self.root / "G10-before.json", {})
        with self.assertRaisesRegex(RuntimeError, "Grafana snapshot changed"):
            audit.check(self.root)
        save(self.snapshot, {})
        with self.assertRaisesRegex(RuntimeError, "Original snapshot changed"):
            audit.check(self.root)
        self.connect.assert_not_called()

    def test_unexplained_extra_launch_is_rejected(self):
        path = self.root / "finish.json"
        save(path, {**read(path), "launches": 31})
        with self.assertRaisesRegex(RuntimeError, "Launch or review count"):
            audit.check(self.root)
