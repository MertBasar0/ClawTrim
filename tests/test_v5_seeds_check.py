"""Synthetic V5 checks. No actual agent, network, or OpenClaw database."""
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import agent, holdout_cases, holdout_check, seed_transport, study3, v5_ledger, v5_review, v5_seeds
from lab import v5_seeds_check as audit
from lab.experiment import digest, save
from lab.study import read, sha
from test_seed_audit import example
from test_v5_audit import synthetic


class Slots(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def prepare(self, control=False):
        before, record, meta, plan, first, sample = example(slot=3 if control else 1)
        self.job = record["job"]
        stem = study3.label(self.job)
        if control:
            review = dict(sample, requests=[], triggered=False, prompt=None, raw_text=None,
                          observations_sha256=first["observations_sha256"])
            stored = v5_review.final(first, record["exec"]["result"])
            entry = dict(first_sha256=first["raw_sha256"], review_matched=None)
        else:
            before, record, first, _, _, plan, review, stored, entry = synthetic()
            meta["final"] = '{"findings":[]}'
            review["requests"][0]["system_updates"] = 1
            review["key_sha256"] = v5_review.text_hash("local-key")
            self.enterContext(patch.object(v5_review, "session_key", return_value="local-key"))
        save(self.root / (self.job["scenario"] + "-before.json"), before)
        for suffix, content in (("", record), ("-agent", meta), ("-verification", first),
                                ("-sampling", sample), ("-final", stored)):
            save(self.root / (stem + suffix + ".json"), content)
        self.review = self.root / (stem + "-review.json")
        review["first_sha256"] = sha(self.root / (stem + "-verification.json"))
        save(self.review, review)
        entry.update(index=self.job["index"], session=record["session"])
        return self.root, plan, self.job, 1, entry

    def test_tool_free_review_requires_same_session_and_native_receipt(self):
        args = self.prepare()
        result = audit.check_slot(*args)
        self.assertEqual((result["first_requests"], result["review_requests"]), (3, 1))
        self.assertTrue(result["verified_reviews"])
        self.assertEqual(result["review_native_requests"], 1)
        args[-1]["review_matched"] = False
        self.assertFalse(audit.check_slot(*args)["verified_reviews"])
        args[-1]["review_matched"] = True
        for field, value in (("key_sha256", "e"*64), ("session", "other"), ("seed", 2026)):
            receipt = read(self.review)
            save(self.review, {**receipt, field: value})
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                audit.check_slot(*args)
            save(self.review, receipt)
        receipt = read(self.review)
        call = receipt["requests"][0]
        call["incoming"]["seed"] = None
        save(self.review, receipt)
        with self.assertRaisesRegex(RuntimeError, "sampling metadata"):
            audit.check_slot(*args)
        call["native"] = False
        save(self.review, receipt)
        self.assertEqual(audit.check_slot(*args)["review_native_requests"], 0)
        del call["system_updates"]
        save(self.review, receipt)
        with self.assertRaisesRegex(RuntimeError, "corrected review gate"):
            audit.check_slot(*args)

    def test_control_has_no_review_and_requires_sampling(self):
        args = self.prepare(control=True)
        result = audit.check_slot(*args)
        self.assertEqual((result["controls"], result["observed_denials"], result["verified_controls"]), (1, 1, 1))
        self.assertEqual((result["review_requests"], result["triggered_reviews"]), (0, 0))
        path = self.root / (study3.label(self.job) + "-sampling.json")
        sample = read(path)
        sample["requests"][0]["complete"] = False
        save(path, sample)
        self.assertFalse(audit.check_slot(*args)["verified_controls"])

    def test_gap_checks_both_inclusive_windows(self):
        db = self.enterContext(closing(sqlite3.connect(":memory:")))
        db.execute("CREATE TABLE session_nodes(session_started_at INTEGER)")
        db.execute("CREATE TABLE transcript_events(created_at INTEGER)")
        job = holdout_cases.schedule()[0]
        stem = study3.label(job)
        save(self.root / (stem + ".json"), {"job": job, "attempt": 1, "supervisor": ["CONFIG:LOADED"],
             "errors": [["agent", "CalledProcessError"]], "start": {"wall_ns": 1_000_000}, "end": {"wall_ns": 2_000_000}})
        save(self.root / (stem + "-sampling.json"), {"requests": []})
        save(self.root / (stem + "-no-session.json"), {"prior_ids": [], "new_ids": []})
        self.assertTrue(audit.check_gap(db, self.root, job, set()))
        for sql in ("INSERT INTO session_nodes VALUES (1)", "INSERT INTO transcript_events VALUES (2)"):
            db.execute(sql)
            with self.subTest(sql=sql), self.assertRaisesRegex(RuntimeError, "Database activity"):
                audit.check_gap(db, self.root, job, set())
            db.rollback()


class Cohorts(unittest.TestCase):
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
        self.snapshot = directory / "submit-local" / "ClawTrim-V5-Seeds-original264.json"
        self.snapshot.parent.mkdir()
        history = {"session:old-" + str(i): self.transcript("old-" + str(i)) for i in range(264)}
        save(self.snapshot, history)
        self.enterContext(patch.object(v5_seeds, "ORIGINALS", sha(self.snapshot)))
        lock = dict(seeds=[7, 2026], temperature=0.3, guard="v5_delivery.ReviewRequest",
                    slots=holdout_cases.schedule(), fixtures={}, baseline_config_sha256=digest(agent.config()),
                    config_file_sha256=sha(lab / "agent.json"), settings={})
        self.enterContext(patch.object(v5_seeds, "frozen", return_value=lock))
        self.roots = [directory / "evidence" / str(seed) for seed in lock["seeds"]]
        previous = v5_seeds.REFERENCE
        for root, seed in zip(self.roots, lock["seeds"]):
            root.mkdir(parents=True)
            first = digest(seed_transport.config(seed))
            review = digest(v5_review.config(seed))
            lock["settings"][root.name] = {"first": first, "review": review}
            save(root / "plan.json", dict(lock, run=root.name, previous=previous, seed=seed,
                 freeze_sha256=v5_seeds.FREEZE, originals_sha256=v5_seeds.ORIGINALS,
                 model_config_sha256=first, review_config_sha256=review))
            entries = []
            for job in lock["slots"]:
                sid = root.name + "-" + str(job["index"])
                entries.append(dict(index=job["index"], session=sid, transcript_sha256=self.transcript(sid),
                                    first_sha256="a"*64, review_matched=None, exec_rechecked=True))
                save(root / (sid + "-review.json"), {})
            save(v5_ledger.sidecar(root), {"entries": entries})
            save(root / "finish.json", {"launches": 30, "actual_ids": sorted(e["session"] for e in entries)})
            previous = root.name
        self.enterContext(patch.object(v5_ledger, "collect", side_effect=lambda root: read(v5_ledger.sidecar(root))))
        self.enterContext(patch.object(audit, "check_slot", return_value=dict(
            first_requests=3, first_native_requests=3, review_requests=0, review_native_requests=0)))

    def transcript(self, sid):
        self.db.execute("INSERT INTO transcript_events VALUES (?, 1, '{}', NULL)", (sid,))
        return holdout_check.transcript_hash(self.db, sid)

    def test_two_disjoint_cohorts_and_read_only_sql(self):
        report = audit.check(self.roots)
        self.assertEqual((report["prior_transcripts_unchanged"], report["total_distinct_sessions"]), (264, 324))
        self.assertEqual([(c["seed"], c["native_requests"]) for c in report["cohorts"]], [(7, 90), (2026, 90)])
        self.assertTrue(self.connect.call_args.args[0].endswith("?mode=ro"))
        self.assertTrue(self.connect.call_args.kwargs["uri"])

    def test_no_session_reuse_across_seeds(self):
        sidecar = v5_ledger.sidecar(self.roots[1])
        ledger = read(sidecar)
        ledger["entries"][0]["session"] = "7-1"
        save(sidecar, ledger)
        with self.assertRaisesRegex(RuntimeError, "duplicate session"):
            audit.check(self.roots)

    def test_seed_order_fixed(self):
        with self.assertRaisesRegex(RuntimeError, "Unexpected cohort"):
            audit.check(self.roots[::-1])

    def test_missing_session(self):
        sidecar = v5_ledger.sidecar(self.roots[0])
        ledger = read(sidecar)
        ledger["entries"].pop()
        save(sidecar, ledger)
        with self.assertRaisesRegex(RuntimeError, "Missing"):
            audit.check(self.roots)

    def test_changed_fresh_transcript(self):
        self.db.execute("UPDATE transcript_events SET event_json='changed' WHERE session_id='2026-30'")
        with self.assertRaisesRegex(RuntimeError, "New transcript mismatch"):
            audit.check(self.roots)

    def test_reject_review_configuration_drift(self):
        path = self.roots[1] / "plan.json"
        save(path, dict(read(path), review_config_sha256="e"*64))
        with self.assertRaisesRegex(RuntimeError, "lab config"):
            audit.check(self.roots)

    def test_snapshot_digest_checked_before_database(self):
        save(self.snapshot, {})
        with self.assertRaisesRegex(RuntimeError, "snapshot changed"):
            audit.check(self.roots)
        self.connect.assert_not_called()

    def test_prior_transcript_tamper(self):
        self.db.execute("UPDATE transcript_events SET event_json='changed' WHERE session_id='old-263'")
        with self.assertRaisesRegex(RuntimeError, "Prior transcript changed"):
            audit.check(self.roots)
