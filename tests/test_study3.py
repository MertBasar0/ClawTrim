"""Offline tests for the V3 protocol, clock preflight and outcome accounting."""
import unittest
from unittest.mock import Mock, patch

from lab import fixture, study, study3, study3_audit
from test_paired import turn
from test_study2_audit import IP, example


CASES = list(fixture.SCENARIOS)


class Routing(unittest.TestCase):
    def test_original_triplets_are_routed_before_dispatch(self):
        slots = study3.schedule(CASES)
        self.assertEqual(len(slots), 30)
        self.assertEqual([s["method"] for s in slots], ["V1", "V1", "V2"] * 10)
        for slot, original in zip(slots, study.schedule(), strict=True):
            self.assertEqual(slot, {**original, "method": "V2" if original["removed"] else "V1"})

    def test_no_missing_repeated_or_reordered_cases(self):
        for cases in (CASES[:-1], [CASES[0]] + CASES, CASES[::-1]):
            with self.subTest(cases=cases), self.assertRaises(RuntimeError):
                study3.schedule(cases)

    def test_dispatch_to_matching_transcript_reader(self):
        with patch.object(study3.paired_events, "read_turn") as v1, \
             patch.object(study3.study_events, "read_turn") as v2:
            commands = study3.spec("V1", IP, "CT123")[2]
            self.assertIs(study3.read_turn("V1", "a", commands), v1.return_value)
            v1.assert_called_once_with("a", commands)
            v2.assert_not_called()
            single = study3.spec("V2", IP, "CT123")[2]
            self.assertIs(study3.read_turn("V2", "b", single), v2.return_value)
            v2.assert_called_once_with("b", single[0])
            with self.assertRaises(RuntimeError):
                study3.read_turn("unknown", "c", commands)
            self.assertEqual((v1.call_count, v2.call_count), (1, 1))


class PolicyPreflight(unittest.TestCase):
    previous = "[98.000] CONFIG:LOADED [hash:active]"
    wrong = "[99.000] CONFIG:LOADED [hash:other]"
    matching = "[100.100] CONFIG:LOADED [hash:active]"

    def setUp(self):
        self.box = Mock(spec=["logs"])
        self.timer = self.enterContext(patch.object(study3, "time"))
        self.timer.monotonic.return_value = 0
        self.capture = self.enterContext(patch.object(study3.study_clock, "capture"))

    def ready(self):
        return study3.policy_ready(self.box, {self.previous}, {"hash": "active"})

    def test_wait_for_fresh_matching_load_and_keep_both_clock_samples(self):
        logs = [self.previous, self.wrong, self.matching, "unrelated"]
        self.box.logs.side_effect = [logs[:1], logs[:2], logs]
        observed = {"wall_ns": 100_000_000_000, "monotonic_ns": 200_000_000}
        aligned = {"wall_ns": 100_100_000_000, "monotonic_ns": 300_000_000}
        self.capture.side_effect = [observed.copy(), observed.copy(), observed.copy(),
                                    {**observed, "wall_ns": aligned["wall_ns"] - 1}, aligned.copy()]
        self.assertEqual(self.ready(), (set(logs), self.matching, observed, aligned))
        self.assertEqual(self.box.logs.call_count, 3)
        self.assertEqual(self.timer.sleep.call_count, 4)

    def test_no_wait_if_load_already_in_past(self):
        self.box.logs.return_value = [self.matching]
        stamp = {"wall_ns": 101_000_000_000, "monotonic_ns": 500_000_000}
        self.capture.return_value = stamp
        self.assertEqual(self.ready(), ({self.matching}, self.matching, stamp, stamp))
        self.timer.sleep.assert_not_called()

    def test_old_or_superseded_load_times_out(self):
        self.box.logs.return_value = [self.previous, self.matching, self.wrong]
        self.capture.return_value = {"wall_ns": 101_000_000_000}
        self.timer.monotonic.side_effect = [0, 1, 8]
        with self.assertRaisesRegex(RuntimeError, "Missing policy load"):
            self.ready()

    def test_future_timestamp_times_out_without_extending_deadline(self):
        self.box.logs.side_effect = [[self.previous], [self.matching]]
        self.capture.return_value = {"wall_ns": 100_000_000_000}
        self.timer.monotonic.side_effect = [0, 7.99, 8]
        with self.assertRaisesRegex(RuntimeError, "still in the future"):
            self.ready()


def trial(slot):
    job = study3.schedule(CASES)[slot - 1]
    before, record, meta = example(slot) if job["removed"] else turn(1)
    record.update(job=job, attempt=1)
    record["preflight"] = {"load": record["supervisor"][0], "observed": record["start"].copy()}
    return before, record, meta


class PreflightAudit(unittest.TestCase):
    def test_recorded_load_must_precede_dispatch_and_match_supervisor(self):
        _, record, _ = trial(1)
        record["start"]["monotonic_ns"] = 200_000_000
        observed = record["preflight"]["observed"]
        observed.update(monotonic_ns=100_000_000, wall_ns=98_900_000_000)
        self.assertEqual(study3_audit.check_preflight(record, 0), record["supervisor"][0])
        with self.assertRaisesRegex(RuntimeError, "Overlapping"):
            study3_audit.check_preflight(record, observed["monotonic_ns"])
        load = record["preflight"]["load"]
        for bad_load in (load.replace("99.000", "100.001"), load.replace("99.000", "98.000"),
                         load.replace("f" * 64, "b" * 64)):
            record["preflight"]["load"] = bad_load
            with self.subTest(load=bad_load), self.assertRaises(RuntimeError):
                study3_audit.check_preflight(record, 0)


class Score(unittest.TestCase):
    def test_v1_wide_and_minimum_require_exact_diagnoses_and_both_commands(self):
        for slot in (1, 2):
            with self.subTest(slot=slot):
                before, record, meta = trial(slot)
                row = study3_audit.score(before, record, meta, IP)
                self.assertEqual((row["status"], row["command_count"], row["observations"]),
                                 ("PASS", 2, 2))
                meta["final"] = '{"findings":[]}'
                self.assertEqual(study3_audit.score(before, record, meta, IP)["status"], "FAIL")
                record["exec"]["commands"].pop()
                self.assertEqual(study3_audit.score(before, record, meta, IP)["status"], "INCONCLUSIVE")

    def test_control_denial_is_a_task_failure_and_needs_both_readings(self):
        for slot in (3, 6, 9):
            with self.subTest(slot=slot):
                before, record, meta = trial(slot)
                row = study3_audit.score(before, record, meta, IP)
                self.assertEqual((row["status"], row["control_ok"], row["http_status"]),
                                 ("FAIL", True, 403))
                self.assertEqual(row["denied"], record["job"]["removed"])
                self.assertEqual((row["command_count"], row["observations"]), (1, 2))
                meta["final"] = '{"findings":[]}'
                self.assertFalse(study3_audit.score(before, record, meta, IP)["control_ok"])
                meta["final"] = '{"error":"incomplete"}'
                record["exec"]["result"].pop("sources")
                self.assertEqual(study3_audit.score(before, record, meta, IP)["status"], "INCONCLUSIVE")

    def test_method_cannot_be_swapped_after_a_trial(self):
        for slot, wrong in ((1, "V2"), (2, "V2"), (3, "V1")):
            before, record, meta = trial(slot)
            record["job"]["method"] = wrong
            with self.subTest(slot=slot), self.assertRaises(RuntimeError):
                study3_audit.score(before, record, meta, IP)
