"""Offline timing checks. No original log is reordered or rewritten."""
import json
import unittest
from unittest.mock import patch

from lab import study_clock

MS = 1_000_000


def sample(wall_ms, mono_ms):
    return {"wall_ns": wall_ms * MS, "monotonic_ns": mono_ms * MS, "span_ns": 0}


def lines(*seconds):
    return ["[99.995] CONFIG:LOADED"] + [f"[{t}] decision" for t in seconds]


class StudyClockTests(unittest.TestCase):
    start = sample(100000, 5000)
    end = sample(130000, 35000)

    def test_capture_brackets_wall_read(self):
        with patch.object(study_clock.time, "monotonic_ns", side_effect=[200, 211]), \
                patch.object(study_clock.time, "time_ns", return_value=900):
            self.assertEqual(study_clock.capture(),
                             {"wall_ns": 900, "monotonic_ns": 205, "span_ns": 11})

    def test_no_correction_and_exact_boundaries(self):
        result = study_clock.validate(self.start, self.end, lines("100.000", "100", "130.0"))
        self.assertFalse(result["anomaly"])
        self.assertEqual(result["monotonic_elapsed_ns"], 30000 * MS)
        self.assertEqual(result["backward_budget_ns"], MS)
        self.assertEqual(result["backward_steps"], [])

    def test_measured_clock_step_retains_raw_order_and_flags_anomaly(self):
        trace = lines("117.262", "116.537", "116.639", "126.900")
        original = trace.copy()
        result = study_clock.validate(self.start, sample(129000, 35000), trace)
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(trace, original)
        self.assertTrue(result["anomaly"])
        self.assertEqual(result["wall_minus_monotonic_ns"], -1000 * MS)
        self.assertEqual(result["backward_steps"], [{"index": 2, "drop_ns": 725 * MS}])

    def test_budget_shared_between_boundaries_and_interior(self):
        end = sample(129000, 35000)
        # 100 ms before start, 600 ms backwards, 300 ms after end.
        recorded = lines("99.900", "120.600", "120.000", "129.300")
        self.assertEqual(study_clock.validate(self.start, end, recorded)["backward_ns"], 1000 * MS)
        for trace in [lines("99.890", "120.600", "120.000", "129.300"),
                      lines("120.800", "120.000", "121.800", "121.000")]:
            with self.subTest(trace=trace), self.assertRaises(RuntimeError):
                study_clock.validate(self.start, end, trace)

    def test_forward_drift_cannot_justify_a_backward_step(self):
        end = sample(135000, 35000)
        result = study_clock.validate(self.start, end, lines("120", "135"))
        self.assertTrue(result["anomaly"])
        self.assertEqual(result["backward_budget_ns"], MS)
        with self.assertRaises(RuntimeError):
            study_clock.validate(self.start, end, lines("120", "119"))

    def test_stale_load_order_and_missing_or_invalid_evidence(self):
        for trace in [[], lines(), lines("99.990"), lines("130.002"),
                      lines("120", "119.998"), lines("nan"), lines("123.1234567890"),
                      ["[115.0] CONFIG:LOADED", "[121.0] decision"]]:
            with self.subTest(trace=trace), self.assertRaises(RuntimeError):
                study_clock.validate(self.start, self.end, trace)
        for end in [None, {}, self.start, sample(130000, 4900), {**self.end, "span_ns": MS + 1},
                    {**self.end, "monotonic_ns": True}]:
            with self.subTest(end=end), self.assertRaises(RuntimeError):
                study_clock.validate(self.start, end, lines("120"))
