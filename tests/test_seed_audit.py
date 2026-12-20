"""In-memory audit tests for tying a V4 result to a model settings receipt."""
from copy import deepcopy
import json
import unittest

from lab import seed_audit, study4
from test_study3 import trial
from test_study2_audit import IP


def example(seed=7, slot=1):
    before, record, meta = trial(slot)
    meta["turns"] = 2 if slot == 3 else 3
    plan = {"seed": seed, "temperature": 0.3, "model_config_sha256": "c"*64, "ip": IP}
    requests = [{
        "model": "gpt-oss:20b", "temperature": 0.3, "seed": seed, "stream": True, "native": True,
        "incoming": {"temperature": 0.3, "seed": seed}, "top_p": None, "http_status": 200,
        "options_hash": "f"*64, "other_options_hash": "a"*64, "error": False, "complete": True,
        "start_ns": 100*i+1, "response_ns": 100*i+19,
    } for i in range(meta["turns"])]
    receipt = {"seed": seed, "session": record["session"], "index": slot, "attempt": 1,
               "config_hash": "c"*64, "requests": requests}
    output = study4.verification(record, meta, IP, before["task"]["query"])
    return before, record, meta, plan, output, receipt


class Receipt(unittest.TestCase):
    def test_only_the_exact_previous_empty_policy_can_span_cohorts(self):
        empty = {"version": 738, "hash": "empty"}
        active = {"version": 739, "hash": "six"}
        seed_audit.check_transition(738, empty, active, dict(empty))
        seed_audit.check_transition(737, empty, active)
        with self.assertRaises(RuntimeError):
            seed_audit.check_transition(738, empty, active)
        with self.assertRaises(RuntimeError):
            seed_audit.check_transition(738, empty, active, {**empty, "hash": "different"})
        with self.assertRaises(RuntimeError):
            seed_audit.check_transition(738, empty, {**active, "version": 738}, empty)

    def test_between_seed_comparison_respects_duplicates_and_visibility(self):
        def make(seed, duplicate=False):
            args = example(seed)
            item = args[2]["final"]
            reference = json.loads(item)["findings"]
            fake = args[1]["exec"]["result"]["panels"][0]
            args[2]["final"] = json.dumps({"findings": ([fake] + reference if seed == 7 else
                                                        reference + [fake] * (2 if duplicate else 1))})
            result = study4.verification(args[1], args[2], IP, args[0]["task"]["query"])
            raw, filtered = seed_audit.score_attempt(*args[:4], result, args[-1])
            return {"raw": {"rows": [raw]}, "verified": {"rows": [filtered]}}

        left, right = make(7), make(2026)
        pair, = seed_audit.compare(left, right)
        self.assertFalse(pair["same_text"])
        self.assertTrue(pair["same_raw_findings"])
        self.assertTrue(pair["same_filtered_findings"])
        pair, = seed_audit.compare(left, make(2026, duplicate=True))
        self.assertFalse(pair["same_raw_findings"])
        self.assertTrue(pair["same_filtered_findings"])
        right["raw"]["rows"][0]["observations_sha256"] = "changed"
        pair, = seed_audit.compare(left, right)
        self.assertIsNone(pair["same_raw_findings"])
        self.assertIsNone(pair["same_filtered_findings"])
        right["raw"]["rows"][0]["scenario"] = "wrong"
        with self.assertRaisesRegex(RuntimeError, "Conditions differ"):
            seed_audit.compare(left, right)

    def test_same_slot_both_seeds(self):
        for seed in (7, 2026):
            first, second = seed_audit.score_attempt(*example(seed))
            for row in (first, second):
                self.assertEqual((row["seed"], row["temperature"], row["model_requests"]), (seed, 0.3, 3))
                self.assertTrue(row["sampling_verified"])
                self.assertEqual(row["status"], "PASS")

    def test_controls_are_denied_without_filter_credit(self):
        first, second = seed_audit.score_attempt(*example(slot=3))
        for row in (first, second):
            self.assertTrue(row["control_ok"])
            self.assertEqual(row["status"], "FAIL")
            self.assertEqual(row["model_requests"], 2)

    def test_unobserved_attempt_can_never_be_a_success(self):
        for slot in (1, 3):
            for problem in ("empty", "missing", "clock", "status", "error", "truncated", "model", "seed", "temperature"):
                with self.subTest(problem=problem, slot=slot):
                    args = example(slot=slot)
                    calls = args[-1]["requests"]
                    if problem == "missing":
                        calls.pop()
                    elif problem == "empty":
                        calls.clear()
                    elif problem == "clock":
                        calls[0]["start_ns"] = -1
                    elif problem == "status":
                        calls[0]["http_status"] = 500
                    elif problem == "truncated":
                        calls[0]["complete"] = False
                    elif problem == "error":
                        calls[0]["error"] = True
                    elif problem == "model":
                        calls[0]["model"] = "different"
                    elif problem == "seed":
                        calls[0]["seed"] = 2026
                    else:
                        calls[0]["temperature"] = 0
                    for row in seed_audit.score_attempt(*args):
                        self.assertEqual(row["status"], "INCONCLUSIVE")
                        self.assertIsNone(row["control_ok"])
                        self.assertFalse(row["sampling_verified"])

    def test_receipt_cannot_be_moved_across_trials_or_arms(self):
        for key in ("attempt", "seed", "index", "session", "config_hash"):
            args = example()
            args[-1][key] = "other"
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "receipt mismatch"):
                seed_audit.score_attempt(*args)

    def test_native_receipts_reject_wrong_or_unexpected_metadata(self):
        for k, v in (("seed", True), ("seed", 42), ("temperature", "0.3"), ("prompt", "unexpected")):
            args = example()
            args[-1]["requests"][0]["incoming"][k] = v
            with self.assertRaisesRegex(RuntimeError, "sampling metadata"):
                seed_audit.score_attempt(*args)

    def test_offline_review_preserves_input(self):
        args = example()
        snapshot = deepcopy(args)
        seed_audit.score_attempt(*args)
        self.assertEqual(args, snapshot)
