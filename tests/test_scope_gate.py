"""Exercise the isolated dashboard grant without a running MCP server."""
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Barrier
import unittest
from unittest.mock import patch

from lab.scope_gate import Grant, HISTORY, admit, unique
from lab.scope_verify import check_gate


A = "ct-012345abcdef"
B = "ct-fedcba543210"


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.grant = Grant()

    def test_closed_by_default_and_after_revocation(self):
        for args in ({}, {"uid": A}):
            self.assertEqual(self.grant.take(args), "closed")
        self.grant.arm(A, 90)
        self.assertEqual(Grant().take({"uid": A}), "closed")
        self.grant.close()
        self.assertEqual(self.grant.take({"uid": A}), "closed")
        self.grant.arm(B, 30)
        self.assertEqual(self.grant.take({"uid": A}), "wrong-uid")
        self.assertEqual(self.grant.take({"uid": B}), "allow")

    def test_invalid_grants_keep_gate_closed(self):
        invalid = [(uid, 30) for uid in (None, "", A[:-1], A + "0", A.upper(), A + "\n", "ct-zzzzzzzzzzzz")]
        invalid += [(A, seconds) for seconds in (None, True, 0, -1, 91, 1.5, "30")]
        for uid, seconds in invalid:
            with self.subTest(uid=uid, seconds=seconds):
                with self.assertRaises(ValueError):
                    self.grant.arm(uid, seconds)
                self.assertEqual(self.grant.take({"uid": A}), "closed")

    def test_wrong_target_and_invalid_arguments_never_consume_access(self):
        self.grant.arm(A, 30)
        for expected in ("allow", "spent"):
            self.assertEqual(self.grant.take({"uid": B}), "wrong-uid")
            for args in ({}, {"uid": None}, {"uid": 3}, {"uid": [A]}, {"uid": A[:-1]},
                         {"uid": A + "\n"}, {"uid": A, "limit": 1}):
                with self.subTest(args=args, expected=expected):
                    self.assertEqual(self.grant.take(args), "invalid-arguments")
            self.assertEqual(self.grant.take({"uid": A}), expected)

    def test_an_existing_grant_cannot_be_replaced_or_replenished(self):
        self.grant.arm(A, 30)
        for expected in ("allow", "spent"):
            with self.assertRaises(ValueError):
                self.grant.arm(B, 90)
            self.assertEqual(self.grant.take({"uid": A}), expected)
        self.grant.close()
        self.grant.arm(A, 30)
        self.assertEqual(self.grant.take({"uid": A}), "allow")

    @patch("lab.scope_gate.time.monotonic")
    def test_deadline_is_exclusive_and_checked_before_arguments(self, clock):
        clock.return_value = 100.0
        self.grant.arm(A, 1)
        clock.return_value = 100.999
        self.assertEqual(self.grant.take({"uid": B}), "wrong-uid")
        clock.return_value = 101.0
        for args in ({}, {"uid": B}, {"uid": A}):
            self.assertEqual(self.grant.take(args), "expired")

    def test_concurrent_use_has_exactly_one_winner(self):
        barrier = Barrier(12, timeout=5)

        def take(_):
            barrier.wait()
            return self.grant.take({"uid": A})

        self.grant.arm(A, 30)
        with ThreadPoolExecutor(max_workers=barrier.parties) as pool:
            results = list(pool.map(take, range(barrier.parties)))
        self.assertCountEqual(results, ["allow"] + ["spent"] * (barrier.parties - 1))
        self.assertEqual(self.grant.take({"uid": A}), "spent")

    def test_exit_racing_admission_cannot_report_unused_and_allow(self):
        # In either lock order the receipt and the observed result must agree.
        with ThreadPoolExecutor(max_workers=2) as pool:
            for _ in range(20):
                barrier = Barrier(2, timeout=3)
                self.grant.arm(A, 30)

                def take():
                    barrier.wait()
                    return self.grant.take({"uid": A})

                read = pool.submit(take)
                barrier.wait()
                outcome = self.grant.close(only_unused=True)
                if outcome["spent"]:
                    self.assertEqual(read.result(), "allow")
                    self.assertEqual(self.grant.take({"uid": A}), "spent")
                    self.assertTrue(self.grant.close()["spent"])
                else:
                    self.assertEqual(read.result(), "closed")
                    self.assertEqual(outcome["events"], [])
                    self.assertIsNone(self.grant.close())

    def test_only_one_unambiguous_history_call_can_consume_the_ticket(self):
        self.grant.arm(A, 30)
        call = dict(jsonrpc="2.0", method="tools/call", params=dict(name=HISTORY, arguments={"uid": A}), id=1)
        for invalid in ([call, call], {}, {**call, "id": True}, {**call, "method": "unknown"},
                        {**call, "params": {**call["params"], "extra": 0}},
                        {**call, "params": {"name": "create_folder", "arguments": {}}}):
            self.assertNotEqual(admit(invalid, self.grant), "allow")
        with self.assertRaises(ValueError):
            json.loads('{"uid":"ct-012345abcdef","uid":"ct-fedcba543210"}', object_pairs_hook=unique)
        self.assertEqual(admit(call, self.grant), "allow")
        self.assertEqual(admit({**call, "id": 2}, self.grant), "spent")

    def test_decision_times_bound_to_same_approval_and_client_intervals(self):
        receipt = {"monotonic": {"granted": 1, "revoking": 5}}
        requests = [{"sent": 2_000_000_000, "finished": 4_000_000_000}]
        expected = [(A, "allow", requests)]
        event = {"uid": A, "at": 3, "result": "allow"}
        grant = {"uid": A, "started": 2, "until": 32, "closed": 4, "events": [event]}
        check_gate(grant, A, expected, receipt)
        for bad in ({"uid": B}, {"closed": 6}, {"until": 31}, {"events": [{**event, "at": 4.1}]},
                    {"events": [{**event, "result": "spent"}]}, {"events": [{**event, "uid": B}]}):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                check_gate({**grant, **bad}, A, expected, receipt)
