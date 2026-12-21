"""An expiry or a matching hash alone cannot prove a completed handoff."""
import unittest

from lab.history_verify import check_receipt


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.decision = {
            "policy_hash": "base", "version": 11, "added": ["list_dashboard_versions"],
            "ttl": 8, "requested": "2026-12-21T10:00:00Z", "decided": "2026-12-21T10:00:05Z",
            "decision": "approved",
        }
        self.receipt = {
            "started": "2026-12-21T10:00:05Z", "granted": "2026-12-21T10:00:06Z",
            "revoked": "2026-12-21T10:00:09Z", "ttl": 8, "reason": "completed",
            "version": 12, "policy_hash": "elevated", "restored_hash": "base",
            "restored_version": 13, "revoke_at_ms": 3000, "rollback_ms": 1000,
        }
        self.policies = [{"hash": value, "version": index} for index, value in
                         enumerate(("base", "elevated", "base"), 11)]

    def test_match_grant_and_restore_versions(self):
        check_receipt(self.decision, self.receipt, *self.policies, "completed")
        for mutation in ({"version": 10}, {"policy_hash": "base"}, {"restored_version": 11},
                         {"restored_hash": "other"}, {"reason": "task-error"}, {"rollback_ms": -1}, {"rollback_ms": 780},
                         {"revoke_at_ms": 8001}, {"granted": "2026-12-21T09:59:00Z"}):
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                check_receipt(self.decision, self.receipt | mutation, *self.policies, "completed")

    def test_expiry_must_include_the_watchdog_deadline(self):
        receipt = self.receipt | {"reason": "expired", "revoked": "2026-12-21T10:00:14Z"}
        with self.assertRaises(RuntimeError):
            check_receipt(self.decision, receipt, *self.policies, "expired")
        check_receipt(self.decision, receipt | {"revoke_at_ms": 8000}, *self.policies, "expired")

    def test_reject_changed_or_denied_request(self):
        for mutation in ({"decision": "declined"}, {"added": ["search_folders"]},
                         {"version": 12}, {"policy_hash": "other"}, {"ttl": 9}):
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                check_receipt(self.decision | mutation, self.receipt, *self.policies, "completed")

    def test_utc_correction_does_not_change_measured_lease(self):
        decision = self.decision | {"source": "dashboard"}
        stamps = {"started": 10.0, "granted": 10.8, "revoking": 13.0, "revoked": 14.0}
        record = self.receipt | {
            "revoking": "2026-12-21T10:00:07.477Z",
            "revoked": "2026-12-21T10:00:08.477Z",
            "monotonic": stamps,
        }
        check_receipt(decision, record, *self.policies, "completed")
        for mutation in ({"rollback_ms": 477}, {"revoke_at_ms": 2477},
                         {"monotonic": stamps | {"revoked": 12.9}},
                         {"monotonic": stamps | {"started": float("nan")}},
                         {"revoking": "2026-12-21T10:00:09Z"}):
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                check_receipt(decision, record | mutation, *self.policies, "completed")

    def test_dashboard_requires_watchdog_timestamps(self):
        for source in ("dashboard", "dashboard-test"):
            with self.assertRaises(RuntimeError):
                check_receipt(self.decision | {"source": source}, self.receipt, *self.policies, "completed")
