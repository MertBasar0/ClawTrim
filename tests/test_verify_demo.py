"""Check score replay and altered public evidence before the final digest check."""
import unittest

from lab import verify_demo as demo


class DemoTests(unittest.TestCase):
    def setUp(self):
        self.data = demo.load()
        self.rows = self.data["sessions"]

    def test_recorded_outcomes(self):
        totals = demo.verify(self.data)
        self.assertEqual(totals["wide"], (24, 37, 37))
        self.assertEqual(totals["minimum"], (26, 38, 40))
        self.assertEqual(totals["controls"], {demo.SOURCES: 16, demo.SEARCH: 12, demo.PANELS: 12})
        self.assertCountEqual(totals["exceptions"], [
            ("H07", 2026, "FAIL"), ("G08", 7, "INCONCLUSIVE"), ("G10", 2026, "FAIL")
        ])

    def test_public_decisions_and_frozen_sources(self):
        self.assertEqual(demo.check_sources(self.data), {"allow": 404, "deny": 40})

    def test_missing_cell_and_duplicate_transcript(self):
        self.rows[0]["transcript"] = self.rows[1]["transcript"]
        with self.assertRaisesRegex(ValueError, "Duplicate transcript"):
            demo.verify(self.data)
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "Incomplete session matrix"):
            demo.verify(self.data)

    def test_wrong_access_decision(self):
        control = self.rows[8]
        self.assertEqual(control["calls"][1], [demo.PANELS, "deny"])
        control["calls"][1][1] = "allow"
        with self.assertRaisesRegex(ValueError, "MCP decisions"):
            demo.verify(self.data)

    def test_successful_response_cannot_confirm_a_block(self):
        self.rows[8]["http"] = 200
        with self.assertRaisesRegex(ValueError, "HTTP status"):
            demo.verify(self.data)

    def test_source_must_be_absent(self):
        self.data["cases"]["H03"]["observations"]["sources"].append("ct-north-1")
        with self.assertRaisesRegex(ValueError, "H03 reference"):
            demo.verify(self.data)

    def test_missing_review_cannot_earn_credit(self):
        recovered = self.rows[7]
        self.assertEqual(recovered["status"], ["FAIL", "FAIL", "PASS", "PASS"])
        recovered["second"] = None
        with self.assertRaisesRegex(ValueError, "Final answer"):
            demo.verify(self.data)

    def test_inconclusive_cannot_be_counted_as_a_success(self):
        row = next(r for r in self.rows if r["reason"] == "incomplete_evidence")
        row["status"][3] = "PASS"
        with self.assertRaisesRegex(ValueError, "Grade or exception"):
            demo.verify(self.data)

    def test_receipts_are_pinned(self):
        self.data["runs"][0]["ledger"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "dataset digest"):
            demo.verify(self.data)
