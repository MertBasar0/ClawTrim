"""Synthetic checks of the one-shot observation-only V5 review."""
import json
import unittest
from unittest.mock import patch

from lab import study4_verify, v5_review as v5


def report(*rows):
    return json.dumps({"findings": list(rows)})


class Review(unittest.TestCase):
    def setUp(self):
        self.x, self.y, self.z = [
            dict(dashboard_uid=d, panel="pressure", datasource_uid=s)
            for d, s in (("a", "lost"), ("b", "lost"), ("c", "live"))]
        self.obs = {"panels": [self.x, self.y, self.z], "sources": ["live"]}
        self.first = study4_verify.verify(report(self.x, self.z), self.obs)
        self.record = {"session": "fresh", "job": {"arm": "minimum"}, "runtime_verified": True}

    def test_only_sampled_genuine_partial_diagnoses(self):
        self.assertTrue(v5.eligible(self.record, self.first, True))
        self.assertFalse(v5.eligible(self.record, self.first, False))
        for change in [{"session": None}, {"errors": ["timeout"]}, {"runtime_verified": False},
                       {"job": {"arm": "control"}}]:
            self.assertFalse(v5.eligible({**self.record, **change}, self.first, True))
        for first in [study4_verify.abstain("invalid"), study4_verify.abstain("control"),
                      study4_verify.verify(report(self.x, self.y, self.z), self.obs)]:
            self.assertFalse(v5.eligible(self.record, first, True))

    def test_merge_uses_claims_from_both_answers_once(self):
        out = v5.final(self.first, self.obs, report(self.y, self.y, self.z))
        self.assertEqual(out["added"], [self.y])
        self.assertEqual(out["result"]["report"], {"findings": [self.x, self.y]})
        self.assertEqual(out["result"]["state"], "verified")
        self.assertEqual(out["review"]["state"], "incomplete")
        self.assertEqual(len(out["result"]["rejected"]), 3)
        self.assertEqual(self.first["missing"], [self.y])

    def test_missing_never_filled_from_oracle_or_diagnostics(self):
        for reply in (report(self.x, self.z), report(), "invalid", None, report(dict(self.y, panel="noise"))):
            result = v5.final(self.first, self.obs, reply)
            self.assertEqual(result["added"], [])
            self.assertEqual(result["result"]["missing"], [self.y])
        result = v5.final(self.first, self.obs, report(self.y), trusted=False)
        self.assertEqual(result["result"]["state"], "unavailable")
        self.assertEqual(result["added"], [])

    def test_no_tool_no_answer_key_and_no_second_inference(self):
        prompt = v5.prompt(self.obs)
        self.assertEqual(json.loads(prompt.splitlines()[-1]), self.obs)
        self.assertNotIn('"missing"', prompt)
        self.assertNotIn("allow", v5.config(7)["tools"])
        self.assertEqual(v5.config(7)["tools"]["deny"], ["*"])
        req = {"model": "gpt-oss:20b", "messages": [{"role": "user", "content": prompt}]}
        guard = v5.SingleRequest(prompt)
        _, event = guard(json.dumps(req).encode(), 7)
        self.assertTrue(event["no_tools"])
        with self.assertRaises(RuntimeError):
            guard(json.dumps(req).encode(), 7)
        for variant in (dict(req, tools=["exec"]), dict(req, messages=[dict(role="user", content="other")])):
            with self.assertRaises(RuntimeError):
                v5.SingleRequest(prompt)(json.dumps(variant).encode(), 7)

    def test_no_review_for_negative_controls(self):
        with patch.object(v5, "invoke", side_effect=AssertionError):
            result = v5.final(study4_verify.abstain("control"), {}, report(self.y))
            self.assertIsNone(result["review"])
            self.assertEqual(result["result"]["state"], "control")
