"""Exercise the V5 evidence gates and independent grading without a model or DB."""
import json
import unittest

from lab import seed_audit, study4, v5_audit, v5_review
from test_seed_audit import example


def synthetic(reply=None):
    before, record, meta, plan, _, receipt = example()
    plan["review_config_sha256"] = "d" * 64
    meta["final"] = '{"findings":[]}'
    first = study4.verification(record, meta, plan["ip"], before["task"]["query"])
    raw, checked = seed_audit.score_attempt(before, record, meta, plan, first, receipt)
    raw.update(review_file="review.json")
    data = record["exec"]["result"]
    prompt = v5_review.prompt(data)
    if reply is None:
        reply = json.dumps(before["expected"])
    end = record["end"]["monotonic_ns"]
    call = dict(receipt["requests"][0], no_tools=True, prompt_sha256=v5_review.text_hash(prompt),
                start_ns=end+2, response_ns=end+3)
    review = dict(receipt, triggered=True, requests=[call], seed=7, raw_text=reply,
                  prompt=prompt, observations_sha256=first["observations_sha256"],
                  config_hash=plan["review_config_sha256"], key_sha256="a"*64,
                  no_new_decisions=True, same_runtime=True, config_restored=True,
                  model=meta["model"], provider="ollama", tools={}, sandbox=meta["sandbox"],
                  stop="stop", turns=1, duration_ms=200, request_attempts=1, start={"monotonic_ns": end+1},
                  end={"monotonic_ns": end+4})
    entry = dict(first_sha256=first["raw_sha256"], review_matched=True,
                 review_prompt_sha256=v5_review.text_hash(prompt), review_sha256=v5_review.text_hash(reply))
    return [before, record, first, raw, checked, plan, review, v5_review.final(first, data, reply), entry]


class Audit(unittest.TestCase):
    def test_claims_require_real_review_evidence(self):
        args = synthetic()
        review, final = v5_audit.grade_review(*args)
        self.assertEqual([args[3]["status"], args[4]["status"], review["status"], final["status"]],
                         ["FAIL", "FAIL", "PASS", "PASS"])
        self.assertEqual(final["added"], args[0]["expected"]["findings"])
        args[-1]["review_matched"] = False
        second, final = v5_audit.grade_review(*args)
        self.assertEqual((second["status"], final["status"]), ("INCONCLUSIVE", "INCONCLUSIVE"))
        self.assertEqual(final["added"], [])

    def test_refuse_unplanned_inference_changed_source_or_invented_claim(self):
        for field, value in [("request_attempts", 2), ("tools", {"calls": 1}), ("same_runtime", False),
                             ("no_new_decisions", False), ("prompt", "oracle"), ("triggered", False),
                             ("observations_sha256", "b"*64)]:
            args = synthetic()
            args[6][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                v5_audit.grade_review(*args)
        args = synthetic()
        args[7]["result"]["report"]["findings"].append({"panel": "not claimed"})
        with self.assertRaises(RuntimeError):
            v5_audit.grade_review(*args)

    def test_wrong_or_malformed_review_gets_no_credit(self):
        for reply in ('{"findings":[]}', 'invalid'):
            checked, result = v5_audit.grade_review(*synthetic(reply))
            self.assertEqual((checked["status"], result["status"]), ("FAIL", "FAIL"))
            self.assertEqual(result["added"], [])
