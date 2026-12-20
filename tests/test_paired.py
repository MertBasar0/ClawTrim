"""Synthetic offline tests for the prespecified two-method study."""
from collections import Counter
import unittest

from lab import paired, paired_audit, study, study2
from test_study2_audit import example, IP


CASES = ["S03", "S04", "S07", "S08", "S09", "S10"]


def turn(index):
    before, record, meta = example(1, reversed_time=True)
    job = paired.schedule(CASES)[index - 1]
    method = job["method"]
    prompt, version, cmds = paired.spec(method, IP, before["task"]["query"])
    meta.update(prompt=prompt, prompt_version=version)
    meta["tools"]["calls"] = len(cmds)
    record.update(job=job, attempt=1)
    event = record["exec"]
    event.pop("command")
    event["commands"] = [{"id": str(i), "command": cmd, "host": "sandbox", "exit_code": 0}
                         for i, cmd in enumerate(cmds)]
    event["seq"] = [[5 + 2*i, 6 + 2*i] for i in range(len(cmds))]
    return before, record, meta


class Pairing(unittest.TestCase):
    def test_repeat_requires_same_grants_and_full_triple(self):
        def row(arm, names):
            return {"scenario": "S10", "arm": arm, "removed": None, "policy_hash": arm, "status": "FAIL",
                    "comparison": {"extra": [{"dashboard_uid": uid, "panel": "Errors", "datasource_uid": "a"}
                                             for uid in names]}}
        before = [row("wide", ["public"]), row("minimum", ["internal"])]
        new = [row("wide", ["public", "internal"]), row("minimum", ["public"])]
        paired_audit.recurrence(new, before)
        self.assertEqual([(r["repeated_v2_fp"], r["new_fp"]) for r in new], [(1, 1), (0, 1)])
        new[0]["policy_hash"] = "stale"
        with self.assertRaises(RuntimeError):
            paired_audit.recurrence(new, before)

    def test_adjacent_matched_pairs_and_first_method_balance(self):
        jobs = paired.schedule(CASES)
        self.assertEqual(len(jobs), 24)
        self.assertEqual(len({(j["scenario"], j["arm"], j["method"]) for j in jobs}), 24)
        self.assertEqual(set(Counter((j["arm"], j["method"]) for j in jobs[::2]).values()), {3})
        for a, b in zip(jobs[::2], jobs[1::2]):
            self.assertEqual(a["scenario"], b["scenario"])
            self.assertEqual(a["grants"], b["grants"])
            self.assertNotEqual(a["method"], b["method"])
        for method, module in [("V1", study), ("V2", study2)]:
            prompt, _, _ = paired.spec(method, IP, "CT")
            self.assertEqual(prompt, module.message(IP, "CT"))

    def test_paired_evidence_and_false_positive(self):
        rows = []
        for i in (1, 2):
            before, r, m = turn(i)
            rows.append(paired_audit.score(before, r, m, IP))
            self.assertEqual(rows[-1]["status"], "PASS")
            self.assertTrue(rows[-1]["clock_warning"])
        self.assertEqual(paired_audit.compare(rows)[0]["outcome"], "both_pass")
        m["final"] = '{"findings":[{"dashboard_uid":"y","panel":"Requests","datasource_uid":"y"},' \
                     '{"dashboard_uid":"x","panel":"Requests","datasource_uid":"x"}]}'
        rows[1] = paired_audit.score(before, r, m, IP)
        self.assertEqual(paired_audit.compare(rows)[0]["outcome"], "V1_only")
        self.assertEqual(len(rows[1]["comparison"]["extra"]), 1)
        rows[1]["data_digest"] = "changed"
        self.assertEqual(paired_audit.compare(rows)[0]["outcome"], "inconclusive")
        rows[1]["policy_hash"] = "changed"
        with self.assertRaises(RuntimeError):
            paired_audit.compare(rows)

    def test_same_gates_for_both_methods(self):
        for i in (1, 2):
            for failure in ("prompt", "command", "seq", "hash", "order", "clock", "data"):
                with self.subTest(method=i, failure=failure):
                    before, r, m = turn(i)
                    if failure == "prompt":
                        m["prompt"] = turn(3-i)[2]["prompt"]
                    if failure == "command":
                        r["exec"]["commands"][0]["host"] = "other"
                    if failure == "seq":
                        r["exec"]["seq"][0].reverse()
                    if failure == "hash":
                        r["effective"]["hash"] = "different"
                    if failure == "order":
                        r["supervisor"].reverse()
                    if failure == "clock":
                        r["end"]["monotonic_ns"] -= 725_000_000
                    if failure == "data":
                        r["exec"]["result"]["sources"] = []
                    row = paired_audit.score(before, r, m, IP)
                    self.assertEqual(row["status"], "INCONCLUSIVE")
                    self.assertTrue(row["evidence_error"])

    def test_only_absent_sessions_can_be_relaunched_once(self):
        failed = {"attempt": 1, "supervisor": ["CONFIG:LOADED"],
                  "errors": [["agent", "CalledProcessError"]]}
        self.assertTrue(paired.can_relaunch(failed, set()))
        self.assertFalse(paired.can_relaunch(failed, {"already_created"}))
        for field, changed in (("attempt", 2), ("session", "started"), ("exec", {"x": 1})):
            self.assertFalse(paired.can_relaunch({**failed, field: changed}, set()))
