import itertools
import json
import unittest

from lab.optimizer import optimize


def verdict(passed):
    return {"status": "PASS" if passed else "FAIL"}


class OptimizerTests(unittest.TestCase):
    def test_exhaustive_six_tools_and_fresh_ablation_restoration(self):
        tools = ["search", "panels", "sources", "summary", "versions", "folders"]
        required = {"search", "panels", "sources"}
        observed = []

        def score(grants, stage):
            observed.append((grants, stage))
            return {**verdict(required.issubset(grants)), "policy_hash": str(grants)}

        result = optimize(reversed(tools), score, exhaustive=True)
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["minimum"], sorted(required))
        self.assertEqual(result["proof"]["subset_space"], 64)
        self.assertEqual(result["proof"]["unique_subsets"], 64)
        self.assertEqual(result["proof"]["smaller_subsets"], 22)
        self.assertTrue(result["proof"]["all_smaller_failed"])
        expected = {g for k in range(7) for g in itertools.combinations(sorted(tools), k)}
        self.assertEqual({grants for grants, _ in observed[:64]}, expected)
        self.assertEqual(observed[0], (tuple(sorted(tools)), "baseline"))
        self.assertEqual(observed[64], (tuple(sorted(required)), "restore"))
        self.assertEqual(len(observed), 71)
        for row in result["proof"]["necessity"]:
            self.assertTrue(row["verified"])
            reduced = tuple(sorted(required - {row["removed"]}))
            self.assertEqual(observed[row["ablation_trial"] - 1], (reduced, "ablation"))
            self.assertEqual(observed[row["restore_trial"] - 1], (tuple(sorted(required)), "restore"))
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_cardinality_first_search_handles_non_monotonic_workflows(self):
        # Removing any single grant fails. Removing a pair can succeed.
        def score(grants, stage):
            return verdict(grants in [("a", "b", "c"), ("b",), ("c",)])

        result = optimize(["c", "a", "b"], score)
        self.assertEqual(result["minimum"], ["b"])
        self.assertEqual(result["proof"]["unique_subsets"], 4)
        self.assertEqual(
            [t["grants"] for t in result["trials"]],
            [["a", "b", "c"], [], ["a"], ["b"], [], ["b"]],
        )

    def test_empty_minimum_gets_confirmed(self):
        for tools in ([], ["a", "b"]):
            with self.subTest(tools=tools):
                result = optimize(tools, lambda g, s: verdict(True))
                self.assertEqual(result["minimum"], [])
                self.assertEqual(result["proof"]["necessity"], [])
                self.assertEqual(result["trials"][-1]["stage"], "restore")

    def test_all_three_tool_truth_tables_with_a_working_baseline(self):
        subsets = [g for n in range(4) for g in itertools.combinations("abc", n)]
        for bits in range(128):
            successful = {g for i, g in enumerate(subsets) if (bits | 128) & (1 << i)}
            for exhaustive in (True, False):
                result = optimize(["c", "b", "a"], lambda g, s: verdict(g in successful),
                                  exhaustive=exhaustive)
                self.assertEqual(result["status"], "VERIFIED")
                expected = min(successful, key=lambda g: (len(g), g))
                self.assertEqual(tuple(result["minimum"]), expected)
                self.assertEqual(result["trials"][-1]["grants"], list(expected))

    def test_only_full_baseline_succeeds(self):
        result = optimize(["a", "b"], lambda g, s: verdict(len(g) == 2))
        self.assertEqual(result["minimum"], ["a", "b"])
        self.assertEqual(result["proof"]["minimum_trial"], 1)
        self.assertEqual(result["proof"]["smaller_subsets"], 3)
        self.assertEqual(len(result["proof"]["necessity"]), 2)

    def test_failed_baseline_stops_before_search(self):
        result = optimize(["a"], lambda g, s: verdict(False))
        self.assertEqual(result["status"], "BASELINE_FAILED")
        self.assertIsNone(result["minimum"])
        self.assertEqual(len(result["trials"]), 1)

    def test_unreliable_search_never_yields_a_deployable_policy(self):
        for value in (None, True, {}, {"status": "ERROR"}, {"status": "INCONCLUSIVE"},
                      {"status": "FAIL", "score": float("nan")}, {"status": "PASS", "details": {1}}):
            with self.subTest(value=value):
                result = optimize(["a"], lambda g, s: verdict(True) if s == "baseline" else value)
                self.assertEqual(result["status"], "INCONCLUSIVE")
                self.assertIsNone(result["minimum"])
                self.assertEqual(len(result["trials"]), 2)
                json.dumps(result, allow_nan=False)

    def test_exception_keeps_partial_evidence_without_leaking_error_text(self):
        def score(grants, stage):
            if stage == "ablation":
                raise TimeoutError("private details")
            return verdict(bool(grants))
        result = optimize(["a"], score)
        self.assertEqual(result["status"], "INCONCLUSIVE")
        self.assertIsNone(result["minimum"])
        self.assertIn("TimeoutError", json.dumps(result))
        self.assertNotIn("private details", json.dumps(result))

    def test_inconsistent_ablation_or_restoration_fails_closed(self):
        for broken in ("ablation", "restore"):
            for status in ("flipped", "INCONCLUSIVE"):
                with self.subTest(broken=broken, status=status):
                    def score(grants, stage):
                        if stage == broken:
                            if status == "flipped":
                                return verdict(not grants)
                            return {"status": status}
                        return verdict(bool(grants))
                    result = optimize(["a", "b"], score)
                    self.assertEqual(result["status"], "INCONCLUSIVE")
                    self.assertFalse(result["proof"]["necessity"][-1]["verified"])
                    self.assertIsNone(result["minimum"])
                    self.assertEqual(result["trials"][-1]["stage"], broken)

    def test_hash_or_outcome_drift_is_inconclusive(self):
        for mode in ("changed_hash", "same_hash", "different_output"):
            with self.subTest(mode=mode):
                def score(grants, stage):
                    digest = str(grants)
                    if mode == "changed_hash" and stage == "restore":
                        digest += "-changed"
                    if mode == "same_hash":
                        digest = "constant"
                    return {
                        **verdict("a" in grants), "policy_hash": digest,
                        "outcome": [2] if mode == "different_output" and stage == "restore" else [1],
                    }
                result = optimize(["a"], score)
                self.assertEqual(result["status"], "INCONCLUSIVE")
                self.assertIsNone(result["minimum"])
                self.assertIn("conflict", result["trials"][-1])

    def test_tied_minimum_prefers_existing_grants(self):
        for exhaustive in (False, True):
            result = optimize(["a", "b"], lambda g, s: verdict(bool(g)),
                              previous=["b", "retired"], exhaustive=exhaustive)
            self.assertEqual(result["status"], "VERIFIED")
            self.assertEqual(result["minimum"], ["b"])
            self.assertEqual(result["regression"]["removed"], ["retired"])

            # Plain lexicographic ordering would incorrectly flag (a, z) as
            # a regression before discovering the permitted pair (b, c).
            result = optimize(
                ["a", "b", "c", "z"],
                lambda g, s: verdict({"b", "c"} <= set(g) or {"a", "z"} <= set(g)),
                previous=["a", "b", "c"], exhaustive=exhaustive,
            )
            self.assertEqual(result["minimum"], ["b", "c"])

    def test_permission_regression_requires_review_even_if_total_shrinks(self):
        result = optimize(["a", "b", "c"], lambda g, s: verdict("c" in g), previous=["a", "b"])
        self.assertEqual(result["status"], "REGRESSION")
        self.assertEqual(result["regression"]["added"], ["c"])
        self.assertEqual(result["proof"]["candidate"], ["c"])
        self.assertIsNone(result["minimum"])

    def test_reused_callback_object_cannot_modify_past_trials(self):
        shared = {"status": "PASS", "history": []}
        def score(grants, stage):
            shared["history"].append(stage)
            return shared
        result = optimize(["a"], score)
        self.assertEqual(result["trials"][0]["evidence"]["history"], ["baseline"])

    def test_reject_ambiguous_names_before_any_request(self):
        for invalid in ("a", ["foo", "foo"], [""], ["*"], [None], ["a\nb"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                optimize(invalid, lambda g, s: self.fail("Should not evaluate"))


if __name__ == "__main__":
    unittest.main()
