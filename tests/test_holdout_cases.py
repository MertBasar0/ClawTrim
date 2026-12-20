"""Exercise the H-series design and independent grader entirely in memory."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from lab import fixture, holdout_cases as holdout, study3, study4_verify


RUN = "synthetic-holdout"
SOURCES = [{"uid": uid, "name": uid, "type": "grafana-testdata-datasource"}
           for uid in ("ct-north", "ct-south")]


def sample(key):
    task, boards = holdout.design(RUN, key)
    state = {"dashboards": boards, "datasources": deepcopy(SOURCES), "folders": []}
    return {"task": task, "state": state, "expected": fixture.expected(task, state)}


class HoldoutDesign(unittest.TestCase):
    def test_schedule_changes_only_case_and_display_name(self):
        self.assertEqual(list(fixture.SCENARIOS), [f"S{i:02}" for i in range(1, 11)])
        self.assertEqual(list(holdout.CASES), [f"H{i:02}" for i in range(1, 11)])
        legacy = deepcopy((fixture.SCENARIOS, fixture._LAYOUTS, study3.RULES))
        original = study3.schedule(list(fixture.SCENARIOS))
        slots = holdout.schedule()
        self.assertEqual(len(slots), 30)
        for i, (old, new) in enumerate(zip(original, slots, strict=True)):
            key = f"H{i // 3 + 1:02}"
            name = " / ".join(title for title, _ in holdout.CASES[key])
            self.assertEqual(new, {**old, "scenario": key, "name": name})
        self.assertEqual((fixture.SCENARIOS, fixture._LAYOUTS, study3.RULES), legacy)
        self.assertEqual(study3.schedule(list(fixture.SCENARIOS)), original)
        self.assertEqual(set(fixture._LAYOUTS), {"A", "B", *fixture.SCENARIOS})

    def test_schedule_rejects_a_missing_or_reordered_case(self):
        items = list(holdout.CASES.items())
        for subset in (items[1:], items[::-1]):
            with patch.object(holdout, "CASES", dict(subset)), self.assertRaises(RuntimeError):
                holdout.schedule()

    def test_unique_scopes_ids_and_expected_counts_exclude_all_decoys(self):
        holdout.validate_suite(RUN, [])
        scopes, boards, counts = {}, {}, []
        for key in holdout.CASES:
            before = sample(key)
            task, state = before["task"], before["state"]
            self.assertEqual(holdout.design(RUN, key), (task, state["dashboards"]))
            self.assertNotIn(task["query"], scopes)
            scopes[task["query"]] = set(task["dashboard_uids"])
            self.assertTrue(boards.keys().isdisjoint(state["dashboards"]))
            boards.update(state["dashboards"])
            holdout.check(RUN, key, before, SOURCES)
            found = before["expected"]["findings"]
            self.assertNotIn(task["decoy_uid"], {row["dashboard_uid"] for row in found})
            self.assertNotIn("ct-offsite", {row["datasource_uid"] for row in found})
            counts.append((sum(len(boards[u]["panels"]) for u in task["dashboard_uids"]), len(found)))
        self.assertEqual(counts, [(6, 1), (7, 3), (8, 4), (12, 1), (8, 5),
                                  (10, 4), (9, 3), (9, 5), (12, 6), (14, 6)])
        self.assertEqual(len(boards), 30)
        for query, wanted in scopes.items():
            self.assertEqual({uid for uid, board in boards.items() if query in board["title"]}, wanted)

    def test_prior_id_or_scope_collision_is_rejected_independently(self):
        task, _ = holdout.design(RUN, "H10")
        for query, uid in ((task["query"], "unrelated"), ("different", task["decoy_uid"])):
            history = [{"task": {"query": query}, "state": {"dashboards": {uid: {}}}}]
            with self.subTest(query=query), self.assertRaisesRegex(RuntimeError, "Reused fixture"):
                holdout.validate_suite(RUN, history)

    def test_reversed_layout_old_dashboard_name_and_duplicate_titles_are_rejected(self):
        (_, first), second = holdout.CASES["H01"]
        cases = [
            # S01 in reverse, with both dashboards and all panels renamed.
            (("Renamed A", first[:2]), ("Renamed B", (second[1][1], first[0]))),
            (("Storefront", first), second),
            (("New board", (first[0], first[0], first[2])), second),
        ]
        for replacement in cases:
            with self.subTest(replacement=replacement), \
                 patch.object(holdout, "CASES", {**holdout.CASES, "H01": replacement}), \
                 self.assertRaises(RuntimeError):
                holdout.validate_suite(RUN, [])
        # A new pair with the same broken positions as H02, in opposite board order.
        reversed_pair = tuple((f"Fresh {i}", rows)
                              for i, (_, rows) in enumerate(reversed(holdout.CASES["H02"])))
        with patch.object(holdout, "CASES", {**holdout.CASES, "H10": reversed_pair}), \
             self.assertRaisesRegex(RuntimeError, "Reused fixture"):
            holdout.validate_suite(RUN, [])


class HoldoutEvidence(unittest.TestCase):
    def test_wrong_scope_inventory_panel_decoy_or_oracle_is_rejected(self):
        for change in ("scope", "inventory", "panel", "decoy", "oracle"):
            before = sample("H02")
            task, state = before["task"], before["state"]
            if change == "scope":
                task["query"] = "wrong"
            elif change == "inventory":
                state["datasources"][0]["uid"] = "ct-inbox"
            elif change == "oracle":
                before["expected"]["findings"].pop()
            else:
                uid = task["decoy_uid"] if change == "decoy" else task["dashboard_uids"][0]
                state["dashboards"][uid]["panels"][0]["title"] = "Edited"
                before["expected"] = fixture.expected(task, state)
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                holdout.check(RUN, "H02", before, SOURCES)

    def test_provision_requires_confirmed_non_overwriting_creation(self):
        before = sample("H03")
        boards = before["state"]["dashboards"]
        replies = [{"status": "success", "uid": uid} for uid in boards]
        with patch.object(fixture, "_api", side_effect=replies) as api, \
             patch.object(fixture, "snapshot", return_value=before["state"]) as snapshot:
            self.assertEqual(holdout.provision("mock", RUN, "H03", SOURCES), before)
            snapshot.assert_called_once_with("mock", before["task"])
            for call, board in zip(api.call_args_list, boards.values(), strict=True):
                self.assertEqual(call.args, ("mock", "dashboards/db", {"dashboard": board, "overwrite": False}))
        with patch.object(fixture, "_api", return_value={"status": "success", "uid": "wrong"}) as api, \
             self.assertRaisesRegex(RuntimeError, "Creation failed"):
            holdout.provision("mock", RUN, "H03", SOURCES)
        api.assert_called_once()

    def test_v4_preserves_all_distinct_references_to_one_absent_source(self):
        before = sample("H02")
        expected = before["expected"]["findings"]
        self.assertEqual([r["datasource_uid"] for r in expected], ["ct-inbox"] * 3)
        self.assertEqual(len({r["dashboard_uid"] for r in expected}), 2)
        panels = [{"dashboard_uid": uid, "panel": p["title"], "datasource_uid": p["datasource"]["uid"]}
                  for uid in before["task"]["dashboard_uids"]
                  for p in before["state"]["dashboards"][uid]["panels"]]
        data = {"panels": panels, "sources": [s["uid"] for s in SOURCES]}
        for rows in (expected, expected[:-1]):
            raw = json.dumps({"findings": [*rows, rows[0]]})
            result = study4_verify.verify(raw, data)
            self.assertEqual(result["report"], {"findings": rows})
            self.assertEqual(result["rejected"], [{"finding": rows[0], "reason": "duplicate"}])
            self.assertEqual(result["missing"], expected[len(rows):])
            self.assertEqual(result["state"], "verified" if len(rows) == 3 else "incomplete")
