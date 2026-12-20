"""Exercise the G-series preparation without agent, service, or network access."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from lab import fixture, holdout_cases, study4_verify, v5_fresh_cases as fresh


RUN = "prospective"
SOURCES = [{"uid": uid, "name": uid, "type": "grafana-testdata-datasource"}
           for uid in ("ct-north", "ct-south")]


def sample(case, suite=fresh):
    task, boards = suite.design(RUN, case)
    state = {"dashboards": boards, "datasources": deepcopy(SOURCES), "folders": []}
    return {"task": task, "state": state, "expected": fixture.expected(task, state)}


def panels(before):
    for uid in before["task"]["dashboard_uids"]:
        for p in before["state"]["dashboards"][uid]["panels"]:
            yield {"dashboard_uid": uid, "panel": p["title"], "datasource_uid": p["datasource"]["uid"]}


class FreshDesign(unittest.TestCase):
    def test_identical_protocol_and_order_with_fresh_cases(self):
        slots = fresh.schedule()
        self.assertEqual(len(slots), 30)
        self.assertEqual(list(fresh.CASES), [f"G{i:02}" for i in range(1, 11)])
        for i, (old, new) in enumerate(zip(holdout_cases.schedule(), slots, strict=True)):
            key = f"G{i // 3 + 1:02}"
            name = " / ".join(title for title, _ in fresh.CASES[key])
            self.assertEqual(new, {**old, "scenario": key, "name": name})
        keys = list(fresh.CASES.items())
        for bad in (keys[1:], keys[::-1]):
            with patch.object(fresh, "CASES", dict(bad)), self.assertRaises(RuntimeError):
                fresh.schedule()

    def test_novelty_counts_and_oracle(self):
        old = [sample(key, holdout_cases) for key in holdout_cases.CASES]
        fresh.validate_suite(RUN, old)
        queries, dashboards, tally = {}, {}, []
        for key, historical in zip(fresh.CASES, old, strict=True):
            before = sample(key)
            fresh.check(RUN, key, before, SOURCES)
            refs = list(panels(before))
            wanted = before["expected"]["findings"]
            self.assertEqual(len(refs), len(list(panels(historical))))
            self.assertEqual(len(wanted), len(historical["expected"]["findings"]))
            self.assertNotIn("ct-bench", {r["datasource_uid"] for r in wanted})
            self.assertNotIn(before["task"]["decoy_uid"], {r["dashboard_uid"] for r in wanted})
            self.assertEqual(fresh.design(RUN, key), (before["task"], before["state"]["dashboards"]))
            queries[before["task"]["query"]] = set(before["task"]["dashboard_uids"])
            dashboards.update(before["state"]["dashboards"])
            tally.append((len(refs), len(wanted)))
        self.assertEqual(tally, [(6, 1), (7, 3), (8, 4), (12, 1), (8, 5),
                                 (10, 4), (9, 3), (9, 5), (12, 6), (14, 6)])
        self.assertEqual((len(queries), len(dashboards)), (10, 30))
        for scope, uids in queries.items():
            self.assertEqual({uid for uid, board in dashboards.items() if scope in board["title"]}, uids)

    def test_new_panel_titles_and_absent_sources(self):
        historical = [sample(k, holdout_cases) for k in holdout_cases.CASES]
        old_names = {title for layout in fixture._LAYOUTS.values() for _, titles, _ in layout for title in titles}
        old_names.update(row["panel"] for before in historical for row in panels(before))
        old_missing = {r["datasource_uid"] for before in historical for r in before["expected"]["findings"]}
        for key in fresh.CASES:
            before = sample(key)
            self.assertTrue(old_names.isdisjoint(r["panel"] for r in panels(before)))
            self.assertTrue(old_missing.isdisjoint(r["datasource_uid"] for r in before["expected"]["findings"]))

    def test_old_dashboard_names_shapes_and_ambiguous_panels(self):
        (title, rows), other = fresh.CASES["G01"]
        replacements = [
            (("Public API", rows), other), (("Mail relay", rows), other),
            (("Calibration bench", rows), other),
            ((title, (rows[0], (rows[0][0], rows[1][1]))), other),
            ((title, rows + (("Peak flow", fresh.N),)), other),
            # Reversed S01, with fresh names and source spelling.
            (("Fresh 1", (("First", fresh.N), ("Second", fresh.S))), (title, rows)),
            # Reversed H01, with fresh names and exactly G01's target counts.
            tuple((f"Fresh {i}", p) for i, (_, p) in enumerate(reversed(holdout_cases.CASES["H01"]))),
        ]
        for pair in replacements:
            with self.subTest(pair=pair), patch.dict(fresh.CASES, {"G01": pair}), self.assertRaises(RuntimeError):
                fresh.validate_suite(RUN, [])

    def test_independent_history_collisions(self):
        task, boards = fresh.design(RUN, "G06")
        for attr in ("query", "outside", "board", "name", "shape"):
            before = sample("H01", holdout_cases)
            data = before["state"]["dashboards"]
            first, second = before["task"]["dashboard_uids"]
            if attr == "query":
                before["task"]["query"] = task["query"]
            elif attr == "outside":
                data[first]["title"] = boards[task["decoy_uid"]]["title"].split()[0] + " Existing"
            elif attr == "board":
                data[task["decoy_uid"]] = data.pop(before["task"]["decoy_uid"])
            elif attr == "name":
                data[first]["title"] = "CTother Dryer outlet"
            else:
                for old, new in zip((first, second), reversed(task["dashboard_uids"]), strict=True):
                    data[old]["panels"] = boards[new]["panels"]
            with self.subTest(attr=attr), self.assertRaises(RuntimeError):
                fresh.validate_suite(RUN, [before])


class FreshEvidence(unittest.TestCase):
    def test_frozen_filter_preserves_precise_unicode_and_repeated_source_references(self):
        for key in fresh.CASES:
            before = sample(key)
            expected = before["expected"]["findings"]
            observations = {"panels": list(panels(before)), "sources": [s["uid"] for s in SOURCES]}
            answer = json.dumps(before["expected"], ensure_ascii=False)
            result = study4_verify.verify(answer, observations)
            self.assertEqual(result["state"], "verified")
            self.assertEqual(result["report"], before["expected"])
            missing = study4_verify.verify(json.dumps({"findings": expected[1:]}), observations)
            self.assertEqual(missing["state"], "incomplete")
            self.assertEqual(missing["missing"], expected[:1])
        self.assertIn("Air (°F)", [f["panel"] for f in sample("G06")["expected"]["findings"]])
        self.assertEqual([f["datasource_uid"] for f in sample("G09")["expected"]["findings"]], ["ct-ink"] * 6)

    def test_check_rejects_modified_evidence(self):
        for attr in ("sources", "scope", "expected", "panel", "decoy"):
            before = sample("G03")
            if attr == "sources":
                before["state"]["datasources"].pop()
            elif attr == "scope":
                before["task"]["query"] = "edited"
            elif attr == "expected":
                before["expected"]["findings"].pop()
            else:
                task = before["task"]
                uid = task["decoy_uid"] if attr == "decoy" else task["dashboard_uids"][0]
                before["state"]["dashboards"][uid]["panels"][0]["title"] = "Changed"
                before["expected"] = fixture.expected(task, before["state"])
            with self.subTest(attr=attr), self.assertRaises(RuntimeError):
                fresh.check(RUN, "G03", before, SOURCES)

    def test_provision_never_overwrites_or_accepts_wrong_id(self):
        before = sample("G09")
        boards = before["state"]["dashboards"]
        replies = [{"status": "success", "uid": uid} for uid in boards]
        with patch.object(fixture, "_api", side_effect=replies) as api, \
                patch.object(fixture, "snapshot", return_value=before["state"]) as snapshot:
            self.assertEqual(fresh.provision("mock", RUN, "G09", SOURCES), before)
            snapshot.assert_called_once_with("mock", before["task"])
            for call, board in zip(api.call_args_list, boards.values(), strict=True):
                self.assertEqual(call.args, ("mock", "dashboards/db", {"dashboard": board, "overwrite": False}))
        with patch.object(fixture, "_api", return_value={"status": "success", "uid": "wrong"}) as api, \
                self.assertRaisesRegex(RuntimeError, "Creation failed"):
            fresh.provision("mock", RUN, "G09", SOURCES)
        api.assert_called_once()
