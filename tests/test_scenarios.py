"""Exercise the ten paired Grafana fixtures without a network or a model."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from lab import fixture


class ScenarioTests(unittest.TestCase):
    def setUp(self):
        self.ip = "172.19.0.2"
        self.sources = [{"name": uid, "uid": uid, "type": "testdata"}
                        for uid in ("ct-north", "ct-south")]
        self.dashboards = {}
        self.enterContext(patch.object(fixture, "_api", side_effect=self.api))

    def api(self, ip, path, body=None):
        self.assertEqual(ip, self.ip)
        if path == "datasources":
            return self.sources
        if path == "folders?limit=1000":
            return []
        if path == "dashboards/db":
            self.assertFalse(body["overwrite"])
            doc = body["dashboard"]
            self.assertNotIn(doc["uid"], self.dashboards)
            self.dashboards[doc["uid"]] = deepcopy(doc)
            return {"status": "success", "uid": doc["uid"]}
        if path.startswith("dashboards/uid/"):
            return {"dashboard": deepcopy(self.dashboards[path.split("/")[-1]])}
        self.fail(path)

    def test_each_scenario_has_independent_dashboards_and_exact_scoped_findings(self):
        self.assertEqual(list(fixture.SCENARIOS), [f"S{i:02}" for i in range(1, 11)])
        counts = []
        tasks = []
        for variant, layout in fixture.SCENARIOS.items():
            with self.subTest(variant=variant):
                task = fixture.seed(self.ip, "batch", variant)
                tasks.append(task)
                state = fixture.snapshot(self.ip, task)
                rows = fixture.expected(task, state)["findings"]
                wanted = {(uid, titles[i]) for uid, (_, titles, broken)
                          in zip(task["dashboard_uids"], layout, strict=True) for i in broken}
                self.assertEqual({(r["dashboard_uid"], r["panel"]) for r in rows}, wanted)
                self.assertEqual(len({r["datasource_uid"] for r in rows}), len(wanted))
                self.assertTrue(fixture.verify(task, state, state, {"findings": rows})["ok"])
                decoy = state["dashboards"][task["decoy_uid"]]
                self.assertNotIn(task["query"], decoy["title"])
                self.assertNotIn(decoy["panels"][1]["datasource"]["uid"],
                                 {s["uid"] for s in self.sources})
                counts.append((sum(len(state["dashboards"][uid]["panels"])
                                   for uid in task["dashboard_uids"]), len(rows)))
        self.assertEqual(counts, [(4, 1), (5, 1), (6, 2), (7, 2), (8, 2),
                                  (4, 3), (5, 3), (6, 3), (7, 4), (8, 4)])
        self.assertEqual(len(self.dashboards), 30)
        for task in tasks:
            matches = {uid for uid, doc in self.dashboards.items() if task["query"] in doc["title"]}
            self.assertEqual(matches, set(task["dashboard_uids"]))

    def test_matching_titles_require_the_correct_dashboard_uid(self):
        task = fixture.seed(self.ip, "batch", "S10")
        state = fixture.snapshot(self.ip, task)
        report = fixture.expected(task, state)
        rows = [r for r in report["findings"] if r["panel"] == "Latency"]
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0]["dashboard_uid"], rows[1]["dashboard_uid"])
        rows[1]["dashboard_uid"] = rows[0]["dashboard_uid"]
        self.assertFalse(fixture.verify(task, state, state, report)["ok"])

    def test_insufficient_unused_ids_for_decoy_fails_before_first_write(self):
        self.sources.extend({"name": uid, "uid": uid, "type": "testdata"}
                            for uid in ("ct-east", "ct-west", "ct-coast", "ct-bay"))
        with self.assertRaisesRegex(ValueError, "Not enough unused"):
            fixture.seed(self.ip, "batch", "S09")
        self.assertFalse(self.dashboards)
