"""Offline Grafana fixture tests. No live service or model is needed."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from lab import fixture


class FixtureTests(unittest.TestCase):
    ip = "172.19.0.2"

    def setUp(self):
        self.sources = [{"name": "metrics", "uid": "ds-a12", "type": "testdata"}]
        self.dashboards = {}
        self.folders = [{"uid": "test-folder", "title": "Control"}]
        fake = patch.object(fixture, "_api", side_effect=self.api)
        fake.start()
        self.addCleanup(fake.stop)

    def api(self, ip, path, body=None):
        self.assertEqual(ip, self.ip)
        if path == "datasources":
            return deepcopy(self.sources)
        if path == "dashboards/db":
            self.assertFalse(body["overwrite"])
            dashboard = body["dashboard"]
            uid = dashboard["uid"]
            if uid in self.dashboards:
                raise ValueError("conflicting UID")
            self.dashboards[uid] = deepcopy(dashboard)
            return {"status": "success", "uid": uid}
        if path.startswith("dashboards/uid/"):
            return {"dashboard": deepcopy(self.dashboards[path.split("/")[-1]])}
        if path.startswith("folders?"):
            return deepcopy(self.folders)
        self.fail(f"Unexpected API path {path}")

    def case(self, variant="A"):
        task = fixture.seed(self.ip, "run-01", variant)
        state = fixture.snapshot(self.ip, task)
        return task, state, fixture.expected(task, state)

    def test_variants_are_scoped_and_require_mixed_answers(self):
        seen = set()
        for variant, broken in [("A", {"Errors", "Orders", "Refunds"}),
                                ("B", {"Queues", "Retries"})]:
            task, before, report = self.case(variant)
            matches = {uid for uid, doc in self.dashboards.items() if task["query"] in doc["title"]}
            self.assertEqual(matches, set(task["dashboard_uids"]))
            self.assertEqual(2, len(matches))
            self.assertTrue(seen.isdisjoint(matches))
            seen.update(matches)
            self.assertEqual(broken, {r["panel"] for r in report["findings"]})
            self.assertEqual(matches, {r["dashboard_uid"] for r in report["findings"]})
            report["findings"].reverse()
            result = fixture.verify(task, before, fixture.snapshot(self.ip, task), report)
            self.assertTrue(result["ok"])
            self.assertTrue(result["unchanged"])

    def test_false_positives_duplicates_omissions_and_malformed_results_fail(self):
        task, state, report = self.case()
        rows = report["findings"]
        false_positive = {**rows[0], "dashboard_uid": task["decoy_uid"]}
        for invalid in (None, [], {}, {"findings": None}, {"findings": rows, "ok": True},
                        {"findings": rows[:-1]}, {"findings": rows + [rows[0]]},
                        {"findings": rows + [false_positive]}, {"findings": [None]},
                        {"findings": [{**rows[0], "panel": False}]},
                        {"findings": [{**rows[0], "extra": ""}] + rows[1:]}):
            with self.subTest(invalid=invalid):
                self.assertFalse(fixture.verify(task, state, state, invalid)["ok"])

    def test_host_inventory_drives_oracle_instead_of_hardcoded_answers(self):
        task, before, report = self.case()
        uid = report["findings"][0]["datasource_uid"]
        self.sources.append({"name": "restored", "uid": uid, "type": "testdata"})
        after = fixture.snapshot(self.ip, task)
        changed = fixture.expected(task, after)
        self.assertEqual(len(report["findings"]) - 1, len(changed["findings"]))
        self.assertFalse(fixture.verify(task, before, after, report)["unchanged"])
        self.assertFalse(fixture.verify(task, before, after, report)["ok"])
        self.assertFalse(fixture.verify(task, after, after, report)["ok"])

    def test_dashboard_or_folder_changes_fail_even_with_correct_findings(self):
        task, before, report = self.case()
        for uid in before["dashboards"]:
            after = deepcopy(before)
            after["dashboards"][uid]["title"] += " modified"
            self.assertFalse(fixture.verify(task, before, after, report)["ok"])
        self.folders.append({"uid": "new", "title": "unexpected"})
        self.assertFalse(fixture.verify(task, before, fixture.snapshot(self.ip, task), report)["ok"])

    def test_empty_or_incomplete_inventory_fails_closed(self):
        task, before, _ = self.case()
        before["dashboards"].pop(task["decoy_uid"])
        with self.assertRaises(ValueError):
            fixture.expected(task, before)
        self.sources.clear()
        with self.assertRaises(RuntimeError):
            fixture.seed(self.ip, "run-02")

    def test_inventory_with_no_valid_references_fails_closed(self):
        task, state, _ = self.case()
        state["datasources"][0]["uid"] = "unrelated"
        with self.assertRaises(ValueError):
            fixture.expected(task, state)

    def test_seed_will_not_overwrite_or_reuse_a_scope(self):
        first, _, _ = self.case()
        with self.assertRaises(ValueError):
            fixture.seed(self.ip, "run-01")
        second = fixture.seed(self.ip, "run-02")
        self.assertNotEqual(first["query"], second["query"])
        self.assertTrue(set(first["dashboard_uids"]).isdisjoint(second["dashboard_uids"]))


if __name__ == "__main__":
    unittest.main()
