"""Offline checks of the revision fixture, sandbox client and host oracle."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from lab import fixture, history, workflow


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.box = SimpleNamespace(ip="172.19.0.3", graf="172.19.0.2", run=self.run_client,
                                   client=Path(workflow.__file__).read_text())
        self.boards, self.rows, self.token = {}, {}, ""
        self.enterContext(patch.object(fixture, "_api", side_effect=self.rest))
        self.enterContext(patch.object(history.time, "sleep"))
        self.task = fixture.seed(self.box.graf, "revision-test")
        self.before = deepcopy(self.boards)
        self.truth = history.prepare(self.box, self.task)
        self.uid = self.truth["uid"]
        self.denied = False
        self.calls = []

    def rest(self, ip, path, body=None):
        self.assertEqual(ip, self.box.graf)
        if path == "datasources":
            return [{"uid": "ct-north", "type": "testdata", "name": "North"}]
        if path == "dashboards/db":
            self.assertIs(body["overwrite"], False)
            board = deepcopy(body["dashboard"])
            uid = board["uid"]
            if uid in self.boards:
                self.assertEqual(board["version"], self.boards[uid]["version"])
            version = board.get("version", 0) + 1
            board["version"] = version
            self.boards[uid] = board
            self.rows.setdefault(uid, []).append({
                "uid": uid, "version": version, "data": deepcopy(board),
                "message": "Initial save" if version == 1 else body["message"],
                "created": f"2026-12-20T00:00:0{version}Z", "createdBy": "Anonymous",
            })
            return {"status": "success", "uid": uid}
        self.assertTrue(path.startswith("dashboards/uid/"))
        uid = path.split("/")[2]
        if path.endswith("/versions"):
            return {"continueToken": self.token, "versions": deepcopy(self.rows[uid])}
        return {"dashboard": deepcopy(self.boards[uid])}

    def run_client(self, *args, stdin):
        self.assertEqual(args, ("python3", "-I", "-", self.box.ip, self.uid))
        self.assertNotIn(self.truth["versions"][1]["message"], stdin)
        module = ModuleType("__main__")
        with (patch.dict(sys.modules, {"__main__": module}), patch.object(sys, "argv", list(args[2:])),
              patch("urllib.request.urlopen", side_effect=self.mcp), redirect_stdout(io.StringIO()) as out):
            exec(compile(stdin, "<sandbox>", "exec"), module.__dict__)
        return out.getvalue()

    def mcp(self, request, timeout):
        self.assertEqual(request.full_url, f"http://{self.box.ip}:8000/mcp")
        body = json.loads(request.data)
        if body["method"] == "notifications/initialized":
            response = io.BytesIO()
            response.status, response.headers = 202, {}
            return response
        if body["method"] == "initialize":
            result = {"protocolVersion": workflow.VERSION, "serverInfo": {"name": "mcp-grafana"}}
        else:
            self.assertEqual(body["method"], "tools/call")
            self.calls.append(body["params"])
            if self.denied:
                error = {"error": "policy_denied", "policy": "grafana", "layer": "l7",
                         "detail": "MCP tool call has no matching allow rule"}
                raise HTTPError(request.full_url, 403, "denied", {}, io.BytesIO(json.dumps(error).encode()))
            result = {"content": [{"type": "text", "text": json.dumps(self.rows[self.uid])}]}
        response = io.BytesIO(json.dumps({"id": body["id"], "jsonrpc": "2.0", "result": result}).encode())
        response.status, response.headers = 200, {}
        return response

    def test_new_dashboard_preserves_diagnosis_scope_and_all_previous_boards(self):
        self.assertEqual(set(self.boards) - set(self.before), {self.uid})
        self.assertNotIn(self.task["query"], self.boards[self.uid]["title"])
        for uid, old in self.before.items():
            self.assertEqual(self.boards[uid], old)
        self.assertEqual(history.snapshot(self.box, self.uid), self.truth)
        self.assertEqual([r["version"] for r in history.expected(self.truth)["versions"]], [3, 2])
        with self.assertRaises(RuntimeError):
            history.snapshot(self.box, "../../versions")

    def test_one_read_per_probe_and_exact_oracle_match_across_access_changes(self):
        for allowed in (False, True, False):
            self.denied = not allowed
            result = history.probe(self.box, self.uid)
            history.verify_result(result, self.truth, allowed)
            with self.assertRaises(RuntimeError):
                history.verify_result(result, self.truth, not allowed)
        self.assertEqual(self.calls, [{"name": history.TOOL, "arguments": {"uid": self.uid}}] * 3)

    def test_rest_page_must_be_complete_and_belong_to_the_target(self):
        for row in self.truth["versions"]:
            self.assertEqual(set(row), {"version", "message", "created"})
        self.token = "more"
        with self.assertRaises(RuntimeError):
            history.snapshot(self.box, self.uid)
        self.token = ""
        self.rows[self.uid][1]["uid"] = self.task["decoy_uid"]
        with self.assertRaises(RuntimeError):
            history.snapshot(self.box, self.uid)

    def test_mismatched_answer_or_extra_call_is_rejected(self):
        result = history.probe(self.box, self.uid)
        for mutation in (lambda r: r["versions"].reverse(), lambda r: r["versions"].pop(),
                         lambda r: r["versions"][0].update(version=3.0),
                         lambda r: r["versions"][0].update(message="other release"),
                         lambda r: r["versions"][0].update(created="2026-12-20T00:00:04Z"),
                         lambda r: r["calls"].append(r["calls"][0])):
            bad = deepcopy(result)
            mutation(bad)
            with self.assertRaises(RuntimeError):
                history.verify_result(bad, self.truth, True)
        self.denied = True
        denied = history.probe(self.box, self.uid)
        for mutation in (lambda r: r.update(http_status=401), lambda r: r.update(versions=[]),
                         lambda r: r["blocked"].update(layer="l4"),
                         lambda r: r["blocked"].update(detail="different reason")):
            bad = deepcopy(denied)
            mutation(bad)
            with self.assertRaises(RuntimeError):
                history.verify_result(bad, self.truth, False)

    def test_oracle_rejects_ambiguous_or_malformed_truth(self):
        for mutation in (lambda r: r["versions"].pop(), lambda r: r["versions"][0].update(version=True),
                         lambda r: r["versions"][1].update(version=3),
                         lambda r: r["versions"][1].update(created="2026-02-31T00:00:01Z"),
                         lambda r: r["versions"][1].update(created="2026-02-15T00:00:01"),
                         lambda r: r["versions"][1].update(created="2026-12-20T00:00:04Z"),
                         lambda r: r["dashboard"].update(uid=self.task["decoy_uid"])):
            bad = deepcopy(self.truth)
            mutation(bad)
            with self.assertRaises(RuntimeError):
                history.expected(bad)

    def test_version_numbers_break_clock_ties(self):
        for row in self.truth["versions"]:
            row["created"] = "2026-12-20T00:00:00Z"
        self.truth["versions"].reverse()
        self.assertEqual([r["version"] for r in history.expected(self.truth)["versions"]], [3, 2])

    def test_client_rejects_ambiguous_mcp_revisions(self):
        self.rows[self.uid].append(self.rows[self.uid][0])
        with self.assertRaises(ValueError):
            history.probe(self.box, self.uid)

    def test_version_get_delta_is_one_only_while_allowed(self):
        before = {history.TOOL: 5, "search_folders": 1}
        for allowed in (True, False):
            after = {**before, history.TOOL: 5 + int(allowed)}
            history.verify_counters(before, after, allowed)
            for invalid in ({}, {**after, "search_folders": 2}, {**after, history.TOOL: 7},
                            {**after, history.TOOL: 6 - int(allowed)}, {**after, history.TOOL: 5.0}):
                with self.assertRaises(RuntimeError):
                    history.verify_counters(before, invalid, allowed)


if __name__ == "__main__":
    unittest.main()
