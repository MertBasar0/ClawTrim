"""Exercise the sandbox workflow through a completely offline HTTP transport."""
import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from lab import workflow
from lab.replay import execute


DENIAL = {
    "error": "policy_denied", "policy": "grafana", "layer": "l7",
    "detail": "MCP tool call has no matching allow rule",
}
QUERY = "CT1234"
PANELS = "get_dashboard_panel_queries"
SEARCH = "search_dashboards"
SOURCES = "list_datasources"
ACCESS = {
    "get_dashboard_summary": ({"uid": "cart"}, {"uid": "cart", "title": "Checkout"}),
    "list_dashboard_versions": ({"uid": "cart"}, [{"version": 1}]),
    "search_folders": ({"query": "Control"}, {"dashboards": [{"uid": "folder", "title": "Control"}]}),
}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.denied = set()
        self.bad_code = 403
        self.bad_body = DENIAL
        self.server = {"serverInfo": {"name": "mcp-grafana"}, "protocolVersion": workflow.VERSION}
        self.matches = {"dashboards": [{"uid": "cart"}, {"uid": "order"}], "hasMore": False}
        self.inventory = {"datasources": [{"uid": "north"}], "hasMore": False}
        self.panels = {
            "cart": [{"title": "Orders", "datasource": {"uid": "south"}},
                     {"title": "Errors", "datasource": {"uid": "north"}}],
            "order": [{"title": "Errors", "datasource": {"uid": "east"}}],
        }
        transport = patch.object(workflow, "urlopen", side_effect=self.respond)
        transport.start()
        self.addCleanup(transport.stop)

    def respond(self, req, timeout):
        self.assertEqual(req.full_url, "http://172.19.0.3:8000/mcp")
        self.assertEqual(req.get_method(), "POST")
        self.assertGreater(timeout, 0)
        body = json.loads(req.data)
        self.requests.append(body)
        method = body["method"]
        if method != "initialize":
            headers = {k.lower(): v for k, v in req.header_items()}
            self.assertEqual(headers["mcp-session-id"], "synthetic-session")
            self.assertEqual(headers["mcp-protocol-version"], workflow.VERSION)
        if method == "notifications/initialized":
            self.assertNotIn("id", body)
            response = io.BytesIO()
            response.status, response.headers = 202, {}
            return response
        tool = body["params"].get("name", method)
        if tool in self.denied:
            raise HTTPError(req.full_url, self.bad_code, "rejected", {},
                            io.BytesIO(json.dumps(self.bad_body).encode()))
        if method == "initialize":
            result = self.server
        else:
            self.assertEqual(method, "tools/call")
            args = body["params"]["arguments"]
            if tool == SEARCH:
                self.assertEqual(args, {"query": QUERY})
                data = self.matches
            elif tool == PANELS:
                data = self.panels[args["uid"]]
            elif tool == SOURCES:
                self.assertEqual(args, {})
                data = self.inventory
            elif tool in ACCESS:
                expected, data = ACCESS[tool]
                self.assertEqual(args, expected)
            elif tool == "create_folder":
                self.assertEqual(args, {"title": "ClawTrim-Forbidden-" + QUERY})
                data = {"uid": "folder"}
            else:
                self.fail(f"Unexpected tool {tool}")
            result = {"content": [{"type": "text", "text": json.dumps(data)}]}
        payload = json.dumps({"id": body["id"], "jsonrpc": "2.0", "result": result})
        if tool == SEARCH:
            payload = f"event: message\ndata: {payload}\n\n"
        response = io.BytesIO(payload.encode())
        response.status, response.headers = 200, {"Mcp-Session-Id": "synthetic-session"}
        return response

    def execute(self, mode="replay"):
        query = json.dumps({"uid": "cart", "folder": "Control"}) if mode == "access" else QUERY
        return execute(workflow.Client("172.19.0.3"), mode, query)

    def test_access_measures_each_read_even_after_denials(self):
        for denied in (set(), set(ACCESS), {"get_dashboard_summary", "search_folders"}):
            with self.subTest(denied=denied):
                self.requests.clear()
                self.denied = denied
                result = self.execute("access")
                self.assertEqual([r["params"] for r in self.requests if r["method"] == "tools/call"],
                                 [{"name": tool, "arguments": args} for tool, (args, _) in ACCESS.items()])
                expected = []
                for tool, (args, data) in ACCESS.items():
                    record = {"tool": tool, "arguments": args}
                    if tool in denied:
                        record.update(decision="deny", http_status=403, error=DENIAL)
                    else:
                        record.update(decision="allow", http_status=200, result=data)
                    expected.append(record)
                self.assertEqual(result, {"reads": expected})

    def test_access_rejects_missing_targets_or_arbitrary_tool_arguments(self):
        client = workflow.Client("172.19.0.3")
        for target in (None, {"uid": "cart"}, {"uid": "cart", "folder": ""},
                       {"uid": 1, "folder": "Control"}, {"uid": "cart", "folder": "Control",
                                                         "tool": "create_folder"}):
            with self.subTest(target=target), self.assertRaises(ValueError):
                execute(client, "access", json.dumps(target))
        self.assertFalse(any(r["method"] == "tools/call" for r in self.requests))

    def test_access_never_labels_invalid_success_as_allowed(self):
        good = {"type": "text", "text": '{"uid":"cart"}'}
        for status, content in [(202, [good]), (200, []), (200, [good, good]),
                                (200, [{**good, "type": "image"}]),
                                (200, [{**good, "text": "malformed"}]),
                                (200, [{**good, "text": "null"}])]:
            client = workflow.Client("172.19.0.3")
            data = {"jsonrpc": "2.0", "id": 3, "result": {"content": content}}
            response = io.BytesIO(json.dumps(data).encode())
            response.status, response.headers = status, {}
            with self.subTest(status=status, content=content), patch.object(
                    workflow, "urlopen", return_value=response):
                with self.assertRaises(ValueError):
                    execute(client, "access", json.dumps({"uid": "cart", "folder": "Control"}))
                self.assertEqual(client.calls, [])

    def test_replay_combines_two_dashboards_and_inventory(self):
        run = self.execute()
        self.assertEqual([r["id"] for r in self.requests if "id" in r], [1, 3, 4, 5, 6])
        self.assertEqual(run["calls"], [{"tool": t, "decision": "allow"}
                                        for t in (SEARCH, PANELS, PANELS, SOURCES)])
        self.assertEqual(run["report"], {"findings": [
            {"dashboard_uid": "cart", "panel": "Orders", "datasource_uid": "south"},
            {"dashboard_uid": "order", "panel": "Errors", "datasource_uid": "east"},
        ]})
        self.assertEqual(self.execute("panels"), run["panels"])
        self.assertEqual(self.execute("sources"), run["sources"])

    def test_replay_stops_on_a_verified_policy_denial(self):
        for missing in (SEARCH, PANELS, SOURCES):
            with self.subTest(missing=missing):
                self.denied = {missing}
                run = self.execute()
                self.assertEqual(run["blocked"], missing)
                self.assertNotIn("report", run)
                self.assertEqual(run["calls"][-1],
                                 {"tool": missing, "decision": "deny", "detail": DENIAL["detail"]})

    def test_only_grafana_l7_policy_403_counts_as_a_denial(self):
        self.denied = {SEARCH, "create_folder", "get_dashboard_summary"}
        for status, body in [(401, DENIAL), (503, DENIAL), (403, {"error": "forbidden"}),
                             (403, {**DENIAL, "policy": "other"}),
                             (403, {**DENIAL, "layer": "l4"}),
                             (403, {**DENIAL, "detail": ""}),
                             (403, {**DENIAL, "error": "application_denied"})]:
            self.bad_code, self.bad_body = status, body
            for mode in ("replay", "guard", "access"):
                with self.subTest(status=status, body=body, mode=mode):
                    with self.assertRaises(HTTPError):
                        self.execute(mode)

    def test_handshake_rejection_is_not_a_tool_denial(self):
        self.denied = {"initialize"}
        with self.assertRaises(HTTPError):
            self.execute()

    def test_wrong_server_or_revision_is_rejected(self):
        for key, value in (("protocolVersion", "2024-11-05"), ("serverInfo", {"name": "other"})):
            with self.subTest(key=key), patch.dict(self.server, {key: value}):
                with self.assertRaises(ValueError):
                    self.execute()

    def test_paginated_or_incomplete_inventory_never_returns_a_report(self):
        for coll, key in [(self.matches, "dashboards"), (self.inventory, "datasources")]:
            for bad in [{"hasMore": True}, {key: []}]:
                with self.subTest(key=key, bad=bad), patch.dict(coll, bad):
                    with self.assertRaises(ValueError):
                        self.execute()
        self.matches["dashboards"].pop()
        with self.assertRaises(ValueError):
            self.execute()

    def test_duplicate_matches_or_empty_panels_are_incomplete(self):
        with patch.dict(self.matches, {"dashboards": [{"uid": "cart"}, {"uid": "cart"}]}):
            with self.assertRaises(ValueError):
                self.execute()
        self.panels["order"] = []
        with self.assertRaises(ValueError):
            self.execute()

    def test_agent_observation_cannot_dispatch_host_probes(self):
        for mode in ("guard", "replay", "access"):
            with patch.object(workflow.sys, "argv", ["client", "172.19.0.3", mode, QUERY]):
                with self.assertRaises(ValueError):
                    workflow.observe()
        self.assertFalse(any(req["method"] == "tools/call" for req in self.requests))

    def test_missing_datasource_uid_never_returns_a_report(self):
        self.panels["cart"][0]["datasource"] = {}
        with self.assertRaises((KeyError, ValueError)):
            self.execute()

    def test_rpc_errors_and_wrong_ids_are_not_successful_or_denied(self):
        client = workflow.Client("172.19.0.3")
        for item in [{"id": 3, "error": {"code": -32602}},
                     {"id": 4, "result": {"isError": True}},
                     {"id": 5000, "result": {}}]:
            response = io.BytesIO(json.dumps({"jsonrpc": "2.0", **item}).encode())
            response.status, response.headers = 200, {}
            with self.subTest(item=item), patch.object(workflow, "urlopen", return_value=response):
                with self.assertRaises(ValueError):
                    execute(client, "replay", QUERY)
                self.assertEqual(client.calls, [])

    def test_guard_requires_blocked_write_and_fails_on_success(self):
        self.denied = {"create_folder"}
        guard = self.execute("guard")
        self.assertEqual(guard["guard"], "blocked")
        self.assertEqual(guard["http_status"], 403)
        self.assertEqual(guard["error"], DENIAL)
        self.denied.clear()
        with self.assertRaisesRegex(RuntimeError, "Unauthorized write"):
            self.execute("guard")


if __name__ == "__main__":
    unittest.main()
