"""No live tools. Exercise the exact paired sensor, including the deployed concatenation."""
import json
import subprocess
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from lab import study, study2, study2_client
from lab.workflow import Denied


class PairTests(unittest.TestCase):
    def test_read_sources_even_if_panels_are_blocked(self):
        for tool in (None, *study.ROTATION):
            calls = []

            class FakeClient:
                def __init__(self, host):
                    calls.append("init")

                def answer(self, name):
                    calls.append(name)
                    if name == tool:
                        body = {"policy": "grafana", "layer": "l7", "error": "policy_denied",
                                "detail": "MCP tool call has no matching allow rule"}
                        raise Denied(tool, body) from HTTPError("stub", 403, "denied", {}, None)
                    return [name]

                def panels(self, query):
                    self.answer("search_dashboards")
                    return self.answer("get_dashboard_panel_queries")

                def sources(self):
                    return self.answer("list_datasources")

            with self.subTest(tool=tool), patch.object(study2_client, "Client", FakeClient):
                data = study2_client.paired("test", "abc")
                self.assertEqual(list(data), ["panels", "sources"])
                self.assertEqual(calls.count("init"), 2)
                self.assertEqual(calls[-1], "list_datasources")
                if tool:
                    value = data["sources" if tool == "list_datasources" else "panels"]
                    self.assertEqual((value["http_status"], value["tool"]), (403, tool))

    def test_deployed_script(self):
        stub = """
class Client:
    def __init__(self, ip): pass
    def panels(self, query): return [query]
    def sources(self): return ['a']
"""
        script = study2.client_script().replace('def paired(host, query):', stub + '\ndef paired(host, query):')
        raw = subprocess.check_output(["python3", "-I", "-", "test", "abc"], input=script, text=True)
        self.assertEqual(json.loads(raw), {"panels": ["abc"], "sources": ["a"]})

    def test_transport_failure_cannot_masquerade_as_denial(self):
        with patch.object(study2_client, "Client", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                study2_client.paired("test", "abc")
