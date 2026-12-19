"""Offline policy and supervisor evidence checks using synthetic log lines."""
import unittest
from unittest.mock import Mock, patch

from lab import enforcement as e
from lab.experiment import check_probe


IP = "172.19.0.3"
SEARCH, PANELS = "search_dashboards", "get_dashboard_panel_queries"
HASH = "a" * 64
LOAD = f"CONFIG:LOADED [hash:{HASH}]"
CALLS = [(SEARCH, "allow"), (PANELS, "deny")]
EVENTS = [f"[policy:grafana engine:l7-mcp] decision={d} rule_methods=tools/call tools={t} http_method=POST"
          for t, d in CALLS]


class PolicyTests(unittest.TestCase):
    def test_render_replaces_base_grants_and_preserves_write_denial(self):
        policy = e.render(IP, [SEARCH, "list_datasources"])
        self.assertIn("host: " + IP, policy)
        self.assertEqual(policy, e.render(IP, ["list_datasources", SEARCH]))
        self.assertEqual([line.strip() for line in policy.splitlines() if "tools/call" in line], [
            "- allow: {method: tools/call, tool: list_datasources}",
            "- allow: {method: tools/call, tool: search_dashboards}",
            "- {method: tools/call, tool: create_folder}",
        ])
        self.assertNotIn("allow: {method: tools/call", e.render(IP, []))
        for ip, grants in [("127.0.0.1", []), ("8.8.8.8", []), (IP, [SEARCH, SEARCH]),
                           (IP, ["create_folder"]), (IP, ["unknown"])]:
            with self.subTest(ip=ip, grants=grants), self.assertRaises(RuntimeError):
                e.render(ip, grants)

    def test_validate_requires_exact_effective_network_policy(self):
        endpoint = {
            "host": IP, "port": 8000, "path": "/mcp", "protocol": "mcp",
            "enforcement": "enforce", "mcp": {"versions": ["2025-11-25"]},
            "rules": [{"allow": {"method": m}} for m in e.HANDSHAKE] +
                     [{"allow": {"method": "tools/call", "tool": SEARCH}}],
            "deny_rules": [{"method": "tools/call", "tool": "create_folder"}],
        }
        network = {"grafana": {"name": "grafana", "endpoints": [endpoint],
                               "binaries": [{"path": "/usr/local/bin/python3.12"}]}}
        policy = {"sandbox": "box", "version": 2, "active_version": 2, "status": "effective",
                  "hash": HASH, "policy": {"network_policies": network}}
        e.validate(policy, "box", IP, [SEARCH])
        for target, change in [
            (policy, {"active_version": 1}), (policy, {"hash": "bad"}), (policy, {"sandbox": "other"}),
            (network, {"extra": {}}), (endpoint, {"host": "172.19.0.4"}), (endpoint, {"deny_rules": []}),
            (endpoint, {"enforcement": "audit"}), (endpoint, {"rules": endpoint["rules"][:-1]}),
        ]:
            with self.subTest(change=change), patch.dict(target, change), self.assertRaises(RuntimeError):
                e.validate(policy, "box", IP, [SEARCH])

    def test_expected_calls_stop_at_first_denial(self):
        self.assertEqual(e.expected_calls([SEARCH]), CALLS)
        workload = (SEARCH, PANELS, PANELS, "list_datasources")
        self.assertEqual(e.expected_calls(e.CANDIDATES), [(t, "allow") for t in workload])
        self.assertEqual(e.expected_calls(e.CANDIDATES, guard=True), [("create_folder", "deny")])

    def test_probe_rejects_false_success_or_partial_outcomes(self):
        calls = [{"tool": t, "decision": d} for t, d in CALLS]
        self.assertEqual(check_probe({"calls": calls, "blocked": PANELS}, CALLS), "FAIL")
        allowed = e.expected_calls(e.CANDIDATES)
        complete = [{"tool": t, "decision": d} for t, d in allowed]
        self.assertEqual(check_probe({"calls": complete, "report": {}}, allowed), "PASS")
        for result in [{"calls": calls, "blocked": PANELS, "report": {}},
                       {"calls": calls, "blocked": SEARCH}, {"calls": calls[:1]}]:
            with self.subTest(result=result), self.assertRaises(RuntimeError):
                check_probe(result, CALLS)
        with self.assertRaises(RuntimeError):
            check_probe({"calls": complete}, allowed)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"hash": HASH, "version": 2}
        self.box = Mock(spec=e.Sandbox)
        self.box.initial = self.box.identity.return_value = {"id": "box", "restart_count": 0}
        self.box.effective.return_value = self.policy

    def evidence(self, lines, old=()):
        self.box.logs.return_value = lines
        with patch.object(e.time, "monotonic", side_effect=[0, 11]):
            return e.Sandbox.evidence(self.box, set(old), self.policy, CALLS)

    def test_parser_filters_unrelated_messages_and_rejects_malformed_decisions(self):
        ignored = [EVENTS[0].replace("grafana", "other"), EVENTS[0].replace("tools/call", "tools/list")]
        self.assertEqual(e.decisions(ignored + EVENTS), CALLS)
        with self.assertRaisesRegex(RuntimeError, "Unparseable"):
            e.decisions([EVENTS[0].replace("allow", "unknown")])

    def test_only_fresh_decisions_count_under_an_already_loaded_policy(self):
        old = [LOAD, "earlier " + EVENTS[0]]
        self.assertEqual(self.evidence(old + EVENTS, old), [LOAD, *EVENTS])
        for lines, stale in [([LOAD, EVENTS[0]], []), ([LOAD, *EVENTS], EVENTS)]:
            with self.subTest(stale=stale), self.assertRaisesRegex(RuntimeError, "Missing"):
                self.evidence(lines, stale)

    def test_wrong_order_extra_calls_and_wrong_policy_fail(self):
        wrong = LOAD.replace(HASH, "b" * 64)
        for lines in [[LOAD, *reversed(EVENTS)], [LOAD, *EVENTS, EVENTS[0]],
                      [LOAD, wrong, *EVENTS], [*EVENTS, LOAD], EVENTS]:
            with self.subTest(lines=lines), self.assertRaises(RuntimeError):
                self.evidence(lines)

    def test_rejects_policy_change_or_restart_after_calls(self):
        for method in (self.box.effective, self.box.identity):
            with self.subTest(method=method), patch.object(method, "return_value", {}):
                with self.assertRaisesRegex(RuntimeError, "Runtime changed"):
                    self.evidence([LOAD, *EVENTS])


if __name__ == "__main__":
    unittest.main()
