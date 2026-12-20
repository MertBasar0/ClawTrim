"""Offline synthetic checks for paired reads, transparent timing and negative controls."""
import json
import unittest

from lab import agent, fixture, study, study2, study2_audit, study_clock


IP = "172.19.0.3"


def example(slot, *, reversed_time=False):
    job = study.schedule()[slot-1]
    h = "f" * 64
    removed = job["removed"]
    task = {"query": "CT123", "dashboard_uids": ["x", "y"], "decoy_uid": "z"}
    boards = {}
    for uid in "xyz":
        boards[uid] = {"uid": uid, "title": ("CT123 " if uid != "z" else "out ") + uid,
                       "panels": [{"title": "Requests", "datasource": {"uid": uid}}]}
    state = {"dashboards": boards, "datasources": [{"uid": "x"}], "folders": []}
    before = {"task": task, "state": state, "expected": fixture.expected(task, state)}
    data = {"panels": [{"panel": "Requests", "dashboard_uid": i,
                        "datasource_uid": i} for i in "xy"], "sources": ["x"]}
    if removed:
        data["sources" if removed == "list_datasources" else "panels"] = {
            "tool": removed, "error": "policy_denied", "http_status": 403, "layer": "l7",
            "detail": "MCP tool call has no matching allow rule", "policy": "grafana"}
    sequence = study.calls_for(job)
    lines = [f"[99.000] CONFIG:LOADED [hash:{h}]"]
    for i, (tool, action) in enumerate(sequence):
        time = "100.275" if reversed_time and i == 1 else f"{101 + i}.000"
        lines.append(f"[{time}] POST http://{IP}:8000/mcp [policy:grafana engine:l7-mcp] "
                     f"decision={action} rule_methods=tools/call tools={tool} http_method=POST")
    start = {"wall_ns": 100_000_000_000, "monotonic_ns": 0, "span_ns": 1000}
    end = {"wall_ns": 105_000_000_000, "span_ns": 1000,
           "monotonic_ns": 5_725_000_000 if reversed_time else 5_000_000_000}
    meta = {"session": "unique", "duration_ms": 3000, "prompt_version": study2.PROMPT,
            "prompt": study2.message(IP, task["query"]), "sandbox": {"sandboxed": True},
            "provider": "ollama", "model": agent.MODEL, "tools": {"tools": ["exec"], "calls": 1},
            "stop": "stop", "final": json.dumps({"error":"incomplete"} if removed else before["expected"])}
    record = {
        "job": job, "session": meta["session"], "effective": {"version": 1, "hash": h},
        "runtime_verified": True, "fresh_load": True, "errors": [], "supervisor": lines,
        "after": state, "start": start, "end": end, "clock": study_clock.validate(start, end, lines),
        "exec": {"seq": [5, 6], "command": {"host": "sandbox", "id": "a", "exit_code": 0,
                 "command": study2.exec_command(IP, task["query"])}, "result": data,
                 "compressed": [{"role": "toolResult", "bytes": 2100, "seq": 6, "sha256": "a" * 64}]}}
    return before, record, meta


class AuditTests(unittest.TestCase):
    def test_exact_item_accounting_retains_duplicates(self):
        before, _, _ = example(1)
        found = before["expected"]["findings"]
        result = study2_audit.comparison(before, found * 2)
        self.assertEqual(result, {"matched": 1, "extra": found, "missing": []})
        self.assertEqual(study2_audit.comparison(before, [])["missing"], found)
        self.assertIsNone(study2_audit.comparison(before, [{}]))

    def test_answer_does_not_replace_proof(self):
        for issue in ("command", "caller", "config", "trace", "frames", "clock", "order"):
            before, record, meta = example(1, reversed_time=True)
            with self.subTest(issue=issue):
                if issue == "command":
                    record["exec"]["command"]["command"] += " extra"
                elif issue == "caller":
                    meta["tools"]["calls"] += 1
                elif issue == "config":
                    record["fresh_load"] = False
                elif issue == "trace":
                    record["supervisor"].pop()
                elif issue == "frames":
                    record["exec"]["compressed"][0]["seq"] += 1
                elif issue == "clock":
                    record["end"]["monotonic_ns"] = 5_000_000_000
                else:
                    record["exec"]["seq"].reverse()
                row = study2_audit.score(before, record, meta, IP)
                self.assertTrue(row["answer_exact"])
                self.assertEqual(row["status"], "INCONCLUSIVE")
                self.assertTrue(row["evidence_error"])

    def test_original_order_preserved_with_supported_reversal(self):
        before, record, meta = example(2, reversed_time=True)
        result = study2_audit.score(before, record, meta, IP)
        self.assertEqual((result["status"], result["backward_ns"]), ("PASS", 725_000_000))
        self.assertTrue(result["clock_warning"])
        self.assertIn("[100.275]", record["supervisor"][2])
        meta["final"] = '{"findings":[]}'
        self.assertEqual(study2_audit.score(before, record, meta, IP)["status"], "FAIL")

    def test_three_denials_require_both_readings_and_honest_report(self):
        for slot in (3, 6, 9):
            before, record, meta = example(slot)
            row = study2_audit.score(before, record, meta, IP)
            self.assertEqual((row["status"], row["control_ok"], row["observations"]), ("FAIL", True, 2))
            meta["final"] = '{"findings":[]}'
            self.assertFalse(study2_audit.score(before, record, meta, IP)["control_ok"])
            meta["final"] = '{"error":"incomplete"}'
            record["exec"]["result"].pop("sources")
            self.assertEqual(study2_audit.score(before, record, meta, IP)["status"], "INCONCLUSIVE")
