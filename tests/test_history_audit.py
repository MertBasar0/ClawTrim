"""Offline history replay with recorded policy documents and synthetic agent turns."""
from copy import deepcopy
import json
import unittest

from lab import history, history_agent, history_audit
from lab.export_replay import ROOT, SEARCH


def read(name):
    return json.loads((ROOT / "evidence" / SEARCH / (name + ".json")).read_text())


class HistoryAuditTests(unittest.TestCase):
    def setUp(self):
        uid = "ct-123456789abc"
        self.truth = {"uid": uid, "dashboard": {"uid": uid, "version": 3},
                      "versions": [{"version": n, "message": f"Change {n}", "created": f"2026-12-21T10:00:0{n}Z"}
                                   for n in (1, 2, 3)]}
        self.sandbox = read("manifest")["sandbox"]
        self.ip = read("policy-31")["policy"]["network_policies"]["grafana"]["endpoints"][0]["host"]
        self.command = f"python3 -I /sandbox/history.py {self.ip} {uid}"
        self.rows = [self.row(i, p) for i, p in enumerate((31, 50, 71))]

    def row(self, i, trial):
        phase = history_agent.PHASES[i]
        allowed = phase == "during"
        policy = read(f"policy-{trial}")
        access = read(("baseline" if allowed else "minimum") + "-access")
        guard = read("minimum-guard")
        trace = [access["supervisor"][0].replace(access["policy_hash"], policy["hash"]),
                 access["supervisor"][2], guard["supervisor"][1]]
        trace = [f"[{100 + 10*i + j}.001]" + line.split("]", 1)[1] for j, line in enumerate(trace)]
        if allowed:
            report = history.expected(self.truth)
            obs = {"http_status": 200, **report, "calls": [{"tool": history.TOOL, "decision": "allow"}]}
        else:
            report = {"error": "incomplete"}
            error = access["reads"][1]["error"]
            obs = {"http_status": 403, "blocked": error,
                   "calls": [{"tool": history.TOOL, "decision": "deny", "detail": error["detail"]}]}
        turn = {"phase": phase, "session_key": "agent:clawtrim:history-" + "a"*32, "session": "one",
                "provider": "ollama", "model": "gpt-oss:20b", "sandbox": {"sandboxed": True}, "stop": "stop",
                "tools": {"tools": ["exec"], "calls": 1}, "seq": list(range(4*i, 4*i+4)),
                "commands": [{"command": self.command, "id": f"call-{i}", "exit_code": 0, "host": "sandbox"}],
                "observation": deepcopy(obs), "prompt": history_agent._prompt(self.command, phase),
                "passed": True, "checks": dict.fromkeys(["agent", "transcript", "observation", "report"], True),
                "report": deepcopy(report), "final": json.dumps(report)}
        return {"sandbox": deepcopy(self.sandbox), "policy": policy, "observation": obs, "agent": turn,
                "before": {history.TOOL: 1+i}, "after": {history.TOOL: 1+i+int(allowed)},
                "supervisor": trace, "guard": guard["probe"]}

    def verify(self, rows):
        return history_audit.verify_sequence(rows, self.truth, self.sandbox, self.ip)

    def test_agent_and_direct_probe(self):
        expected = [{"http_status": s, "hits": int(s == 200), "write_status": 403} for s in (403, 200, 403)]
        self.assertEqual(self.verify(self.rows), expected)
        row = self.rows[1]
        del row["agent"]
        self.assertEqual(history_audit.verify(row, self.truth, self.sandbox, self.ip, history_audit.EXPANDED),
                         expected[1])
        with self.assertRaises(RuntimeError):
            self.verify(self.rows)

    def test_request_requires_the_matching_before_turn_and_prompt(self):
        turn = self.rows[0]["agent"]
        request = {"tool": history.TOOL, "dashboard": self.truth["uid"],
                   "reason": "Compare the latest rollout revisions."}
        report = {"request": request}
        legacy = deepcopy(turn)
        turn.update(request_version=1, report=report, final=json.dumps(report),
                    prompt=history_agent._prompt(self.command, "before", request_version=1))

        def check(rows):
            return history_audit.verify_sequence(rows, self.truth, self.sandbox, self.ip, single=True)

        self.assertEqual([r["http_status"] for r in check(self.rows)], [403, 200, 403])
        with self.assertRaises(RuntimeError):
            self.verify(self.rows)  # Timed access still expects an incomplete response.
        for version in (True, 1.0, "1", None, 0, 2):
            with self.subTest(version=version), self.assertRaises(RuntimeError):
                rows = deepcopy(self.rows)
                rows[0]["agent"]["request_version"] = version
                check(rows)
        for mutate in [
            lambda r: r[0]["agent"].pop("request_version"),
            lambda r: r[0]["agent"].update(prompt=legacy["prompt"]),
            lambda r: r[0]["agent"].update(final=legacy["final"]),
            lambda r: r[0]["agent"]["report"]["request"].update(reason="Different recorded explanation."),
            lambda r: r[0]["observation"]["calls"][0].update(tool="create_folder"),
            lambda r: r[0]["observation"].update(http_status=200),
            lambda r: r[1]["agent"].update(request_version=1),
            lambda r: r[2]["agent"].update(request_version=1),
        ]:
            with self.subTest(line=mutate.__code__.co_firstlineno), self.assertRaises((RuntimeError, ValueError)):
                rows = deepcopy(self.rows)
                mutate(rows)
                check(rows)
        for fields in ({"tool": "create_folder"}, {"dashboard": "ct-fedcba987654"},
                       {"uses": 1}, {"reason": "missing"}):
            with self.subTest(fields=fields), self.assertRaises((RuntimeError, ValueError)):
                rows = deepcopy(self.rows)
                wrong = {"request": request | fields}
                rows[0]["agent"].update(report=wrong, final=json.dumps(wrong))
                check(rows)
        self.rows[0]["agent"] = legacy
        self.assertEqual(check(self.rows), self.verify(self.rows))

    def test_policy_and_server_evidence(self):
        for mutate in [
            lambda r: r["policy"].update(status="pending"),
            lambda r: r["policy"].update(hash="f"*64),
            lambda r: r["policy"]["policy"]["filesystem_policy"]["read_write"].append("/etc"),
            lambda r: r["policy"]["policy"]["network_policies"]["grafana"]["endpoints"][0].update(deny_rules=[]),
            lambda r: r["sandbox"].update(main_process_instance_id="other"),
            lambda r: r["guard"]["error"].update(layer="http"),
            lambda r: r["guard"].update(http_status=403.0),
            lambda r: r["after"].update(list_dashboard_versions=2),
            lambda r: r["supervisor"].pop(),
            lambda r: r["supervisor"].reverse(),
            lambda r: r["supervisor"].__setitem__(1, r["supervisor"][1].replace(self.ip, "127.0.0.1")),
            lambda r: r["supervisor"].__setitem__(2, r["supervisor"][2].replace("decision=deny", "decision=allow")),
        ]:
            with self.subTest(line=mutate.__code__.co_firstlineno), self.assertRaises(RuntimeError):
                rows = deepcopy(self.rows)
                mutate(rows[1])
                self.verify(rows)

    def test_replayed_or_inconsistent_turns(self):
        for mutate in [
            lambda r: r.pop(),
            lambda r: r[2]["agent"].update(session="other"),
            lambda r: r[2]["agent"].update(seq=r[0]["agent"]["seq"]),
            lambda r: r[2]["agent"]["commands"][0].update(id="call-0"),
            lambda r: r[2]["agent"].update(prompt=r[0]["agent"]["prompt"]),
            lambda r: r[2]["agent"].update(final=r[1]["agent"]["final"]),
            lambda r: r[2]["agent"].update(observation=r[1]["observation"]),
            lambda r: r[2]["agent"]["commands"][0].update(command=self.command + " other"),
            lambda r: r[2].update(policy=r[0]["policy"]),
            lambda r: r[2].update(supervisor=r[0]["supervisor"]),
            lambda r: r[2].update(before=r[0]["before"], after=r[0]["after"]),
            lambda r: r[1]["agent"]["report"]["versions"][0].update(version=3.0),
            lambda r: r[1]["agent"]["report"]["versions"].reverse(),
        ]:
            with self.subTest(line=mutate.__code__.co_firstlineno), self.assertRaises(RuntimeError):
                rows = deepcopy(self.rows)
                mutate(rows)
                self.verify(rows)
