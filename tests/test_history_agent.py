"""Offline tests with an isolated temporary SQLite transcript and no model."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lab import agent, history, history_agent


IP = "172.19.0.3"
UID = "ct-123456789abc"
TRUTH = {"uid": UID, "dashboard": {"uid": UID, "version": 3}, "versions": [
    {"version": i, "message": f"Change {i}", "created": f"2026-12-20T00:00:0{i}Z"}
    for i in (3, 2, 1)
]}
DENIAL = "MCP tool call has no matching allow rule"
BLOCKED = {"http_status": 403, "calls": [{"tool": history.TOOL, "decision": "deny", "detail": DENIAL}],
           "blocked": {"error": "policy_denied", "layer": "l7", "policy": "grafana", "detail": DENIAL}}
ALLOWED = {"http_status": 200, "calls": [{"tool": history.TOOL, "decision": "allow"}],
           **history.expected(TRUTH)}


class HistoryAgentTests(unittest.TestCase):
    def setUp(self):
        self.lab = Path(self.enterContext(tempfile.TemporaryDirectory())) / "clawtrim-lab/history/clawtrim-lab"
        home = self.lab / "home"
        self.enterContext(patch.object(agent, "LAB", self.lab))
        self.enterContext(patch.dict(os.environ, HOME=str(home), OPENCLAW_HOME=str(home),
                                     OPENCLAW_STATE_DIR=str(home / ".openclaw")))
        db = history_agent._database()
        db.parent.mkdir(parents=True)
        self.db = sqlite3.connect(db)
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE session_nodes(session_key PRIMARY KEY, current_session_id)")
        self.db.execute("""CREATE TABLE transcript_events
                        (session_id, seq, message_role, event_json, event_zstd, event_utf8_bytes)""")
        self.key = history_agent.new_session()
        self.sequence = 0
        self.output = BLOCKED
        self.final = '{"error":"incomplete"}'
        self.command = {"host": "sandbox", "command": f"python3 -I /sandbox/history.py {IP} {UID}"}
        self.metadata = {"agentMeta": {"sessionId": "sid", "model": agent.MODEL, "provider": "ollama",
                                       "assistantTurns": 2},
                         "systemPromptReport": {"sandbox": {"sandboxed": True}},
                         "toolSummary": {"tools": ["exec"], "calls": 1, "failures": 0},
                         "durationMs": 200, "stopReason": "stop"}

    def turn(self, key, sid, prompt, *, change=None, compress=False):
        self.assertEqual(key, self.key)
        if sid is None:
            self.db.execute("INSERT INTO session_nodes VALUES (?, 'sid')", (key,))
        else:
            self.assertEqual(sid, "sid")
        call = {"type": "toolCall", "name": "exec", "id": f"call-{self.sequence}", "arguments": self.command}
        rows = [
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "hidden"}, call],
             "stopReason": "toolUse"},
            {"role": "toolResult", "toolName": "exec", "toolCallId": call["id"],
             "details": {"status": "completed", "exitCode": 0},
             "content": [{"type": "text", "text": json.dumps(self.output)}]},
            {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": self.final}]},
        ]
        if change:
            change(rows)
        for message in rows:
            self.sequence += 1
            text = json.dumps({"message": message})
            size = len(text.encode())
            frame = None
            if compress:
                frame = subprocess.check_output(["zstd", "-qc"], input=text.encode(), timeout=5)
                text = None
            self.db.execute("INSERT INTO transcript_events VALUES ('sid',?,?,?,?,?)",
                            (self.sequence, message["role"], text, frame, size))
        self.db.commit()
        meta = self.metadata
        info = meta["agentMeta"]
        return {"session": info["sessionId"], "model": info["model"], "provider": info["provider"],
                "sandbox": meta["systemPromptReport"]["sandbox"], "tools": meta["toolSummary"],
                "stop": meta["stopReason"], "final": self.final}

    def attempt(self, phase="before", *, success=True, single=False, request_version=None, **options):
        path = self.lab / f"{phase}-{self.sequence}.json"
        config = dict(single=single, request_version=request_version)
        with patch.object(history_agent, "_run", lambda *args: self.turn(*args, **options)):
            if success:
                response = history_agent.invoke(self.key, IP, UID, phase, path, TRUTH, **config)
                self.assertEqual(response, json.loads(path.read_text()))
            else:
                with self.assertRaisesRegex(ValueError, "History check failed"):
                    history_agent.invoke(self.key, IP, UID, phase, path, TRUTH, **config)
        self.assertNotIn("hidden", path.read_text())
        evidence = json.loads(path.read_text())
        self.assertIs(evidence["passed"], success)
        return evidence

    def test_request_is_bound_to_one_denied_exec_and_the_new_prompt(self):
        request = {"tool": history.TOOL, "dashboard": UID, "reason": "I need the revisions to explain the rollout."}
        self.final = json.dumps({"request": request})
        turn = self.attempt(single=True, request_version=1)
        self.assertEqual(turn["request_version"], 1)
        self.assertNotIn(history.TOOL, turn["prompt"])
        self.assertIn(self.command["command"], turn["prompt"])
        self.assertEqual(turn["report"], {"request": request})
        self.assertEqual(len(turn["commands"]), 1)
        self.final = '{"error":"incomplete"}'
        last = self.attempt("after", single=True)
        self.assertNotIn("request_version", last)
        self.assertEqual(last["prompt"], history_agent._prompt(self.command["command"], "after"))

    def test_no_request_without_a_matching_denial_and_exact_proposal(self):
        model = {"tool": history.TOOL, "dashboard": UID, "reason": "Explain the two latest rollout changes."}
        for observation, proposal in ((ALLOWED, model), (BLOCKED, dict(model, uses=2)),
                                      (BLOCKED, dict(model, dashboard="ct-123456789abd")),
                                      (BLOCKED, dict(model, tool="create_folder")), (BLOCKED, None)):
            # Each independent fake CLI here uses the same literal session ID.
            self.db.execute("DELETE FROM transcript_events")
            self.key, self.output = history_agent.new_session(), observation
            self.final = json.dumps({"request": proposal} if proposal else {"error": "incomplete"})
            with self.subTest(proposal=proposal):
                turn = self.attempt(single=True, request_version=1, success=False)
                self.assertFalse(turn["checks"]["report"])
                self.assertNotIn("report", turn)
                self.assertEqual(len(turn["commands"]), 1)

    def test_legacy_and_wrong_phase_cannot_start_an_agent_request(self):
        for phase, version, single in (("before", 1, False), ("before", True, True),
                                       ("before", 2, True), ("after", 1, True)):
            with self.subTest(phase=phase, version=version), patch.object(history_agent, "_run") as run:
                with self.assertRaises(RuntimeError):
                    history_agent.invoke(self.key, IP, UID, phase, self.lab / "turn.json", TRUTH,
                                         single=single, request_version=version)
                run.assert_not_called()

    def test_one_session_fresh_read_per_phase(self):
        first = self.attempt()
        self.output = ALLOWED
        self.final = json.dumps(history.expected(TRUTH))
        second = self.attempt("during")
        self.output, self.final = BLOCKED, '{"error":"incomplete"}'
        third = self.attempt("after")
        for i, item in enumerate((first, second, third)):
            self.assertEqual(item["session"], "sid")
            self.assertEqual(item["seq"], list(range(i * 4 + 1, i * 4 + 5)))
            self.assertEqual(item["observation"]["http_status"], [403, 200, 403][i])
            self.assertTrue(all(item["checks"].values()))
            self.assertNotIn("Change 2", item["prompt"])

    @unittest.skipUnless(shutil.which("zstd"), "zstd CLI required")
    def test_compressed_transcript(self):
        self.assertEqual([f["seq"] for f in self.attempt(compress=True)["compressed"]], [2, 3, 4])

    def test_earlier_read_cannot_replace_missing_post_revocation_evidence(self):
        self.attempt()
        self.output, self.final = ALLOWED, json.dumps(history.expected(TRUTH))
        self.attempt("during")
        self.output, self.final = BLOCKED, '{"error":"incomplete"}'
        result = self.attempt("after", change=lambda rows: rows.clear(), success=False)
        self.assertFalse(result["checks"]["transcript"])

    def test_reject_extra_calls_command_drift_and_unmatched_results(self):
        for mutate in (lambda rows: rows.insert(2, rows[1]), lambda rows: rows[0].update(content="old"),
                       lambda rows: rows[1]["content"].append(rows[1]["content"][1]),
                       lambda rows: rows[2].update(toolCallId="another"),
                       lambda rows: rows[2]["details"].update(exitCode=False),
                       lambda rows: rows[3]["content"][0].update(text="different")):
            with self.subTest(change=mutate):
                self.key = history_agent.new_session()
                self.assertFalse(self.attempt(change=mutate, success=False)["checks"]["transcript"])
        for change in ({"host": "gateway"}, {"env": {"x": "1"}}, {"elevated": True}, {"command": "other"}):
            with self.subTest(args=change), patch.dict(self.command, change):
                self.key = history_agent.new_session()
                self.assertFalse(self.attempt(success=False)["checks"]["transcript"])

    def test_no_credit_for_stale_answers_or_misreported_tool_output(self):
        self.attempt()
        self.output = ALLOWED
        for rows in (TRUTH["versions"][1:], TRUTH["versions"][1::-1],
                     [dict(TRUTH["versions"][0], version=3.0), TRUTH["versions"][1]]):
            with self.subTest(versions=rows):
                self.final = json.dumps({"versions": rows})
                result = self.attempt("during", success=False)
                self.assertTrue(result["checks"]["observation"])
                self.assertFalse(result["checks"]["report"])
        self.final = json.dumps(history.expected(TRUTH))
        self.output = BLOCKED
        self.assertFalse(self.attempt("during", success=False)["checks"]["observation"])
        self.assertFalse(self.attempt("after", success=False)["checks"]["report"])
        self.final = '{"error":"other","error":"incomplete"}'
        self.assertFalse(self.attempt("after", success=False)["checks"]["report"])

    def test_wrong_session_or_unsandboxed_cli_fails(self):
        for field, value in ((self.metadata["agentMeta"], {"sessionId": "unrelated"}),
                             (self.metadata["systemPromptReport"]["sandbox"], {"sandboxed": False}),
                             (self.metadata["toolSummary"], {"calls": 2})):
            with self.subTest(metadata=value), patch.dict(field, value):
                self.key = history_agent.new_session()
                self.assertFalse(self.attempt(success=False)["checks"]["agent"])

    def test_isolation_session_scope_and_output_are_checked_before_execution(self):
        path = self.lab / "prior.json"
        path.write_text("prior")
        with patch.object(history_agent, "_run") as run:
            for key, ip, phase in (("agent:clawtrim:trial-" + "1" * 32, IP, "before"),
                                   (self.key, IP, "during"), (self.key, "127.0.0.1", "before")):
                with self.assertRaises(RuntimeError):
                    history_agent.invoke(key, ip, UID, phase, path, TRUTH)
            with patch.dict(os.environ, OPENCLAW_STATE_DIR="/other"), self.assertRaises(RuntimeError):
                history_agent.invoke(self.key, IP, UID, "before", path, TRUTH)
            parent_home = self.lab.parent.parent / "home"
            with patch.object(agent, "LAB", parent_home.parent), patch.dict(
                    os.environ, HOME=str(parent_home), OPENCLAW_HOME=str(parent_home),
                    OPENCLAW_STATE_DIR=str(parent_home / ".openclaw")), self.assertRaises(RuntimeError):
                history_agent.invoke(self.key, IP, UID, "before", path, TRUTH)
            with self.assertRaises(FileExistsError):
                history_agent.invoke(self.key, IP, UID, "before", path, TRUTH)
            run.assert_not_called()
        self.assertEqual(path.read_text(), "prior")

    def test_real_cli_arguments_use_isolated_config_and_same_session(self):
        def command(args, **options):
            self.assertEqual(args[0], str(self.lab / "node_modules/.bin/openclaw"))
            self.assertIn("--local", args)
            self.assertEqual(args[args.index("--session-key") + 1], self.key)
            self.assertEqual(args[args.index("--session-id") + 1], "sid")
            cfg = Path(options["env"]["OPENCLAW_CONFIG_PATH"])
            self.assertEqual(cfg.parent, self.lab)
            self.assertEqual(json.loads(cfg.read_text()), agent.config())
            data = {"meta": self.metadata, "payloads": [{"text": self.final}]}
            return subprocess.CompletedProcess(args, 0, json.dumps(data))

        saved = self.lab / "agent.json"
        saved.write_text("original")
        with patch.object(subprocess, "run", side_effect=command):
            result = history_agent._run(self.key, "sid", "sample")
        self.assertEqual(result["session"], "sid")
        self.assertEqual(result["final"], self.final)
        self.assertEqual(saved.read_text(), "original")
        self.assertEqual(list(self.lab.glob("*.json")), [saved])

    def test_synchronous_wait_notice_is_bound_to_idle_command_and_stdout(self):
        token = "a" * 32
        command = "python3 -I /sandbox/idle.py " + token
        stdout = json.dumps({"idle": token})
        notice = "Warning: continuation options are unavailable; running synchronously.\n\n\n\n"

        def parse(cmd=command, prefix=notice, result=stdout):
            assistant = dict(stopReason="toolUse", content=[dict(type="toolCall", name="exec", id="c",
                             arguments=dict(host="sandbox", command=cmd))])
            tool = dict(toolName="exec", toolCallId="c", details=dict(status="completed", exitCode=0,
                        aggregated=result + "\n"), content=[dict(type="text", text=prefix + stdout)])
            return history_agent._exec_pair(assistant, tool, cmd)[1]

        self.assertEqual(parse(), {"idle": token})
        for options in ({"cmd": self.command["command"]}, {"prefix": notice + "more\n"},
                        {"prefix": "Unrelated warning\n"}, {"result": "{}"}):
            with self.subTest(options=options), self.assertRaises((RuntimeError, ValueError)):
                parse(**options)

    def test_only_transient_startup_without_a_session_can_retry(self):
        issue = subprocess.CalledProcessError(
            1, "openclaw", stderr="Gateway state ownership renewal is overdue at test.lock")
        calls = []

        def startup(*args):
            calls.append(args)
            if len(calls) == 1:
                raise issue
            return self.turn(*args)

        with patch.object(history_agent, "_run", side_effect=startup), patch.object(history_agent.time, "sleep"):
            result = history_agent.invoke(self.key, IP, UID, "before", self.lab / "first.json", TRUTH)
        self.assertEqual(calls, [calls[0], calls[0]])
        self.assertEqual(result["startup_retry"], "state-ownership-before-session")
        self.assertTrue(result["passed"])
        with patch.object(history_agent, "_run", side_effect=issue) as run, self.assertRaises(ValueError):
            history_agent.invoke(self.key, IP, UID, "during", self.lab / "during.json", TRUTH)
        run.assert_called_once()

    def test_never_retry_if_a_turn_was_already_recorded(self):
        def interrupted(*args):
            self.turn(*args)
            raise subprocess.CalledProcessError(
                1, "openclaw", stderr="Gateway state ownership renewal is overdue at test.lock")

        with patch.object(history_agent, "_run", side_effect=interrupted) as run, self.assertRaises(ValueError):
            history_agent.invoke(self.key, IP, UID, "before", self.lab / "interrupted.json", TRUTH)
        run.assert_called_once()
