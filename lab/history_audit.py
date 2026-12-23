"""Recheck host measurements of a temporary Grafana history read, offline."""
import json
import re

from . import history, history_agent
from .access_request import validate_request
from .agent import MODEL
from .enforcement import WRITE, decisions, render, require, validate
from .study4_verify import _unique

BASE = ("get_dashboard_panel_queries", "list_datasources", "search_dashboards")
EXPANDED = tuple(sorted((*BASE, history.TOOL)))


def _time(line):
    timestamp = re.match(r"^\[(\d+\.\d+)\] ", line)
    require(timestamp, "Missing supervisor timestamp")
    return float(timestamp[1])


def _trace(lines, policy, ip, allowed):
    # OpenShell 0.1.9 can truncate the tail of the allow event. The URL and
    # tool decision precede it. Use the preceding policy load for its hash.
    require(len(lines) == 3 and "CONFIG:LOADED" in lines[0]
            and f'[hash:{policy["hash"]}]' in lines[0]
            and all(f"POST http://{ip}:8000/mcp " in line for line in lines[1:])
            and decisions(lines) == [(history.TOOL, "allow" if allowed else "deny"), (WRITE, "deny")]
            and _time(lines[0]) <= _time(lines[1]) <= _time(lines[2]),
            "Unexpected OpenShell history trace")


def _guard(guard):
    detail = guard["error"]["detail"]
    require(type(guard["http_status"]) is int and isinstance(detail, str)
            and detail.startswith("MCP request blocked by a deny rule")
            and guard == {"guard": "blocked", "http_status": 403,
                          "calls": [{"tool": WRITE, "decision": "deny", "detail": detail}],
                          "error": {"error": "policy_denied", "layer": "l7",
                                    "policy": "grafana", "detail": detail}},
            "Missing native create_folder rejection")


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, allow_nan=False)


def _agent(row, truth, ip, allowed, *, single=False):
    turn = row["agent"]
    phase, tools, seq = turn["phase"], turn["tools"], turn["seq"]
    require(turn["passed"] is True and "error" not in turn
            and all(turn["checks"][k] is True for k in ("agent", "transcript", "observation", "report"))
            and phase in (history_agent.SINGLE_PHASES if single else history_agent.PHASES)
            and (phase == "during") == allowed
            and re.fullmatch(r"agent:clawtrim:history-[0-9a-f]{32}", turn["session_key"])
            and isinstance(turn["session"], str) and turn["session"].strip()
            and turn["provider"] == "ollama" and turn["model"] == MODEL
            and turn["sandbox"]["sandboxed"] is True and turn["stop"] == "stop"
            and tools["tools"] == ["exec"] and type(tools["calls"]) is int
            and tools["calls"] == 1 and not tools.get("failures")
            and len(seq) == 4 and all(type(s) is int and s >= 0 for s in seq)
            and seq == sorted(set(seq)), "Invalid OpenClaw history turn")
    command = f'python3 -I /sandbox/history.py {ip} {truth["uid"]}'
    commands = turn["commands"]
    version = turn.get("request_version")
    if "request_version" in turn:
        require(single and phase == "before" and type(version) is int and version == 1,
                "Unexpected agent request version or phase")
    require(len(commands) == 1 and isinstance(commands[0]["id"], str) and commands[0]["id"].strip()
            and type(commands[0]["exit_code"]) is int
            and commands == [{"id": commands[0]["id"], "host": "sandbox", "exit_code": 0, "command": command}]
            and turn["prompt"] == history_agent._prompt(command, phase, request_version=version),
            "Unexpected history command")
    if version == 1:
        # verify() already requires a native OpenShell denial in this exact turn.
        denied_tool = row["observation"]["calls"][0]["tool"]
        final = {"request": validate_request(turn["final"], truth["uid"], denied_tool)}
    else:
        final = json.loads(turn["final"], object_pairs_hook=_unique)
        expected = history.expected(truth) if allowed else {"error": "incomplete"}
        require(_canonical(final) == _canonical(expected), "Unexpected history response")
    require(_canonical(turn["observation"]) == _canonical(row["observation"])
            and _canonical(turn["report"]) == _canonical(final),
            "Agent evidence differs from the current read")


def verify(row, truth, sandbox, ip, grants, *, agent=False, single_stage=None):
    """Check one read and its separate host-initiated forbidden write."""
    render(ip, grants)  # Reject unrecognized tools or public addresses.
    policy = row["policy"]
    native_allow = history.TOOL in grants
    refusal = history_agent.REFUSALS.get(single_stage)
    allowed = native_allow and refusal is None
    if single_stage is not None:
        require(agent and single_stage in history_agent.SINGLE_PHASES
                and row["agent"]["phase"] == single_stage
                and grants == (BASE if single_stage in ("before", "after") else EXPANDED),
                "Unexpected single-use measurement")
    require(row["sandbox"] == sandbox and sandbox["main_process_instance_id"]
            and type(policy["version"]) is int and type(policy["active_version"]) is int
            and policy["scope"] == policy["policy_source"] == "sandbox", "Invalid policy context")
    validate(policy, sandbox["name"], ip, grants)
    history.verify_result(row["observation"], truth, allowed, refusal=refusal)
    history.verify_counters(row["before"], row["after"], allowed)
    _guard(row["guard"])
    _trace(row["supervisor"], policy, ip, native_allow)
    require(("agent" in row) == agent, "Missing or unexpected agent evidence")
    if agent:
        _agent(row, truth, ip, allowed, single=single_stage is not None)
    return {"http_status": row["observation"]["http_status"], "write_status": row["guard"]["http_status"],
            "hits": row["after"][history.TOOL] - row["before"][history.TOOL]}


def scope_fields(row, uid):
    """Only project a measured result after checking the observation and native trace."""
    blocked = row["observation"].get("blocked")
    if not blocked:
        layer, reason = "grafana", "allow"
    elif blocked["layer"] == "clawtrim":
        layer, reason = "clawtrim", blocked["reason"]
    else:
        layer, reason = "openshell", "policy_denied"
    return dict(uid=uid, layer=layer, reason=reason, remaining=int(reason == "wrong-uid"))


def verify_sequence(rows, truth, sandbox, ip, *, single=False):
    """Require three fresh agent turns in order and restoration of the original policy."""
    require(len(rows) == 3, "Incomplete temporary read sequence")
    summaries = [verify(row, truth, sandbox, ip, grants, agent=True, single_stage=phase if single else None)
                 for row, grants, phase in zip(rows, (BASE, EXPANDED, BASE), history_agent.PHASES, strict=True)]
    turns = [r["agent"] for r in rows]
    require(tuple(t["phase"] for t in turns) == history_agent.PHASES
            and len({(t["session_key"], t["session"]) for t in turns}) == 1
            and len({t["commands"][0]["id"] for t in turns}) == 3,
            "Missing fresh reads in the same history session")
    first, temporary, last = [r["policy"] for r in rows]
    # validate() checked each endpoint. All non-network fields must also stay fixed.
    require(temporary["policy"] == {**first["policy"], "network_policies": temporary["policy"]["network_policies"]},
            "Unexpected change outside the network policy")
    require(first["hash"] == last["hash"] != temporary["hash"]
            and first["policy"] == last["policy"], "History policy was not restored")
    for left, right in zip(rows, rows[1:]):
        require(left["agent"]["seq"][-1] < right["agent"]["seq"][0]
                and left["policy"]["version"] < right["policy"]["version"]
                and _time(left["supervisor"][-1]) <= _time(right["supervisor"][0])
                and all(right["before"].get(k, -1) >= n for k, n in left["after"].items()),
                "Reused transcript, policy, supervisor event or reset Grafana counters")
    return summaries
