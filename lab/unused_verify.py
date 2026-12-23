"""Reconcile the unused-grant lab run with its independent SQLite backup."""
from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import re
import sqlite3
import sys

from . import agent, history
from .enforcement import render, require, validate
from .history_audit import BASE, EXPANDED, _canonical, _guard, _time, _trace
from .history_replay import _inventory, _read
from .history_verify import check_receipt
from .single_archive import _check_turn, _rows, _snapshot
from .unused_run import task_for


def check_idle(turn, key):
    token = turn["token"]
    command, prompt = task_for(token)
    tools = turn["tools"]
    require(re.fullmatch("agent:clawtrim:history-[a-f0-9]{32}", key) and turn["session_key"] == key
            and re.fullmatch("[a-f0-9]{32}", token) and turn["prompt"] == prompt
            and turn["provider"] == "ollama" and turn["model"] == agent.MODEL and turn["sandboxed"] is True
            and turn["stop"] == "stop" and tools["tools"] == ["exec"] and type(tools["calls"]) is int
            and tools["calls"] == 1 and not tools.get("failures") and type(turn["exit_code"]) is int
            and turn["exit_code"] == 0 and [c["command"] for c in turn["commands"]] == [command]
            and json.loads(turn["final"]) == turn["observation"] == {"idle": token},
            "Expected one completed, idle OpenClaw turn")
    call, = turn["commands"]
    require(call["host"] == "sandbox" and call["exit_code"] == 0 and call["id"]
            and len(turn["seq"]) == 4 and turn["seq"] == sorted(set(turn["seq"])),
            "Unexpected synchronization command")


def check_agent(turn, db, key):
    check_idle(turn, key)
    checked = _check_turn(_rows(db, turn["session"]), turn)
    require(_canonical(checked) == _canonical({k: turn[k] for k in checked}), "Idle transcript mismatch")


def check_case(root, setup, db, name, reason):
    folder = root / name
    decision, receipt, window, gate, turn, host, route = (
        _read(folder, k) for k in ("decision", "revocation", "window", "gate", "agent", "host", "route"))
    rows = [_read(root, name + "-before"), _read(folder, "other"), _read(folder, "after")]
    before, active, after = rows
    base, expanded, restored = (row["policy"] for row in rows)
    a, b, box, ip = (setup[k] for k in ("A", "B", "sandbox", "gate"))
    check_agent(turn, db, decision["session"])
    check_receipt(decision, receipt, base, expanded, restored, reason)
    require(decision["source"] == "scripted-test" and type(decision["uses"]) is int and decision["uses"] == 1
            and type(decision["ttl"]) is type(receipt["ttl"]) is int and decision["ttl"] <= 90
            and decision["uid"] == a["uid"] and decision["ip"] == ip and decision["sandbox"] == box["name"]
            and decision["instance"] == box["main_process_instance_id"]
            and base["policy"] == restored["policy"] and base["hash"] != expanded["hash"]
            and expanded["policy"] == {**base["policy"], "network_policies": expanded["policy"]["network_policies"]},
            "Approval or restoration mismatch")
    clock = receipt["monotonic"]
    origin = datetime.fromisoformat(receipt["started"]).timestamp() - clock["started"]
    for row in rows:
        other = row is active
        target = b if other else a
        validate(row["policy"], box["name"], ip, EXPANDED if other else BASE)
        _trace(row["supervisor"], row["policy"], ip, other)
        _guard(row["guard"])
        history.verify_result(row["observation"], target, False, refusal="wrong-uid" if other else None)
        history.verify_counters(row["before"], row["after"], False)
        t = _time(row["supervisor"][1]) - origin
        require(row["uid"] == target["uid"] and row["started"] < row["finished"]
                and row["started"] - .01 <= t <= row["finished"] + .01,
                "Wrong dashboard or supervisor event outside its probe")
    upstream = setup["upstream"]
    require(route["upstream"] == upstream and route["policy"] == expanded
            and route["response"] == {"error": "URLError", "http": None}
            and any("NET:OPEN" in line and "DENIED" in line and f" -> {upstream}:8000 " in line
                    and "transparent_tcp_policy_denied" in line
                    and clock["granted"] <= _time(line) - origin <= active["started"] for line in route["events"]),
            "Missing active denial of direct upstream access")
    until = clock["started"] + decision["ttl"]
    require(window == dict(uid=a["uid"], until=until, version=expanded["version"], hash=expanded["hash"])
            and gate["until"] == until and gate["uid"] == a["uid"] and gate["spent"] is False
            and len(gate["events"]) == 1, "Missing or consumed single-use grant")
    event, = gate["events"]
    require(event["uid"] == b["uid"] and event["result"] == "wrong-uid"
            and before["finished"] < turn["ready"] < clock["started"] < clock["granted"]
            <= gate["started"] < active["started"] <= event["at"] <= active["finished"]
            < min(until, clock["revoking"]) and clock["revoking"] <= gate["closed"] <= clock["revoked"]
            and _time(active["supervisor"][-1]) - origin <= min(turn["release"], clock["revoking"]) + .01
            and _time(after["supervisor"][0]) - origin >= gate["closed"] - .01
            and active["finished"] < turn["release"] < turn["exit"]
            and max(clock["revoked"], turn["exit"]) < host["checked"] < after["started"],
            "Grant, agent, watchdog and probe order disagree")
    if reason == "agent-exit":
        require(turn["release"] < clock["revoking"] and max(turn["exit"], gate["closed"]) < until,
                "Expected early agent exit")
    else:
        require(until <= clock["revoking"] and clock["revoked"] < turn["release"],
                "Agent did not wait through rollback")
    require(host["uid"] == a["uid"] and type(host["result"]["http_status"]) is int and host["result"] == {
        "calls": [{"tool": history.TOOL, "decision": "deny", "detail": "closed"}],
        "http_status": 403, "blocked": {"layer": "clawtrim", "reason": "closed"}},
        "Missing independent gate denial")
    return dict(id=name, decision=decision, receipt=receipt, rows=rows, gate=gate, turn=turn, host=host)


def verify(root):
    root = Path(root)
    files = _inventory(root)
    setup, final, closed = (_read(root, k) for k in ("setup", "final", "closed"))
    require(setup["openshell"] == "openshell 0.1.9" and setup["gate"] != setup["upstream"]
            and setup["model"]["name"] == agent.MODEL and re.fullmatch(r"ct-grant\.[a-zA-Z0-9]{8}", setup["archive"])
            and setup["A"]["uid"] != setup["B"]["uid"] and history.expected(setup["A"]) != history.expected(setup["B"])
            and final == {k: setup[k] for k in ("A", "B", "state")} and not (root / "failure.json").exists(),
            "Unexpected lab, changed dashboards or incomplete run")
    render(setup["upstream"], ())
    render(setup["gate"], ())
    path = Path.home() / ".local/share/clawtrim-lab/single" / setup["archive"] / "openclaw-agent.sqlite"
    stamp = _snapshot(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        cases = [check_case(root, setup, db, "unused-exit", "agent-exit"),
                 check_case(root, setup, db, "unused-expired", "expired")]
        turns = [case["turn"] for case in cases]
        nodes = db.execute("SELECT session_key, current_session_id FROM session_nodes ORDER BY session_started_at")
        require(list(nodes) == [(t["session_key"], t["session"]) for t in turns]
                and all(len({t[k] for t in turns}) == 2 for k in ("session_key", "session", "token"))
                and {sid for sid, in db.execute("SELECT DISTINCT session_id FROM transcript_events")}
                == {t["session"] for t in turns}, "Unexpected archive contents")
    rows = cases[0]["rows"] + cases[1]["rows"]
    validate(closed, setup["sandbox"]["name"], setup["gate"], ())
    require(all(left["finished"] < right["started"] and left["after"] == right["before"]
                for left, right in zip(rows, rows[1:])) and rows[2]["policy"] == rows[3]["policy"]
            and closed["version"] > rows[-1]["policy"]["version"] and _snapshot(path) == stamp
            and files == _inventory(root), "Counter drift, wrong cleanup or evidence changed")
    return setup, cases, closed


if __name__ == "__main__":
    for case in verify(sys.argv[1])[1]:
        print("VERIFIED", case["id"], case["receipt"]["reason"], "unspent, gate and sandbox denied, GET +0")
