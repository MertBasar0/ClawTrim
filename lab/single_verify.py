"""Cross-check single-use receipts, native decisions, agent turns and Grafana deltas."""
import argparse
from datetime import datetime
import math
from pathlib import Path
import re

from . import agent, history, history_agent, history_audit, history_verify
from .enforcement import require, render
from .history_audit import BASE, EXPANDED, _time
from .history_replay import _inventory, _read


def check_ticket(window, ticket, receipt, uid, rows, other):
    clock = receipt["monotonic"]
    until = clock["started"] + receipt["ttl"]
    require(window == dict(uid=uid, until=until, version=receipt["version"], hash=receipt["policy_hash"])
            and ticket["uid"] == uid and ticket["until"] == until
            and clock["granted"] <= ticket["started"] <= rows[0]["started"]
            and rows[-1]["finished"] <= ticket["closed"] <= clock["revoking"] < until,
            "Gate outside the approved window")
    for event, row, target, reason in zip(ticket["events"], rows, (other, uid, uid),
                                          ("wrong-uid", "allow", "spent"), strict=True):
        require(row["started"] <= event["at"] <= row["finished"]
                and event["uid"] == target and event["result"] == reason,
                "Gate decision disagrees with the agent turn")


def verify(directory):
    root = Path(directory)
    files = _inventory(root)

    def read(name):
        return _read(root, name)

    # Reuse all original checks for the task, approval, requested read and
    # native denials. Additionally require both negative controls inside it.
    report = history_verify.verify(root, single=True)
    setup, scope, decision = read("setup"), read("scope"), read("approval/decision")
    truth, other = setup["truth"], scope["other"]
    upstream, ip = scope["upstream"], setup["ip"]
    render(upstream, ())
    require(type(decision["uses"]) is int and decision["uses"] == 1 and type(decision["ttl"]) is int
            and scope["openshell"] == "openshell 0.1.9" and upstream != ip
            and re.fullmatch(r"ct-grant\.[A-Za-z0-9]{8}", scope["archive"])
            and setup["model"]["name"] == agent.MODEL
            and report["other"] == other["uid"] != truth["uid"]
            and all(re.fullmatch("ct-[0-9a-f]{12}", board["uid"]) for board in (truth, other))
            and history.expected(truth) != history.expected(other) and read("other-final") == other
            and [d["findings"] for d in report["diagnosis"]] == [3, 3],
            "Incorrect dashboard, model or single-use scope")
    approved = report["decision"] == "approved"
    phases = history_agent.SINGLE_PHASES if approved else ("before", "after")
    rows = [read(stage) for stage in phases]
    calls = set()
    previous = None
    for stage, row in zip(phases, rows, strict=True):
        ref = other if stage == "other" else truth
        grants = BASE if stage in ("before", "after") else EXPANDED
        history_audit.verify(row, ref, setup["sandbox"], ip, grants, agent=True, single_stage=stage)
        turn = row["agent"]
        call = turn["commands"][0]["id"]
        require(turn == read(stage + "-agent") and turn["session"] == report["session"]
                and turn["session_key"] == decision["session"] and call not in calls
                and all(type(row[k]) in (int, float) and math.isfinite(row[k]) for k in ("started", "finished"))
                and 0 < row["started"] < row["finished"], "Wrong or repeated agent turn")
        if previous:
            require(previous["finished"] < row["started"]
                    and previous["agent"]["seq"][-1] < turn["seq"][0]
                    and _time(previous["supervisor"][-1]) < _time(row["supervisor"][1])
                    and all(row["before"].get(k, -1) >= n for k, n in previous["after"].items()),
                    "Reused transcript, supervisor event or reset counter")
        previous = row
        calls.add(call)
    requested, decided = (datetime.fromisoformat(decision[k]).timestamp() for k in ("requested", "decided"))
    require(_time(rows[0]["supervisor"][-1]) <= requested <= decided <= _time(rows[-1]["supervisor"][1]),
            "Request outside the measured sequence")
    if approved:
        route, receipt = read("route"), report["revocation"]
        clock = receipt["monotonic"]
        offset = datetime.fromisoformat(receipt["started"]).timestamp() - clock["started"]
        require(all(row["started"] + offset <= _time(row["supervisor"][1]) <= row["finished"] + offset
                    for row in rows), "Supervisor event outside its measured turn")
        require(route["policy"] == rows[1]["policy"] == rows[2]["policy"] == rows[3]["policy"]
                and rows[0]["finished"] <= clock["started"] and clock["revoked"] <= rows[-1]["started"]
                and route["upstream"] == upstream and route["response"] == {"error": "URLError", "http": None}
                and any("NET:OPEN" in line and "DENIED" in line and f" -> {upstream}:8000 " in line
                        and "transparent_tcp_policy_denied" in line
                        and clock["granted"] + offset <= _time(line) <= rows[1]["started"] + offset
                        for line in route["events"]),
                "Changed policy or missing native upstream denial")
        check_ticket(read("approval/window"), read("approval/gate"), receipt, truth["uid"],
                     rows[1:4], other["uid"])
    else:
        require(not any((root / (name + ".json")).exists()
                        for name in ("route", "other", "other-agent", "repeat", "repeat-agent",
                                     "approval/window", "approval/gate")), "Grant after refusal")
    require(files == _inventory(root), "Evidence changed while verifying")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--audit-local", action="store_true", help="also read the private SQLite backup")
    args = parser.parse_args()
    result = verify(args.directory)
    if args.audit_local:
        from .single_archive import verify_archive
        print("Archived sandbox exec calls", verify_archive(args.directory, result))
    print(result["mode"], result["decision"], result["session"])
    stages = history_agent.SINGLE_PHASES if result["decision"] == "approved" else ("before", "after")
    for stage in stages:
        row = _read(args.directory, stage)
        fields = history_audit.scope_fields(row, result["other" if stage == "other" else "uid"])
        print(stage, fields["uid"], fields["layer"], fields["reason"], row["observation"]["http_status"],
              "GET", row["after"][history.TOOL] - row["before"][history.TOOL], "write", row["guard"]["http_status"])
    print("VERIFIED · two 3/3 diagnoses · final tool grants 0")
