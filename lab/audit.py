"""Offline recheck of an experiment bundle. No Docker, model, or network."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

from . import fixture
from .agent import MODEL, parse_report, prompt
from .enforcement import CANDIDATES, decisions, expected_calls, render, require, validate
from .experiment import check_observations, check_probe, digest
from .optimizer import optimize


def audit(path):
    root = Path(path)

    def read(name):
        return json.loads((root / name).read_text())

    checksums = "".join(hashlib.sha256(f.read_bytes()).hexdigest() + "  " + f.name + "\n"
                        for f in sorted(root.iterdir()) if f.is_file() and f.name != "SHA256SUMS")
    require(checksums == (root / "SHA256SUMS").read_text(), "Manifest mismatch")
    summary = read("summary.json")
    demo = "source_run" in summary
    require(summary["status"] == "VERIFIED", "Unverified run")
    require(all(summary[k] == v for k, v in read("manifest.json").items()), "Manifest drift")
    name = summary["sandbox"]["name"]
    base = read("demo-A-verification.json")["effective"] if demo else read("policy-01.json")
    ip = base["policy"]["network_policies"]["grafana"]["endpoints"][0]["host"]
    validate(base, name, ip, summary["minimum"] if demo else CANDIDATES)
    validate(read("cleanup-effective.json"), name, ip, ())
    source = (root / "verified-policy.yaml").read_bytes()
    require(source == render(ip, summary["minimum"]).encode(), "YAML differs from selected grants")
    if "model" in summary:
        require(hashlib.sha256(source).hexdigest() == summary["yaml_sha256"], "Wrong YAML digest")

    def trace(record, policy, calls):
        lines = record["supervisor"]
        require("CONFIG:LOADED" in lines[0] and "[hash:" + policy["hash"] + "]" in lines[0]
                and decisions(lines) == calls, "Supervisor evidence mismatch")

    def trial(grants, stage):
        index, row = next(rows)
        require(type(row["trial"]) is int and row["trial"] == index, "Invalid trial index")
        require(row["grants"] == list(grants) and row["stage"] == stage, "Unexpected trial")
        item = row["evidence"]
        policy = read(f"policy-{index:02}.json")
        validate(policy, name, ip, grants)
        require(item["policy_hash"] == policy["hash"] and item["version"] == policy["version"]
                and item["state_hash"] == digest(state), "Trial policy or state mismatch")
        calls = expected_calls(grants)
        trace(item, policy, calls)
        status = check_probe(item["client"], calls)
        if status == "PASS":
            check_observations(task, state, item["client"])
            score = fixture.verify(task, state, state, item["client"]["report"])
            require(score["ok"] and item["outcome"] == score["expected"], "Invalid diagnosis")
        return {"status": status, **item}

    before = read("A-before.json")
    task, state = before["task"], before["state"]
    require(summary["baseline_state_hash"] == digest(state), "Wrong initial snapshot")
    require(any(f["title"] == summary["host_control"] for f in state["folders"]), "No write control")
    sessions = set()
    if demo:
        counts = {}
        require(len(summary["agents"]) == 1, "Missing demo session")
        stages = [("demo-A", None, "A")]
    else:
        require((root / "baseline.yaml").read_bytes() == render(ip, CANDIDATES).encode(),
                "Baseline differs from candidates")
        search = read("search.json")
        rows = enumerate(search["trials"], start=1)
        result = optimize(CANDIDATES, trial, exhaustive=True)
        require(search == result and result["status"] == "VERIFIED"
                and result["minimum"] == summary["minimum"] and result["proof"] == summary["proof"],
                "Search cannot be reproduced")
        counts = Counter(x["status"] for x in result["trials"] if x["stage"] in ("search", "baseline"))
        require(counts == summary["subset_results"] and len(result["trials"]) == summary["live_replays"]
                and sum(counts.values()) == 2 ** len(CANDIDATES), "Incomplete search")
        require(len(summary["agents"]) == 3 and summary["write_guards_passed"] == 3,
                "Incomplete agent or guard checks")
        stages = [("baseline-A", "baseline", "A"), ("minimum-A", "minimum", "A"),
                  ("minimum-B", "holdout", "B")]

    modes = ("panels", "sources", "write") if demo else ("panels", "sources")
    for label, guard, variant in stages:
        before = read(variant + "-before.json")
        task, state = before["task"], before["state"]
        meta = read(label + "-agent.json")
        check = read(label + "-verification.json")
        policy = check["effective"]
        validate(policy, name, ip, CANDIDATES if guard == "baseline" else summary["minimum"])
        require(policy["hash"] == (base["hash"] if guard == "baseline" else summary["policy_hash"]),
                "Unexpected agent policy")
        require(meta["session"] not in sessions and meta["model"] == MODEL and meta["sandbox"]["sandboxed"]
                and meta["provider"] == "ollama" and meta["stop"] == "stop"
                and meta["tools"]["tools"] == ["exec"] and meta["tools"]["calls"] == len(modes)
                and not meta["tools"].get("failures")
                and meta["prompt"] == prompt(ip, task["query"], demo=demo, version=meta.get("prompt_version", 1)),
                "Unexpected agent session")
        if "model" in summary:
            commands = meta["commands"]
            require(len({c["id"] for c in commands}) == len(commands) == len(modes),
                    "Expected distinct commands")
            for c, mode in zip(commands, modes):
                require(c["command"] == f"python3 -I /sandbox/ct.py {ip} {mode} {task['query']}"
                        and c["host"] == "sandbox" and c["exit_code"] == 0, "Command mismatch")
        row = summary["agents"][len(sessions)]
        sessions.add(meta["session"])
        calls = expected_calls(CANDIDATES)
        if demo:
            calls.extend(expected_calls((), guard=True))
        trace(check, policy, calls)
        check_observations(task, state, check["observations"])
        report = parse_report(meta["final"])
        if demo:
            write = check["observations"]["write"]
            require(summary["write"] == write and write["http_status"] == 403
                    and write["tool"] == "create_folder" and report.pop("write") == write["decision"] == "deny",
                    "Demo write mismatch")
        score = fixture.verify(task, state, read(label + "-after.json"), report)
        require(score == check["score"] and score["ok"], "Agent report failed")
        require(row["session"] == meta["session"] and row["stage"] == label
                and row["policy_hash"] == policy["hash"] and row["findings"] == len(report["findings"])
                and row["verified"] and row["unchanged"], "Summary inconsistent with agent result")
        if demo:
            continue
        denial = read(guard + "-guard.json")
        trace(denial, policy, expected_calls((), guard=True))
        require(denial["probe"]["guard"] == "blocked" and denial["state_hash"] == digest(state),
                "Write guard failed")
    return {"status": "VERIFIED", "agent_sessions": len(sessions), "subsets": dict(counts),
            "minimum": summary["minimum"]}


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2))
