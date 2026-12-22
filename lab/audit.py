"""Offline recheck of an experiment bundle. No Docker, model, or network."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

from . import access, fixture
from .agent import MODEL, parse_report, prompt
from .enforcement import CANDIDATES, decisions, expected_calls, render, require, validate
from .experiment import check_observations, check_probe, digest
from .optimizer import optimize


def audit(path):
    root = Path(path)

    def read(name):
        return json.loads((root / name).read_text(encoding="utf-8"))

    # The Linux recorder sorts by case-sensitive filename. WindowsPath folds case.
    entries = sorted(root.iterdir(), key=lambda path: path.name)
    checksums = "".join(hashlib.sha256(f.read_bytes()).hexdigest() + "  " + f.name + "\n"
                        for f in entries if f.is_file() and f.name != "SHA256SUMS")
    require(checksums == (root / "SHA256SUMS").read_text(encoding="utf-8"), "Manifest mismatch")
    summary = read("summary.json")
    demo = "source_run" in summary
    require(summary["status"] == "VERIFIED", "Unverified run")
    manifest = read("manifest.json")
    require(all(summary[k] == v for k, v in manifest.items()), "Manifest drift")
    comparison = "access_schema" in manifest
    files = {p.name for p in root.glob("*-access.json")}
    if comparison:
        require(not demo and type(manifest["access_schema"]) is int and manifest["access_schema"] == 1
                and files == {s + "-access.json" for s in access.STAGES},
                "Incomplete access comparison")
    else:
        require(not files and "access" not in summary and "access_schema" not in summary,
                "Unexpected access data in legacy run")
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
        phases = access.STAGES if comparison else ("baseline", "minimum")
        stages = [(stage + "-A", stage, "A") for stage in phases] + [("minimum-B", "holdout", "B")]
        require(len(summary["agents"]) == len(stages) == summary["write_guards_passed"],
                "Incomplete agent or guard checks")
        if comparison:
            require(result["proof"]["removed"] == list(access.TOOLS)
                    and result["trials"][-1]["grants"] == summary["minimum"]
                    and result["trials"][-1]["evidence"]["policy_hash"] == summary["policy_hash"],
                    "Access comparison differs from optimizer")

    modes = ("panels", "sources", "write") if demo else ("panels", "sources")
    measured = []
    previous = previous_policy = None
    for label, guard, variant in stages:
        before = read(variant + "-before.json")
        task, state = before["task"], before["state"]
        meta = read(label + "-agent.json")
        check = read(label + "-verification.json")
        policy = check["effective"]
        wide = guard in access.WIDE
        validate(policy, name, ip, CANDIDATES if wide else summary["minimum"])
        require(policy["hash"] == (base["hash"] if wide else summary["policy_hash"]),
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
        require(denial["probe"]["guard"] == "blocked" and denial["state_hash"] == digest(state)
                and [(c["tool"], c["decision"]) for c in denial["probe"]["calls"]] ==
                expected_calls((), guard=True),
                "Write guard failed")
        if comparison:
            probe = denial["probe"]
            error = probe["error"]
            require(probe["http_status"] == 403 and error["error"] == "policy_denied"
                    and error["layer"] == "l7" and error["policy"] == "grafana"
                    and error["detail"] == probe["calls"][0]["detail"]
                    and error["detail"].startswith("MCP request blocked by a deny rule"),
                    "Unexpected write denial")
            if variant == "B":
                require(policy == previous_policy, "Holdout policy changed")
                continue
            if guard in ("baseline", "minimum"):
                index = 1 if guard == "baseline" else summary["live_replays"]
                require(policy == read(f"policy-{index:02}.json"), "Search policy changed")
            record = read(guard + "-access.json")
            require(record["supervisor"][0] == check["supervisor"][0] == denial["supervisor"][0],
                    "Access calls and agent used different policy loads")
            # One supervisor clock covers the guard, the three reads and the first agent call.
            lines = [denial["supervisor"][-1], *record["supervisor"][1:], check["supervisor"][1]]
            times = [float(line.split("]", 1)[0].removeprefix("[")) for line in lines]
            require(times == sorted(times), "Access probes outside agent stage")
            measured.append(access.verify(record, guard, policy, task, state, manifest))
            if previous:
                require(record["version"] > previous["version"]
                        and all(record["before"][t] >= previous["after"][t] for t in access.TOOLS),
                        "Reused policy or Grafana counters reset")
            previous, previous_policy = record, policy
    if comparison:
        require(measured == summary["access"], "Access summary mismatch")
    return {"status": "VERIFIED", "agent_sessions": len(sessions), "subsets": dict(counts),
            "minimum": summary["minimum"], **({"access": measured} if comparison else {})}


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2))
