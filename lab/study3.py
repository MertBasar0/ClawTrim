"""V3 routes the original ten Grafana triplets by trial purpose, fixed before execution."""
import datetime as dt
from pathlib import Path
import time
import uuid

from . import agent, fixture, paired, paired_audit, paired_events, study, study2_gap, study_clock, study_events
from .enforcement import HERE, Sandbox, decisions, require
from .experiment import digest, save
from .paired import SECOND, can_relaunch, label, spec, stage
from .study import now, read, sha


AB = "20261220T035456Z-paired-f2993f"
MANIFESTS = {**paired.MANIFESTS, AB: "79d80eb1960852dc4349920bb91a8b5bbb8ceb022b0e9ffc40ad7271009cb317"}
CODE = (*paired.CODE, "paired_audit.py", "study3.py", "study3.sh")
RULES = {
    "selection": "All original ten triplets. Alternate wide/minimum order, then rotate one missing grant.",
    "methods": "V1 two sandbox commands for both diagnoses. V2 single command attempting both reads "
               "for deliberate negative controls. Route by arm before execution, never by outcome.",
    "grading": "V2 evidence gates and exact findings. A verified control requires the expected MCP "
               "denial, HTTP 403, second observation, and incomplete response. Its task remains FAIL.",
    "preflight": "Observe the matching new load and wait for wall time to reach it before dispatch.",
    **{k: paired.RULES[k] for k in ("timing", "encoding", "attempts")},
}


def originals(parent):
    require(sha(parent / AB / "SHA256SUMS") == MANIFESTS[AB], "Comparison manifest drift")
    summary = paired_audit.audit(parent / AB)
    prior, ids, _, clients = paired.originals(parent)
    ids.update(r["session"] for r in summary["rows"])
    require(len(ids) == 84 and None not in ids, "Historical session mismatch")
    return prior, ids, list(fixture.SCENARIOS), clients


def schedule(cases):
    require(cases == list(fixture.SCENARIOS), "Incomplete or reordered cases")
    return [{**job, "method": "V2" if job["arm"] == "control" else "V1"} for job in study.schedule()]


def read_turn(method, session, expected):
    if method == "V2":
        return study_events.read_turn(session, expected[0])
    require(method == "V1", "Unknown method")
    return paired_events.read_turn(session, expected)


def policy_ready(box, previous, policy):
    """Wait before sending the prompt. Never adjust an observed event or the trial window."""
    deadline = time.monotonic() + 8
    while True:
        logs = box.logs()
        fresh = [s for s in logs if "CONFIG:LOADED" in s and s not in previous]
        observed = study_clock.capture()
        if fresh and f'[hash:{policy["hash"]}]' in fresh[-1]:
            loaded = study_clock._timestamp(fresh[-1])
            start = observed
            while start["wall_ns"] < loaded:
                require(time.monotonic() < deadline, "Load timestamp still in the future")
                time.sleep(.05)
                start = study_clock.capture()
            return set(logs), fresh[-1], observed, start
        require(time.monotonic() < deadline, "Missing policy load before dispatch")
        time.sleep(.1)


def prepare(box, root, prior, cases, clients):
    study2_gap.verify_environment(box, prior)
    require(digest(agent.config()) == read(root.parent / AB / "plan.json")["model_config_sha256"],
            "Historical model settings changed")
    for case in cases:
        file = case + "-before.json"
        before = read(root.parent / SECOND / file)
        require(fixture.snapshot(box.graf, before["task"]) == before["state"], "Grafana changed")
        save(root / file, before)
    plan = {"run": root.name, "started_at": now(), "clock": study_clock.capture(), "prior": MANIFESTS,
            "criteria": RULES, "clients": clients, "ip": box.ip, "sandbox": box.initial,
            "environment": prior["environment"], "model_config_sha256": digest(agent.config()),
            "policies": prior["policies"], "cases": cases, "slots": schedule(cases),
            "code": {p: sha(HERE / p) for p in CODE}}
    save(root / "plan.json", plan)
    print("PLAN", root, sha(root / "plan.json"), flush=True)
    return plan


def collect(box, root, plan, job, attempt):
    name = label(job, attempt)
    before = read(root / (job["scenario"] + "-before.json"))
    query = before["task"]["query"]
    prompt, version, expected = spec(job["method"], box.ip, query)
    # Clear the previous policy so even consecutive equal grants require a fresh policy load.
    barrier = box.apply(())
    stage(box, job["method"], plan["clients"][job["method"]])
    previous = {line for line in box.logs() if "CONFIG:LOADED" in line}
    policy = box.apply(job["grants"])
    require(policy["hash"] == plan["policies"][job["removed"] or job["arm"]] and policy["version"] > barrier["version"],
            "Policy drift")
    require(fixture.snapshot(box.graf, before["task"]) == before["state"], "Grafana drift")
    box.check_client()
    old, loaded, observed, start = policy_ready(box, previous, policy)
    record = {"job": job, "attempt": attempt, "effective": policy, "barrier": barrier,
              "plan_hash": sha(root / "plan.json"), "before_hash": digest(before), "errors": [],
              "client_sha256": box.client_hash, "started_at": now(), "start": start,
              "preflight": {"load": loaded, "observed": observed}}
    path = root / (name + ".json")
    save(path, record)
    print("START", now(), name, "v", policy["version"], flush=True)
    phase = "agent"
    try:
        meta = agent.run_turn(prompt, version, root / (name + "-agent.json"))
        record["session"] = meta["session"]
        phase = "transcript"
        record["exec"] = read_turn(job["method"], meta["session"], expected)
    except Exception as exc:
        record["errors"].append([phase, type(exc).__name__])
    record["end"] = study_clock.capture()
    record["ended_at"] = now()
    try:
        lines = study.trace(box, old, policy, job)
        record["supervisor"] = lines
        record["fresh_load"] = lines[0] == loaded and loaded not in previous
        record["clock"] = study_clock.validate(record["start"], record["end"], lines)
    except Exception as exc:
        record["errors"].append(["clock" if "supervisor" in record else "supervisor", type(exc).__name__])
    try:
        box.check_client()
        require(box.identity() == box.initial and box.effective() == policy, "Runtime drift")
        record["runtime_verified"] = True
        record["after"] = fixture.snapshot(box.graf, before["task"])
        require(record["after"] == before["state"], "Fixture drift")
    finally:
        save(path, record)
    print("FINISH", now(), name, record.get("session"), record["errors"],
          len(record.get("exec", {}).get("compressed", [])), decisions(record.get("supervisor", [])), flush=True)
    return record


def main():
    parent = Path("evidence")
    prior, old_ids, cases, clients = originals(parent)
    box = Sandbox()
    root = parent / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") +
                     "-study3-" + uuid.uuid4().hex[:6])
    root.mkdir()
    seen, launches = set(), 0
    try:
        plan = prepare(box, root, prior, cases, clients)
        for job in plan["slots"]:
            record = collect(box, root, plan, job, 1)
            launches += 1
            if not record.get("session"):
                created = set(study2_gap.actual_ids(root)) - seen
                if can_relaunch(record, created):
                    save(root / (label(job) + "-no-session.json"), {"prior_ids": sorted(seen), "new_ids": []})
                    time.sleep(3)
                    record = collect(box, root, plan, job, 2)
                    launches += 1
            if record.get("session"):
                sid = record["session"]
                require(sid not in old_ids | seen, "Reused session")
                seen.add(sid)
        require(agent.model_info() == plan["environment"]["model"]
                and digest(agent.config()) == plan["model_config_sha256"], "Model drift")
        for key in cases:
            before = read(root / (key + "-before.json"))
            require(fixture.snapshot(box.graf, before["task"]) == before["state"], "Final Grafana drift")
        save(root / "finish.json", {"ended_at": now(), "clock": study_clock.capture(), "launches": launches,
                                    "sessions": len(seen), "actual_ids": study2_gap.actual_ids(root),
                                    "final_snapshots_unchanged": True, "model_unchanged": True})
    finally:
        save(root / "cleanup-effective.json", box.apply(()))
    (root / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(root.iterdir())))
    print("COLLECTED", len(seen), "sessions", root)


if __name__ == "__main__":
    main()
