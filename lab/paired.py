"""Compare the original diagnosis protocols within scenario and permission level."""
import datetime as dt
from hashlib import sha256
from pathlib import Path
import time
import uuid

from . import agent, fixture, paired_events, study, study2, study2_gap, study_clock
from .enforcement import HERE, Sandbox, decisions, require
from .experiment import digest, save
from .study import now, read, sha


SECOND = "20261220T032218Z-study2-6d33d6"
EXTRA = "20261220T033634Z-study2-extra-b6d9c8"
MANIFESTS = {study2.FIRST: study2.FIRST_DIGEST,
             SECOND: "ec41da84c427f06356d333a2da10087b79f17a5c6ebc5c36b62dfd4bb73d9f4c",
             EXTRA: "283684248fbd8b7d0c1f9666b5931704b741e5ddff246495d4d3d726b1bb51f0"}
CODE = (*study2.SOURCES, "study2_audit.py", "study_client.py", "study2_gap.py", "paired.py",
        "paired.sh", "paired_events.py")
RULES = {
    "selection": "Scenarios with extra findings in prior V2 diagnosis sessions. "
                 "Compare V1 and V2 on both 6 and 3 grants. No synthetic denials.",
    "methods": "Exact historical prompt and client for each method. V1 two exec calls, V2 one exec. "
               "Same model digest, settings, sandbox identity, fixture and approved tool set per pair.",
    "timing": study2.CRITERIA["clock"], "encoding": study2.CRITERIA["encoding"],
    "order": "Reverse the four slots on alternate cases. Require the V2 MCP order for both "
             "methods including any batched exec. Different tool ordering is inconclusive.",
    "grading": "V2 evidence requirements. Only complete, unchanged, exact, duplicate-free reports pass. "
               "Extra, missing or malformed findings fail. Missing session or unverifiable evidence is "
               "inconclusive. Check equality of the two raw observations per pair before comparing.",
    "attempts": "Never retry a started session. Only a pre-session launch failure with no transcript, "
                "no session and no tool decision can be relaunched once. Keep both records.",
}


def originals(parent):
    for name, expected in MANIFESTS.items():
        require(sha(parent / name / "SHA256SUMS") == expected, "Historical manifest drift")
    second = study2_gap.combine(parent / SECOND, parent / EXTRA)
    first, ids = study2.baseline(parent)
    v2 = read(parent / SECOND / "plan.json")
    ids.update(r["session"] for r in second["rows"])
    require(len(ids) == 60 and None not in ids, "Historical session mismatch")
    selected = sorted({r["scenario"] for r in second["rows"] if r["status"] == "FAIL"
                       and r["comparison"] and r["comparison"]["extra"]})
    require(selected == ["S03", "S04", "S07", "S08", "S09", "S10"], "Wrong selection")
    clients = {"V1": first["client_sha256"], "V2": v2["client_sha256"]}
    return v2, ids, selected, clients


def schedule(cases):
    conditions = {(s["scenario"], s["arm"]): s for s in study.schedule() if not s["removed"]}
    jobs = []
    for n, case in enumerate(cases):
        arms = ("wide", "minimum") if n % 2 == 0 else ("minimum", "wide")
        for arm in arms:
            reverse = n % 2
            for method in (("V2", "V1") if reverse else ("V1", "V2")):
                jobs.append({**conditions[case, arm], "method": method, "index": len(jobs)+1})
    return jobs


def spec(method, ip, query):
    if method == "V1":
        return study.message(ip, query), study.PROMPT_ID, [
            f"python3 -I /sandbox/ct.py {ip} {kind} {query}" for kind in ("panels", "sources")]
    require(method == "V2", "Unknown protocol")
    return study2.message(ip, query), study2.PROMPT, [study2.exec_command(ip, query)]


def label(job, attempt=1):
    suffix = "" if attempt == 1 else "-second-launch"
    return study2.stem(job) + "-" + job["method"] + suffix


def stage(box, method, expected):
    if method == "V1":
        box.stage(study=True)
    else:
        script = study2.client_script()
        box.run("sh", "-c", "cat > /sandbox/ct.py", stdin=script)
        box.client_hash = sha256(script.encode()).hexdigest()
    require(box.client_hash == expected, "Historical client drift")
    box.check_client()


def prepare(box, root, prior, cases, clients):
    study2_gap.verify_environment(box, prior)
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
    require(policy["hash"] == plan["policies"][job["arm"]] and policy["version"] > barrier["version"],
            "Policy drift")
    require(fixture.snapshot(box.graf, before["task"]) == before["state"], "Grafana drift")
    old = set(box.logs())
    record = {"job": job, "attempt": attempt, "effective": policy, "barrier": barrier,
              "plan_hash": sha(root / "plan.json"), "before_hash": digest(before), "errors": [],
              "client_sha256": box.client_hash, "started_at": now(), "start": study_clock.capture()}
    path = root / (name + ".json")
    save(path, record)
    print("START", now(), name, "v", policy["version"], flush=True)
    phase = "agent"
    try:
        meta = agent.run_turn(prompt, version, root / (name + "-agent.json"))
        record["session"] = meta["session"]
        phase = "transcript"
        record["exec"] = paired_events.read_turn(meta["session"], expected)
    except Exception as exc:
        record["errors"].append([phase, type(exc).__name__])
    record["end"] = study_clock.capture()
    record["ended_at"] = now()
    try:
        lines = study.trace(box, old, policy, job)
        record["supervisor"] = lines
        record["fresh_load"] = lines[0] not in previous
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


def can_relaunch(record, created):
    return (record["attempt"] == 1 and not record.get("session") and not created
            and not record.get("exec") and ["agent", "CalledProcessError"] in record["errors"]
            and bool(record.get("supervisor")) and not decisions(record["supervisor"]))


def main():
    parent = Path("evidence")
    prior, old_ids, cases, clients = originals(parent)
    box = Sandbox()
    root = parent / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") +
                     "-paired-" + uuid.uuid4().hex[:6])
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
