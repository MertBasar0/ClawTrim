"""Run the same V3 triplets, sealing independent raw and filtered evidence per turn."""
import datetime as dt
from hashlib import sha256
from pathlib import Path
import time
import uuid

from . import agent, fixture, paired_audit, study2_audit, study2_gap, study3, study3_audit
from . import study3_ledger, study4_verify, study_clock
from .enforcement import HERE, Sandbox, require
from .experiment import digest, save
from .paired import SECOND, can_relaunch, label
from .study import now, read, sha


PRIMARY = "20261220T042356Z-study3-b7ad8d"
EXTRA = "20261220T043550Z-study3-extra-2dfce3"
MANIFESTS = {
    **study3.MANIFESTS,
    PRIMARY: "af773e660757d35352c0c342dd261c3713a495e62d8d148fb74d4b277bd4be44",
    EXTRA: "0be55acc0240d9e7bc1d1cd93424c43c836a85b7a02b41db0d3a8b1c94fcd136",
}
LEDGERS = {
    PRIMARY: "e2ff61c4d0aacd0c7c8d4ebeef58dcac2249c1d91c1296cb5bb8c267d4f71da3",
    EXTRA: "45adee8690f138b3aa076bc9918aca1671848bc772dfe62575345945c4544ebf",
}
CODE = (*study3.CODE, "study3_ledger.py", "study3_audit.py", "study3_gap.py", "study3_gap.sh",
        "study4_verify.py", "study4.py", "study4.sh")
RULES = {
    **study3.RULES,
    "verification": "Preserve the exact original response. Use only observed panel triples and datasource "
                    "UIDs to remove unsupported and duplicate claims. No additions. Missing claims fail. "
                    "Abstain on malformed evidence and denials. Never upgrade an unverified session.",
    "accounting": "Two scores per session. Check both against the original independent reference. "
                  "Do not score a launch with no session. Match interrupted turns to the isolated ledger.",
}


def originals(parent):
    for run, expected in MANIFESTS.items():
        require(sha(parent / run / "SHA256SUMS") == expected, "Prior manifest drift")
    for run, expected in LEDGERS.items():
        require(sha(study3_ledger.sidecar(parent / run)) == expected, "Prior ledger drift")
    previous = study3_audit.audit(parent / PRIMARY, parent / EXTRA)
    ids = {read(file)["session"] for name in study3.MANIFESTS
           for file in (parent / name).glob("*-agent.json")}
    ids.update(row["session"] for row in previous["rows"])
    require(len(ids) == 114 and None not in ids, "Historical session mismatch")
    prior = read(parent / SECOND / "plan.json")
    v3 = read(parent / PRIMARY / "plan.json")
    require(v3["slots"] == study3.schedule(v3["cases"]), "Historical jobs changed")
    return prior, ids, v3["cases"], v3["clients"]


def verification(record, meta, ip, query):
    """Evaluate observations before offline scoring. No fixture state or reference answer supplied."""
    job, event = record["job"], record.get("exec", {})
    raw = meta.get("final")
    observations = event.get("result")
    metadata = {
        "raw_sha256": sha256(raw.encode()).hexdigest() if isinstance(raw, str) else None,
        "observations_sha256": digest(observations) if observations is not None else None,
        "session": record.get("session"), "index": job["index"], "attempt": record["attempt"],
    }
    outcome = study4_verify.abstain("unavailable")
    if record.get("runtime_verified") and not record["errors"] and record.get("session") == meta.get("session"):
        try:
            study2_audit.check_trace(record, ip)
            if job["arm"] == "control":
                study2_audit.check_turn(meta, event, ip, query)
                outcome = study4_verify.abstain("control")
            else:
                paired_audit.check_turn(job["method"], meta, event, ip, query)
                outcome = study4_verify.verify(raw, observations)
        except (RuntimeError, LookupError, ValueError, TypeError, AttributeError):
            outcome = study4_verify.abstain("unavailable")
    return {**metadata, **outcome}


def collect(box, root, plan, job, attempt):
    record = study3.collect(box, root, plan, job, attempt)
    stem = label(job, attempt)
    path = root / (stem + "-agent.json")
    meta = read(path) if path.is_file() else {}
    query = read(root / (job["scenario"] + "-before.json"))["task"]["query"]
    result = verification(record, meta, plan["ip"], query)
    save(root / (stem + "-verification.json"), result)
    print("VERIFY", stem, result["state"], len(result["rejected"]), len(result["missing"]), flush=True)
    return record


def prepare(box, root, prior, cases, clients):
    study2_gap.verify_environment(box, prior)
    require(digest(agent.config()) == read(root.parent / PRIMARY / "plan.json")["model_config_sha256"],
            "Historical model settings changed")
    for case in cases:
        file = case + "-before.json"
        before = read(root.parent / SECOND / file)
        require(fixture.snapshot(box.graf, before["task"]) == before["state"], "Grafana changed")
        save(root / file, before)
    plan = {"run": root.name, "started_at": now(), "clock": study_clock.capture(), "prior": MANIFESTS,
            "criteria": RULES, "clients": clients, "ip": box.ip, "sandbox": box.initial,
            "environment": prior["environment"], "model_config_sha256": digest(agent.config()),
            "policies": prior["policies"], "cases": cases, "slots": study3.schedule(cases), "ledgers": LEDGERS,
            "code": {p: sha(HERE / p) for p in CODE}}
    save(root / "plan.json", plan)
    print("PLAN", root, sha(root / "plan.json"), flush=True)
    return plan


def main():
    parent = Path("evidence")
    prior, old_ids, cases, clients = originals(parent)
    box = Sandbox()
    root = parent / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") +
                     "-study4-" + uuid.uuid4().hex[:6])
    root.mkdir()
    seen, exported, launches = set(), set(), 0
    try:
        plan = prepare(box, root, prior, cases, clients)
        for job in plan["slots"]:
            record = collect(box, root, plan, job, 1)
            launches += 1
            if not record.get("session"):
                created = set(study2_gap.actual_ids(root)) - seen
                require(len(created) <= 1 and created.isdisjoint(old_ids), "Unexpected new sessions")
                if can_relaunch(record, created):
                    save(root / (label(job) + "-no-session.json"), {"prior_ids": sorted(seen), "new_ids": []})
                    time.sleep(3)
                    record = collect(box, root, plan, job, 2)
                    launches += 1
            sid = record.get("session")
            if sid:
                require(sid not in old_ids | seen, "Reused session")
                exported.add(sid)
                seen.add(sid)
            else:
                created = set(study2_gap.actual_ids(root)) - seen
                require(len(created) <= 1 and created.isdisjoint(old_ids), "Unexpected ledger entry")
                seen.update(created)
        require(agent.model_info() == plan["environment"]["model"]
                and digest(agent.config()) == plan["model_config_sha256"], "Model drift")
        for key in cases:
            before = read(root / (key + "-before.json"))
            require(fixture.snapshot(box.graf, before["task"]) == before["state"], "Final Grafana drift")
        save(root / "finish.json", {"ended_at": now(), "clock": study_clock.capture(), "launches": launches,
                                    "sessions": len(exported), "actual_ids": study2_gap.actual_ids(root),
                                    "final_snapshots_unchanged": True, "model_unchanged": True})
    finally:
        save(root / "cleanup-effective.json", box.apply(()))
    (root / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(root.iterdir())))
    ledger = study3_ledger.collect(root)
    require({e["session"] for e in ledger["entries"]} == seen, "Ledger mismatch")
    save(study3_ledger.sidecar(root), ledger)
    print("COLLECTED", len(seen), "sessions", root, "CLI", len(exported))


if __name__ == "__main__":
    main()
