"""Finish only V3 slots that failed before OpenClaw created a session."""
import datetime as dt
from pathlib import Path
import sys
import uuid

from . import agent, fixture, study2_gap, study3, study3_audit, study3_ledger, study_clock
from .enforcement import Sandbox, require
from .experiment import digest, save
from .study import now, read, sha


def main(primary):
    summary = study3_audit.audit(primary)
    jobs = study3_audit.empty_slots(primary, summary)
    info = study3_audit.supplement(primary, summary)
    require(jobs and study3_ledger.collect(primary) == read(study3_ledger.sidecar(primary))
            and study2_gap.actual_ids(primary) == info["original_ids"], "No safe empty slots")
    original = read(primary / "plan.json")
    box = Sandbox()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = primary.parent / f"{stamp}-study3-extra-{uuid.uuid4().hex[:6]}"
    root.mkdir()
    try:
        study2_gap.verify_environment(box, read(primary.parent / study3.SECOND / "plan.json"))
        require(digest(agent.config()) == original["model_config_sha256"]
                and box.initial["name"] == original["sandbox"]["name"], "Different lab or model config")
        for case in original["cases"]:
            filename = case + "-before.json"
            data = read(primary / filename)
            require(fixture.snapshot(box.graf, data["task"]) == data["state"], "Grafana changed")
            save(root / filename, data)
        plan = {**original, "run": root.name, "slots": jobs, "sandbox": box.initial, "started_at": now(),
                "clock": study_clock.capture(), "supplement": info}
        save(root / "plan.json", plan)
        print("PLAN", root, sha(root / "plan.json"), [j["index"] for j in jobs], flush=True)
        records = [study3.collect(box, root, plan, job, 2) for job in jobs]
        require(agent.model_info() == plan["environment"]["model"]
                and digest(agent.config()) == plan["model_config_sha256"], "Model changed")
        for case in plan["cases"]:
            data = read(root / (case + "-before.json"))
            require(fixture.snapshot(box.graf, data["task"]) == data["state"], "Final drift")
        ids = study2_gap.actual_ids(root)
        require(set(ids).isdisjoint(info["original_ids"]), "Reused session")
        save(root / "finish.json", {"ended_at": now(), "clock": study_clock.capture(), "launches": len(jobs),
                                    "sessions": sum(bool(r.get("session")) for r in records),
                                    "actual_ids": ids, "final_snapshots_unchanged": True, "model_unchanged": True})
    finally:
        save(root / "cleanup-effective.json", box.apply(()))
    (root / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(root.iterdir())))
    print("COLLECTED", len(ids), "sessions", root)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
