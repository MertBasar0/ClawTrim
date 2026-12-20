"""Replay the single archived V3 S04 false positive. This never launches an agent."""
import json
from pathlib import Path

from . import study4, study4_audit
from .enforcement import require
from .study import read, sha


def replay(parent):
    root = Path(parent) / study4.PRIMARY
    require(sha(root / "SHA256SUMS") == study4.MANIFESTS[root.name], "Unexpected V3 archive")
    hashes = {name: checksum for checksum, name in
              (line.split("  ", 1) for line in (root / "SHA256SUMS").read_text().splitlines())}
    stem = "10-S04-minimum-V1"
    files = ("plan.json", "S04-before.json", stem + ".json", stem + "-agent.json")
    for name in files:
        require(sha(root / name) == hashes[name], "Changed historical input")
    plan, before, record, meta = [read(root / name) for name in files]
    decision = study4.verification(record, meta, plan["ip"], before["task"]["query"])
    raw, filtered = study4_audit.grades(before, record, meta, plan["ip"], decision)
    require(raw["status"] == "FAIL" and filtered["status"] == "PASS" and
            decision["rejected"] == [
                {"finding": {"dashboard_uid": "ct-0d30ca02da53", "panel": "Deploys",
                             "datasource_uid": "ct-south"}, "reason": "source_present"}
            ], "Archived false positive regression")
    return {"kind": "archived_v3_replay", "new_sessions": 0, "run": root.name, "session": meta["session"],
            "inputs": {name: hashes[name] for name in files}, "raw_text": meta["final"],
            "raw_status": raw["status"], "verified_status": filtered["status"], "verification": decision}


if __name__ == "__main__":
    print(json.dumps(replay(Path("evidence")), indent=2, ensure_ascii=False))
