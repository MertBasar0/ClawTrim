"""Redact and verify two recorded sandbox-to-MCP network controls offline."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import re
import subprocess

from .enforcement import require
from .single_projection import encode
from .study4_verify import _unique


RUNS = ("20261224T040551Z-single-759d8cfe", "20261224T040917Z-single-14b491ff")
ROUTES = ("before", "armed", "spent", "after")
TURNS = (
    ("before", "A", "openshell", "policy_denied", 403, 0),
    ("other", "B", "clawtrim", "wrong-uid", 403, 0),
    ("during", "A", "grafana", "allow", 200, 1),
    ("repeat", "A", "clawtrim", "spent", 403, 0),
    ("after", "A", "openshell", "policy_denied", 403, 0),
)
# Public checks use only the reviewed extract. Private checks also pin the
# isolated lab's verification script and manifest before running that script.
PUBLIC_SHA256 = "979c881c24ad0ff99b9caf40868aba1c7afc16aa0ac3f185fb91271a97d260dc"
MANIFEST_SHA256 = "00c88ef5ec82485744dd818221928c724f5ec469783b046eb9377b07b2ff9fae"


def _audit(root):
    packages = list((root / "submit-local").glob("route-20261224-0701-*"))
    require(len(packages) == 1, "Private network package missing or ambiguous")
    package, = packages
    manifest = (package / "SHA256SUMS").read_bytes()
    require(sha256(manifest).hexdigest() == MANIFEST_SHA256, "Unreviewed network package")
    files = {path: digest for digest, path in (line.split("  ") for line in manifest.decode().splitlines())}
    script = package / "verify.sh"
    require(script.resolve() == script.absolute() and sha256(script.read_bytes()).hexdigest() == files["verify.sh"],
            "Unreviewed network verifier")
    # The pinned script checks all input files before importing the private
    # verifier. It replays the raw events and both independent SQLite archives.
    try:
        subprocess.run(["bash", "verify.sh"], cwd=package, env={"PATH": "/usr/bin:/bin"},
                       stdout=subprocess.PIPE, check=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("Private network audit failed") from exc
    return package


def project(root):
    """Rebuild the extract on the recording host without copying any private identifiers."""
    from .history_audit import _time
    from .history_replay import _read

    package = _audit(root)
    data = {}
    for index, run in enumerate(RUNS, 1):
        summary = _read(package, f"verified-{index}")
        path = package / "copy/evidence" / run
        receipt, gate = _read(path, "approval/revocation"), _read(path, "approval/gate")
        meta = dict(mode=summary["approval"], openshell=summary["openshell"].removeprefix("openshell "),
                    model=summary["model"])
        require(summary["run"] == run and summary["verified"] is summary["restored"] is True
                and all(data.get(k, v) == v for k, v in meta.items()), "Inconsistent network runs")
        if not data:
            data.update(meta, runs=[])
        clock = receipt["monotonic"]
        started = datetime.fromisoformat(receipt["started"]).timestamp()

        def ms(t):
            return round((t - clock["started"]) * 1000, 1)

        routes = []
        for stage, result in zip(ROUTES, summary["routes"], strict=True):
            route = _read(path, "route" if stage == "armed" else f"network-{stage}/route")
            routes.append(dict(stage=result["stage"], atMs=round(result["seconds_from_window_start"] * 1000),
                               utc=_iso(result["utc"]), version=result["policy_version"], hash=route["policy"]["hash"],
                               reason=result["decision"], http=result["direct_http"],
                               hostChecks=result["host_initializations"], historyDelta=result["history_delta"]))

        # An active turn's decision time belongs to the gate. Before and after
        # the grant, native denials have only an OpenShell supervisor timestamp.
        turns = []
        for i, item in enumerate(summary["turns"]):
            if item["stage"] in ("before", "after"):
                event = _read(path, item["stage"])["supervisor"][1]
                at = round((_time(event) - started) * 1000)
            else:
                at = ms(gate["events"][i - 1]["at"])
            turns.append(dict(stage=item["stage"], target=item["target"], atMs=at,
                              layer=item["layer"], reason=item["reason"], http=item["http"],
                              historyDelta=item["history_delta"], write=item["write"]))
        data["runs"].append(dict(run=run, startedUtc=_iso(receipt["started"]), ttl=summary["ttl"],
                                 openedMs=ms(gate["started"]), spentMs=ms(gate["events"][1]["at"]),
                                 revokingMs=receipt["revoke_at_ms"], restoredMs=ms(clock["revoked"]),
                                 rollbackMs=receipt["rollback_ms"], routes=routes, turns=turns,
                                 diagnosis=summary["diagnosis"], archivedExecs=summary["archived_execs"]))
    validate(data)
    return data


def _iso(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(instant.tzinfo == timezone.utc, "Expected UTC")
    return instant.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _utc_ms(value):
    require(_iso(value) == value, "Expected millisecond UTC network evidence")
    return round(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)


def _fields(row, names):
    require(type(row) is dict and set(row) == set(names.split()), "Unexpected network fields")


def _check_run(item, run):
    _fields(item, "run startedUtc ttl openedMs spentMs revokingMs restoredMs rollbackMs routes turns diagnosis archivedExecs")
    start = _utc_ms(item["startedUtc"])
    require(item["run"] == run and type(item["ttl"]) is int and item["ttl"] == 90
            and type(item["archivedExecs"]) is int and item["archivedExecs"] == 9
            and item["diagnosis"] == [3, 3] and all(type(x) is int for x in item["diagnosis"])
            and type(item["routes"]) is list and type(item["turns"]) is list,
            "Unexpected network trial or missing diagnoses")
    for route, stage, version in zip(item["routes"], ROUTES, (3, 4, 4, 5), strict=True):
        _fields(route, "stage atMs utc version hash reason http hostChecks historyDelta")
        require(route["stage"] == stage and type(route["atMs"]) is int
                and _utc_ms(route["utc"]) == start + route["atMs"]
                and type(route["version"]) is int and route["version"] == version
                and re.fullmatch("[a-f0-9]{64}", route["hash"])
                and route["reason"] == "transparent_tcp_policy_denied" and route["http"] is None
                and type(route["hostChecks"]) is int and route["hostChecks"] == 2
                and type(route["historyDelta"]) is int and route["historyDelta"] == 0,
                "Invalid direct TCP denial or host control")
    baseline, armed, spent, restored = [r["hash"] for r in item["routes"]]
    require(baseline == restored != armed == spent, "Inconsistent network policies")
    for turn, expected in zip(item["turns"], TURNS, strict=True):
        _fields(turn, "stage target atMs layer reason http historyDelta write")
        require(type(turn["http"]) is type(turn["write"]) is type(turn["historyDelta"]) is int
                and turn["write"] == 403 and expected == (turn["stage"], turn["target"], turn["layer"],
                                                        turn["reason"], turn["http"], turn["historyDelta"]),
                "Wrong agent target, denial layer, status or history count")
    before, active, used, after = [r["atMs"] for r in item["routes"]]
    first, other, allowed, retry, last = [t["atMs"] for t in item["turns"]]
    opening, consumption, revoke, finish, rollback = (item[k] for k in
        ("openedMs", "spentMs", "revokingMs", "restoredMs", "rollbackMs"))
    require(all(type(t) in (int, float) and math.isfinite(t) and round(t, 1) == t
                for t in (first, other, allowed, retry, last, opening, consumption, revoke, finish, rollback))
            and before < first < 0 < opening < active < other < allowed == consumption < used < retry
            < revoke < finish < after < last < item["ttl"] * 1000 and rollback > 0
            and abs(finish - revoke - rollback) <= 0.11, "Invalid network timeline or rollback")
    return start + before, start + last


def validate(data):
    """Check the network decisions and the agent's separate HTTP results without lab access."""
    try:
        _fields(data, "mode openshell model runs")
        require(data["mode"] == "scripted-test" and data["openshell"] == "0.1.9"
                and data["model"] == "gpt-oss:20b" and type(data["runs"]) is list,
                "Unexpected network configuration")
        previous = 0
        for item, run in zip(data["runs"], RUNS, strict=True):
            earliest, latest = _check_run(item, run)
            lab_start = datetime.strptime(run[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            require(previous < lab_start.timestamp() * 1000 < earliest, "Reused or overlapping network run")
            previous = latest
    except (LookupError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise RuntimeError("Malformed network projection") from exc


def public_data(root, *, audit_local=False):
    raw = (root / "docs/network-audit.json").read_bytes()
    require(sha256(raw).hexdigest() == PUBLIC_SHA256, "Unreviewed network projection")
    data = json.loads(raw, object_pairs_hook=_unique)
    validate(data)
    if audit_local:
        require(encode(project(root)) == raw, "Private network recordings and replay disagree")
    return data
