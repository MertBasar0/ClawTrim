"""Host-side Grafana revision oracle and checks for the temporary read task."""
from datetime import datetime
import json
from pathlib import Path
import re
import secrets
import time

from . import access, fixture
from .enforcement import require

TOOL = "list_dashboard_versions"


def _path(uid):
    require(isinstance(uid, str) and re.fullmatch(r"ct-[0-9a-f]{12}", uid),
            "Expected a lab dashboard UID")
    return "dashboards/uid/" + uid


def prepare(box, task):
    """Create a separate rollout dashboard. Only the host saves revisions."""
    template = task["dashboard_uids"][0]
    source = fixture._api(box.graf, _path(template))["dashboard"]
    require(source["uid"] == template and source["title"].startswith(task["query"] + " "),
            "Wrong source dashboard")
    uid = "ct-" + secrets.token_hex(6)
    title = "Release monitoring " + uid
    require(uid not in (*task["dashboard_uids"], task["decoy_uid"]) and task["query"] not in title,
            "History and diagnosis fixtures must be disjoint")
    board = {"uid": uid, "title": title, "panels": source["panels"],
             "schemaVersion": source["schemaVersion"]}
    release = secrets.token_hex(4)
    messages = ["Create rollout dashboard", f"Start canary for release {release}",
                f"Promote release {release} to all regions"]
    for version, message in enumerate(messages, 1):
        if version > 1:
            # Separate saves even when Grafana records whole seconds.
            time.sleep(1.05)
            board["description"] = "Canary" if version == 2 else "All regions"
        saved = fixture._api(box.graf, "dashboards/db",
                             {"dashboard": board, "overwrite": False, "message": message})
        require(saved.get("status") == "success" and saved.get("uid") == uid,
                "Grafana did not confirm the revision")
        board = fixture._api(box.graf, _path(uid))["dashboard"]
        require(board["uid"] == uid and board["title"] == title and board["version"] == version,
                "Unexpected rollout dashboard revision")
    truth = snapshot(box, uid)
    require([row["message"] for row in expected(truth)["versions"]] == list(reversed(messages[-2:])),
            "Saved rollout messages differ from Grafana history")
    return truth


def snapshot(box, uid):
    """Read both the current dashboard and its version list directly from Grafana."""
    path = _path(uid)
    board = fixture._api(box.graf, path)["dashboard"]
    page = fixture._api(box.graf, path + "/versions")
    require(board.get("uid") == uid and isinstance(page, dict) and page.get("continueToken") == ""
            and isinstance(page.get("versions"), list), "Incomplete Grafana history page")
    versions = []
    for row in page["versions"]:
        require(isinstance(row, dict) and row.get("uid") == uid, "Mismatched history dashboard")
        versions.append({key: row.get(key) for key in ("version", "message", "created")})
    return {"uid": uid, "dashboard": board, "versions": versions}


def expected(state):
    """Derive the answer independently, including when revisions tie on the clock."""
    board, versions = state.get("dashboard"), state.get("versions")
    require(isinstance(board, dict) and state.get("uid") and board.get("uid") == state["uid"]
            and type(board.get("version")) is int
            and board["version"] == 3 and isinstance(versions, list) and len(versions) == 3,
            "Expected the complete three-version dashboard")
    by_number = {}
    times = {}
    for row in versions:
        require(isinstance(row, dict) and type(row.get("version")) is int
                and isinstance(row.get("message"), str) and row["message"].strip()
                and isinstance(row.get("created"), str)
                and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z", row["created"]),
                "Malformed Grafana revision")
        try:
            times[row["version"]] = datetime.fromisoformat(row["created"][:-1])
        except ValueError as error:
            raise RuntimeError("Invalid UTC revision time") from error
        by_number[row["version"]] = {k: row[k] for k in ("version", "message", "created")}
    require(set(by_number) == {1, 2, 3} and len({row["message"] for row in versions}) == 3,
            "Ambiguous Grafana history")
    require(times[1] <= times[2] <= times[3], "Non-monotonic Grafana history")
    return {"versions": [by_number[3], by_number[2]]}


def client_source(box):
    return box.client + "\n" + Path(__file__).with_name("history_client.py").read_text()


def probe(box, uid):
    _path(uid)
    return json.loads(box.run("python3", "-I", "-", box.ip, uid, stdin=client_source(box)))


def verify_result(result, truth, allowed, *, refusal=None):
    """Require an exact read or a native L7 rejection, never a generic HTTP failure."""
    require(type(allowed) is bool and isinstance(result, dict)
            and type(result.get("http_status")) is int, "Invalid history observation")
    if refusal is not None:
        require(not allowed and refusal in ("wrong-uid", "spent")
                and result == {"calls": [{"tool": TOOL, "decision": "deny", "detail": refusal}],
                               "http_status": 403, "blocked": {"layer": "clawtrim", "reason": refusal}},
                "Missing ClawTrim dashboard denial")
    elif allowed:
        require(result == {"calls": [{"tool": TOOL, "decision": "allow"}],
                           "http_status": 200, **expected(truth)}
                and all(type(r["version"]) is int for r in result["versions"]),
                "History read differs from the REST oracle")
    else:
        blocked = result.get("blocked")
        detail = blocked.get("detail") if isinstance(blocked, dict) else None
        require(isinstance(detail, str) and detail.startswith("MCP tool call has no matching allow rule")
                and result == {"calls": [{"tool": TOOL, "decision": "deny", "detail": detail}],
                               "http_status": 403, "blocked": {"error": "policy_denied", "layer": "l7",
                                                               "policy": "grafana", "detail": detail}},
                "Missing native L7 history denial")


def verify_counters(before, after, allowed):
    """Take both samples outside the host REST checks, which also hit /versions."""
    require(type(allowed) is bool and TOOL in before and set(before) == set(after)
            and set(before) <= set(access.TOOLS), "Missing Grafana version counter")
    for tool, start in before.items():
        end = after[tool]
        require(type(start) is int and type(end) is int and start >= 0
                and end - start == int(allowed and tool == TOOL),
                f"Unexpected Grafana counter delta for {tool}")
