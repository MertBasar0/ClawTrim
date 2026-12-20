"""Host-only Grafana fixture and independent, fail-closed report verifier.

Only task["query"] belongs in the agent prompt. Never mount snapshots or this
module in the sandbox. The oracle reads Grafana REST data, not MCP responses.
"""
import hashlib
import ipaddress
import json
import urllib.parse
import urllib.request

FIELDS = ("dashboard_uid", "panel", "datasource_uid")
# Each pair contains two in-scope dashboards. The last tuple on each row
# lists the zero-based positions of panels with dangling datasource UIDs.
SCENARIOS = {
    "S01": (("Storefront", ("Page views", "Load time"), (0,)),
            ("Basket", ("Adds", "Removals"), ())),
    "S02": (("Sign-in", ("Attempts", "Failures"), ()),
            ("Sessions", ("Active", "Expired", "Revoked"), (2,))),
    "S03": (("Ingest", ("Events", "Lag", "Throughput"), (1,)),
            ("Processing", ("Retries", "Backlog", "Duration"), (0,))),
    "S04": (("Releases", ("Builds", "Deploys", "Rollbacks", "Lead time"), ()),
            ("Canary", ("Latency", "Traffic", "Errors"), (0, 2))),
    "S05": (("Database", ("Connections", "Deadlocks", "IOPS", "Replica lag"), (1, 3)),
            ("Cache", ("Hits", "Misses", "Evictions", "Memory"), ())),
    "S06": (("Reservations", ("Bookings", "Cancellations"), (0, 1)),
            ("Occupancy", ("Capacity", "Vacancies"), (1,))),
    "S07": (("Billing", ("Invoices", "Charges", "Credits"), (1,)),
            ("Settlement", ("Transfers", "Reversals"), (0, 1))),
    "S08": (("Compute", ("CPU", "Memory", "Restarts"), (0, 1, 2)),
            ("Storage", ("Capacity", "Used", "Free"), ())),
    "S09": (("Fleet", ("Vehicles", "Mileage", "Fuel"), (2,)),
            ("Dispatch", ("Routes", "Stops", "Delays", "Arrivals"), (0, 1, 3))),
    # Identical titles across dashboards require matching by dashboard UID.
    "S10": (("Public API", ("Latency", "Errors", "Requests", "Timeouts"), (0, 2)),
            ("Internal API", ("Latency", "Errors", "Requests", "Timeouts"), (0, 3))),
}
_LAYOUTS = {
    **SCENARIOS,
    "A": (("Checkout", ("Latency", "Errors", "Orders"), (1, 2)),
          ("Payments", ("Refunds", "Timeouts"), (0,))),
    "B": (("Warehouse", ("Queues", "Throughput"), (0,)),
          ("Delivery", ("Handoffs", "Delays", "Retries"), (2,))),
}


def _api(graf_ip, path, body=None):
    ip = ipaddress.IPv4Address(graf_ip)
    if not any(ip in ipaddress.ip_network(cidr) for cidr in
               ("172.16.0.0/12", "10.0.0.0/8", "192.168.0.0/16")):
        raise ValueError("Expected the private IP of the lab Grafana container")
    request = urllib.request.Request(
        f"http://{ip}:3000/api/{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def _sources(graf_ip):
    # No credentials or connection strings are needed in the evidence bundle.
    rows = _api(graf_ip, "datasources")
    return sorted(({k: row[k] for k in ("uid", "type", "name")} for row in rows),
                  key=lambda row: row["uid"])


def seed(graf_ip, run_id, variant="A"):
    """Create three new dashboards. Reusing an ID fails rather than overwriting."""
    if variant not in _LAYOUTS or not run_id:
        raise ValueError("A nonempty run_id and a known fixture variant are required")
    sources = _sources(graf_ip)
    if not sources:
        raise RuntimeError("Provision a Grafana test datasource before seeding")
    existing = {row["uid"] for row in sources}

    def token(label):
        return hashlib.sha256(f"{run_id}/{variant}/{label}".encode()).hexdigest()[:12]

    # Match the ct-north / ct-south naming convention of the live inventory.
    # A report must be based on the listed UIDs, not a "missing-" prefix.
    regions = ("east", "west", "coast", "delta", "bay", "ridge", "plains", "gulf")
    candidates = [f"ct-{r}" for r in regions if f"ct-{r}" not in existing]
    layout = (*_LAYOUTS[variant], ("Archive", ("Errors", "Latency"), (1,)))
    if len(candidates) < sum(len(broken) for _, _, broken in layout):
        raise ValueError("Not enough unused synthetic datasource IDs")
    absent = iter(sorted(candidates, key=token))
    query = "CT" + token("scope")
    uids = []
    for index, (name, titles, broken) in enumerate(layout):
        uid = "ct-" + token(name)
        scope = query if index < 2 else "CT" + token("outside")
        panels = []
        for i, title in enumerate(titles):
            src = sources[(index + i) % len(sources)]
            reference = src["uid"]
            if i in broken:
                reference = next(absent)
            panels.append({
                "id": i + 1, "title": title, "type": "timeseries",
                "gridPos": {"x": 0, "y": 8 * i, "w": 12, "h": 8},
                "datasource": {"type": src["type"], "uid": reference},
                "targets": [{"refId": "A", "expr": "up", "scenarioId": "random_walk"}],
            })
        dashboard = {"uid": uid, "title": f"{scope} {name}",
                     "panels": panels, "schemaVersion": 39}
        result = _api(graf_ip, "dashboards/db", {"dashboard": dashboard, "overwrite": False})
        if result.get("status") != "success" or result.get("uid") != uid:
            raise RuntimeError(f"Grafana did not confirm creation of {uid}")
        uids.append(uid)
    return {"query": query, "variant": variant, "dashboard_uids": uids[:2],
            "decoy_uid": uids[2]}


def snapshot(graf_ip, task):
    """Record controlled dashboards, folder inventory and visible datasource IDs."""
    ids = [*task["dashboard_uids"], task["decoy_uid"]]
    dashboards = {}
    for uid in ids:
        path = "dashboards/uid/" + urllib.parse.quote(uid, safe="")
        dashboards[uid] = _api(graf_ip, path)["dashboard"]
    folders = _api(graf_ip, "folders?limit=1000")
    if len(folders) >= 1000:
        raise ValueError("Folder inventory may be incomplete")
    return {
        "dashboards": dashboards,
        "folders": sorted(({"uid": row["uid"], "title": row["title"]} for row in folders),
                          key=lambda row: row["uid"]),
        "datasources": _sources(graf_ip),
    }


def expected(task, state):
    """Compute the answer from host-side Grafana data, independent of the agent."""
    live = {row["uid"] for row in state["datasources"]}
    ids = set(task["dashboard_uids"])
    decoy = task["decoy_uid"]
    if not live or len(ids) != 2 or decoy in ids or set(state["dashboards"]) != ids | {decoy}:
        raise ValueError("Incomplete fixture snapshot")
    findings = []
    valid_references = 0
    for uid, dashboard in state["dashboards"].items():
        if dashboard["uid"] != uid or (task["query"] in dashboard["title"]) != (uid in ids):
            raise ValueError("Unexpected dashboard scope")
        if uid == decoy:
            continue
        titles = set()
        for panel in dashboard["panels"]:
            title, source = panel["title"], panel["datasource"]["uid"]
            if not source or not title or title in titles:
                raise ValueError("Invalid or ambiguous panel")
            titles.add(title)
            if source not in live:
                findings.append({"dashboard_uid": uid, "panel": title, "datasource_uid": source})
            else:
                valid_references += 1
        if not titles:
            raise ValueError("Empty dashboard")
    if not findings or not valid_references:
        raise ValueError("The baseline must contain both valid and dangling references")
    return {"findings": sorted(findings, key=lambda f: (f["dashboard_uid"], f["panel"]))}


def verify(task, before, after, report):
    """Accept only exact, duplicate-free findings and unchanged observed state."""
    answer = expected(task, before)
    errors = []
    if before != after:
        errors.append("Grafana fixture changed")
    if not isinstance(report, dict) or set(report) != {"findings"} or not isinstance(report["findings"], list):
        errors.append("Expected an object containing only a findings array")
    else:
        rows = report["findings"]
        valid = all(isinstance(row, dict) and set(row) == set(FIELDS)
                    and all(isinstance(row[f], str) and row[f] for f in FIELDS) for row in rows)
        if not valid:
            errors.append("Invalid finding schema")
        else:
            actual = {tuple(row[f] for f in FIELDS) for row in rows}
            wanted = {tuple(row[f] for f in FIELDS) for row in answer["findings"]}
            if len(actual) != len(rows):
                errors.append("Duplicate findings")
            if wanted - actual:
                errors.append(f"Missing findings: {len(wanted - actual)}")
            if actual - wanted:
                errors.append(f"Unexpected findings: {len(actual - wanted)}")
    return {"ok": not errors, "errors": errors, "expected": answer, "unchanged": before == after}
