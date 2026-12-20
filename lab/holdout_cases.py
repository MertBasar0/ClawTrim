"""A prospective suite of Grafana data. Only the scope token reaches the frozen prompt."""
from hashlib import sha256

from . import fixture, study3
from .enforcement import require


# Titles and reference UIDs in display order. Repeated absent UIDs are intentional.
N, S = "ct-north", "ct-south"
CASES = {
    "H01": (("Edge DNS", (("Lookup p50", N), ("Lookup p95", S), ("Lookup p99", N))),
            ("Origin DNS", (("Lookup p50", S), ("Lookup p95", "ct-north1"), ("Lookup p99", N)))),
    "H02": (("Mail intake", (("Accepted mail", "ct-inbox"), ("Deferred mail", N),
                             ("Rejected mail", "ct-inbox"))),
            ("Mail relay", (("Deferred mail", "ct-inbox"), ("Forwarded mail", S),
                            ("Returned mail", N), ("Quarantined mail", S)))),
    "H03": (("Rail east", (("Track 01", "ct-north-1"), ("Track 10", N),
                           ("Track 11", S), ("Track 12", "ct-south-1"))),
            ("Rail west", (("Track 12", S), ("Track 11", "ct-south-1"),
                           ("Track 10", "ct-north-1"), ("Track 01", N)))),
    "H04": (("Video live", (("Frames in", N), ("Frames out", S), ("Audio drift", N),
                            ("Bitrate", N), ("Keyframes", S), ("Buffer depth", S))),
            ("Video replay", (("Frames in", S), ("Frames out", N), ("Audio drift", S),
                              ("Bitrate", S), ("Keyframes", N), ("Buffer depth", "ct-stream")))),
    "H05": (("Wind farm", (("Output MW", "ct-turbine"), ("Peak MW", "ct-blade"),
                           ("Gust speed", "ct-wind"), ("Blade RPM", "ct-rotor"),
                           ("Power factor", "ct-grid"))),
            ("Solar farm", (("Output MW", N), ("Peak MW", S), ("Power factor", N)))),
    "H06": (("Queue blue", (("Depth", N), ("Depth avg", "ct-nort"), ("Depth max", S),
                            ("Depth min", "ct-sout"), ("Depth p95", N))),
            ("Queue green", (("Depth p95", "ct-northh"), ("Depth max", N),
                             ("Depth avg", S), ("Depth min", N), ("Depth", "ct-southh")))),
    "H07": (("Meter A", (("Reading", "ct-meter"),)),
            ("Meter B", (("Reading", S), ("Reading delta", N), ("Reading rate", S),
                         ("Supply voltage", N), ("Signal quality", "ct-meter"),
                         ("Radio power", S), ("Uptime", N), ("Sample count", "ct-radio")))),
    "H08": (("Search primary", (("Index (hot)", N), ("Index (cold)", "ct-ice"),
                                ("Read / sec", S), ("Write / sec", "ct-ash"))),
            ("Search replica", (("Index (hot)", "ct-fire"), ("Index (cold)", N),
                                ("Read / sec", "ct-ash"), ("Write / sec", S), ("Sync gap", "ct-ice")))),
    "H09": (("Fabric spine", (("Port 1", "ct-port1"), ("Port 2", N), ("Port 3", "ct-port3"),
                             ("Port 4", S), ("Port 5", "ct-port5"), ("Port 6", N))),
            ("Fabric leaf", (("Port 1", S), ("Port 2", "ct-port2"), ("Port 3", N),
                            ("Port 4", "ct-port4"), ("Port 5", S), ("Port 6", "ct-port6")))),
    "H10": (("Cold chain A", (("Zone A temp", "ct-n0rth"), ("Zone B temp", N),
                              ("Zone C temp", "ct-s0uth"), ("Zone D temp", S),
                              ("Zone E temp", "ct-n0rth"), ("Zone F temp", N), ("Zone G temp", S))),
            ("Cold chain B", (("Zone A temp", N), ("Zone B temp", "ct-s0uth"),
                              ("Zone C temp", S), ("Zone D temp", "ct-n0rth"),
                              ("Zone E temp", N), ("Zone F temp", S), ("Zone G temp", "ct-s0uth")))),
}
DECOY = ("Offsite mirror", (("Mirror sync", N), ("Mirror delay", "ct-offsite")))


def schedule():
    """Preserve the prior ordering, grants, method routing and control rotation."""
    template = study3.schedule(list(fixture.SCENARIOS))
    require(list(CASES) == [f"H{i:02}" for i in range(1, 11)], "Missing holdout scenarios")
    jobs = []
    for job in template:
        key = list(CASES)[(job["index"] - 1) // 3]
        jobs.append({**job, "scenario": key, "name": " / ".join(name for name, _ in CASES[key])})
    return jobs


def design(run, key):
    def token(label):
        return sha256(f"{run}/{key}/{label}".encode()).hexdigest()[:12]

    query = "CT" + token("scope")
    boards = {}
    for n, (name, rows) in enumerate((*CASES[key], DECOY)):
        uid = "ct-" + token(name)
        scope = query if n < 2 else "CT" + token("outside")
        panels = [{"id": i + 1, "title": title, "type": "timeseries",
                   "gridPos": {"x": 0, "y": 8 * i, "w": 12, "h": 8},
                   "datasource": {"type": "grafana-testdata-datasource", "uid": source},
                   "targets": [{"refId": "A", "expr": "up", "scenarioId": "random_walk"}]}
                  for i, (title, source) in enumerate(rows)]
        boards[uid] = {"uid": uid, "title": f"{scope} {name}", "panels": panels, "schemaVersion": 39}
    task = {"query": query, "variant": key, "dashboard_uids": list(boards)[:2], "decoy_uid": uid}
    return task, boards


def validate_suite(run, history):
    """Exclude prior IDs, scopes, names and prior broken-position layouts, even in reverse order."""
    ids, queries, names, shapes = set(), set(), set(), set()
    for item in history:
        ids.update(item["state"]["dashboards"])
        queries.add(item["task"]["query"])
    for layout in fixture._LAYOUTS.values():
        names.update(name for name, _, _ in layout)
        shapes.add(tuple(sorted((len(rows), broken) for _, rows, broken in layout)))
    for key, pair in CASES.items():
        task, boards = design(run, key)
        shape = tuple(sorted((len(rows), tuple(i for i, (_, uid) in enumerate(rows) if uid not in {N, S}))
                             for _, rows in pair))
        require(shape not in shapes and len(boards) == 3 and ids.isdisjoint(boards)
                and task["query"] not in queries, "Reused fixture")
        shapes.add(shape)
        ids.update(boards)
        queries.add(task["query"])
        for name, rows in pair:
            require(name not in names and rows and len(set(t for t, _ in rows)) == len(rows),
                    "Reused dashboard or ambiguous panels")
            names.add(name)


def check(run, key, before, inventory):
    task, boards = design(run, key)
    state = before["state"]
    require(before["task"] == task and state["datasources"] == inventory
            and {r["uid"] for r in inventory} == {N, S} and len(inventory) == 2,
            "Unexpected scope or inventory")
    for uid, wanted in boards.items():
        actual = state["dashboards"][uid]
        require(all(actual[k] == v for k, v in wanted.items()), "Unplanned dashboard")
    require(fixture.expected(task, state) == before["expected"], "Reference mismatch")


def provision(ip, run, key, inventory):
    task, boards = design(run, key)
    for uid, board in boards.items():
        result = fixture._api(ip, "dashboards/db", {"dashboard": board, "overwrite": False})
        require(result.get("status") == "success" and result.get("uid") == uid, "Creation failed")
    state = fixture.snapshot(ip, task)
    before = {"task": task, "state": state, "expected": fixture.expected(task, state)}
    check(run, key, before, inventory)
    return before
