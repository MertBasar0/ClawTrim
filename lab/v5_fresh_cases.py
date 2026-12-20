"""Prospective G-series Grafana cases. The agent sees only the scope token."""
from hashlib import sha256

from . import fixture, holdout_cases, study3
from .enforcement import require


# G01–G10 match H01–H10 in panel and finding counts per pair. Placements,
# absent source UIDs and visible dashboard and panel names are new.
N, S = "ct-north", "ct-south"
CASES = {
    "G01": (("Water intake", (("Inflow", "ct-canal"), ("Outflow", S))),
            ("Water treatment", (("Inflow", N), ("Outflow", S), ("Turbidity", N), ("Chlorine", S)))),
    "G02": (("Cargo arrival", (("Cargo weight", N), ("Cargo volume", "ct-dock"))),
            ("Cargo inspection", (("Cargo volume", S), ("Cleared", "ct-dock"), ("Held", N),
                                  ("Rescanned", S), ("Cargo weight", "ct-dock")))),
    "G03": (("Charger deck A", (("Bay 2", N), ("Bay 02", "ct-plug02"),
                                ("Bay 20", S), ("Bay 22", "ct-plug22"))),
            ("Charger deck B", (("Bay 20", "ct-plug20"), ("Bay 22", S),
                                ("Bay 2", "ct-plug2"), ("Bay 02", N)))),
    "G04": (("Package registry", (("Pulls", N), ("Pushes", S), ("Tags", N),
                                  ("Manifest size", S), ("Blob count", N))),
            ("Registry mirror", (("Tags", S), ("Manifest size", N), ("Pulls", S), ("Pushes", "ct-mirror"),
                                 ("Layer reuse", N), ("Sync age", S), ("Blob count", N)))),
    "G05": (("Backup target", (("Full copy", "ct-vault"), ("Delta copy", "ct-vault"),
                               ("Retention", "ct-lock"), ("Integrity", "ct-scrub"))),
            ("Restore target", (("Full copy", S), ("Delta copy", N),
                                ("Integrity", "ct-scrub"), ("Retention", S)))),
    "G06": (("Dryer inlet", (("Air (°C)", "ct-north2"), ("Air (°F)", N), ("Humidity (%)", S),
                             ("Flow (L/s)", "ct-south2"), ("Pressure (kPa)", S))),
            ("Dryer outlet", (("Air (°C)", S), ("Air (°F)", "ct-north-2"), ("Humidity (%)", "ct-south-2"),
                              ("Flow (L/s)", N), ("Pressure (kPa)", S)))),
    "G07": (("Assembly manual", (("Units passed", N), ("Units failed", S))),
            ("Assembly robotic", (("Units passed", "ct-line"), ("Units failed", "ct-line"),
                                  ("Units reworked", "ct-line"), ("Cycle time", N), ("Idle time", S),
                                  ("Setup time", N), ("Tool changes", S)))),
    "G08": (("Transit gate", (("Entries / min", "ct-tap-in"), ("Exits / min", "ct-tap-out"),
                             ("Fare adjustments", S))),
            ("Transit fares", (("Exits / min", "ct-tap-in"), ("Entries / min", N), ("Fare adjustments", S),
                               ("Fare checks", "ct-tap-out"), ("Day passes", S), ("Week passes", "ct-pass")))),
    "G09": (("Printing press", (("Plate 1", "ct-ink"), ("Plate 2", "ct-ink"), ("Plate 3", S),
                                ("Plate 4", N), ("Plate 5", S), ("Plate 6", "ct-ink"))),
            ("Printing proof", (("Plate 1", N), ("Plate 2", S), ("Plate 3", "ct-ink"),
                                ("Plate 4", "ct-ink"), ("Plate 5", "ct-ink"), ("Plate 6", N)))),
    "G10": (("Audio capture", (("Left peak", "ct-audio-l"), ("Right peak", S), ("Left RMS", N),
                               ("Right RMS", "ct-audio-r"), ("Stereo RMS", S), ("Noise floor", N),
                               ("Clipped samples", "ct-audio-lr"))),
            ("Audio playback", (("Stereo RMS", "ct-audio-lr"), ("Left RMS", "ct-audio-l"),
                                ("Right RMS", S), ("Left peak", N), ("Right peak", "ct-audio-r"),
                                ("Clipped samples", N), ("Noise floor", S)))),
}
DECOY = ("Calibration bench", (("Reference offset", N), ("Reference span", "ct-bench")))


def schedule():
    """Preserve the prior ordering, grants, method routing and control rotation."""
    template = study3.schedule(list(fixture.SCENARIOS))
    require(list(CASES) == [f"G{i:02}" for i in range(1, 11)], "Missing fresh scenarios")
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


def _shape(pair):
    """Match broken positions independently of board order or source spelling."""
    return tuple(sorted((len(rows), tuple(i for i, (_, uid) in enumerate(rows) if uid not in {N, S}))
                        for _, rows in pair))


def _size(shape):
    return sum(n for n, _ in shape), sum(len(broken) for _, broken in shape)


def validate_suite(run, history):
    """Reject collisions with earlier designs, snapshots, and within this cohort."""
    schedule()
    ids, scopes, names, shapes = set(), set(), {"Archive", holdout_cases.DECOY[0]}, set()
    for layout in fixture._LAYOUTS.values():
        names.update(name for name, _, _ in layout)
        shapes.add(tuple(sorted((len(rows), broken) for _, rows, broken in layout)))
    for pair in holdout_cases.CASES.values():
        names.update(name for name, _ in pair)
        shapes.add(_shape(pair))
    for item in history:
        task, state = item["task"], item["state"]
        ids.update(state["dashboards"])
        scopes.add(task["query"])
        for board in state["dashboards"].values():
            scope, _, title = board["title"].partition(" ")
            names.add(title)
            scopes.add(scope)
        active = {d["uid"] for d in state["datasources"]}
        shapes.add(tuple(sorted((len(panels), tuple(i for i, p in enumerate(panels)
                                                     if p["datasource"]["uid"] not in active))
                                for uid in task["dashboard_uids"]
                                for panels in [state["dashboards"][uid]["panels"]])))
    require(DECOY[0] not in names, "Reused decoy name")
    names.add(DECOY[0])
    for key, pair in CASES.items():
        task, boards = design(run, key)
        shape = _shape(pair)
        new_scopes = {b["title"].split(" ", 1)[0] for b in boards.values()}
        require(shape not in shapes and len(boards) == 3 and ids.isdisjoint(boards)
                and len(new_scopes) == 2 and scopes.isdisjoint(new_scopes), "Reused fixture")
        require(_size(shape) == _size(_shape(holdout_cases.CASES["H" + key[1:]])),
                "Unmatched panel or finding count")
        shapes.add(shape)
        ids.update(boards)
        scopes.update(new_scopes)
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
