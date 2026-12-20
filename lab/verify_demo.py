"""Recompute the V5 scores from public data without executing the HTML.

The export contains observations, model answers and projected MCP decisions.
These checks cannot authenticate the original logs or prove a live execution.
"""
import argparse
import csv
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

from .study4_verify import verify as filter_answer


DEMO = Path(__file__).resolve().parents[1] / "demo" / "ClawTrim-V5-Demo.html"
DATA_SHA256 = "6ce32b6a4acbc4309062e8d67d24465214cdf1fb73f908124dcd7fa274ab999d"
SEARCH, PANELS, SOURCES = "search_dashboards", "get_dashboard_panel_queries", "list_datasources"
TRIMMED = {SEARCH, PANELS, SOURCES}
FULL = TRIMMED | {"get_dashboard_summary", "list_dashboard_versions", "search_folders"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path=DEMO):
    html = path.read_text(encoding="utf-8")
    tag = '<script type="application/json" id="data">'
    require(html.count(tag) == 1, "Expected one embedded dataset")
    return json.loads(html.split(tag)[1].split("</script>")[0])


def check_access(row):
    control = row["arm"] == "control"
    # Each series repeats the same three omitted tools in scenario order.
    omitted = (SOURCES, SEARCH, PANELS)[(int(row["code"][1:]) - 1) % 3] if control else None
    grants = FULL if row["arm"] == "wide" else TRIMMED - {omitted}
    require(row["grants"] == sorted(grants) and row["removed"] == omitted, "Wrong policy grants")
    # A denied search leaves no dashboard IDs. A denied query stops the panel loop.
    tools = [SEARCH]
    if SEARCH in grants:
        tools.extend([PANELS] * (2 if PANELS in grants else 1))
    tools.append(SOURCES)
    expected = [[tool, "allow" if tool in grants else "deny"] for tool in tools]
    require(row["calls"] == expected, "MCP decisions differ from the policy")
    require(row["control"] is (True if control else None)
            and row["http"] == (403 if control else None), "Wrong control or HTTP status")
    if control:
        require(json.loads(row["first"]) == {"error": "incomplete"}
                and row["status"] == ["FAIL", "FAIL", "SKIPPED", "FAIL"]
                and row["reason"] == "expected_denial" and row["requests"] == 2
                and row["filtered"] is row["second"] is row["final"] is None
                and row["rejected"] == row["missing"] == row["added"] == [], "Invalid negative control")


def grade(answer):
    return "PASS" if answer["state"] == "verified" and not answer["rejected"] else "FAIL"


def check_diagnosis(row, observations):
    digest = sha256(json.dumps(observations, sort_keys=True).encode()).hexdigest()
    require(row["observed"] == digest, "Observation digest mismatch")
    first = filter_answer(row["first"], observations)
    require(row["filtered"] == first["report"] and row["missing"] == first["missing"]
            and row["rejected"] == first["rejected"], "Filtered answer mismatch")
    filtered = "PASS" if first["state"] == "verified" else "FAIL"
    review, added, final = "SKIPPED", [], first["report"]
    needs_review = first["state"] == "incomplete"
    require(row["requests"] == 3 + needs_review, "Unexpected request count")
    if not needs_review:
        require(row["second"] is None, "Unexpected review")
    elif row["second"] is None:
        # Missing reply evidence stays in the denominator, with no released report.
        review, final = "INCONCLUSIVE", None
    else:
        second = filter_answer(row["second"], observations)
        review = grade(second)
        kept = first["report"]["findings"]
        added = [f for f in second["report"]["findings"] if f not in kept]
        final = {"findings": kept + added}
    require(row["added"] == added and row["final"] == final, "Final answer mismatch")
    if review == "INCONCLUSIVE":
        result, reason = review, "incomplete_evidence"
    elif final is None:
        result, reason = "FAIL", "invalid_report"
    elif grade(filter_answer(json.dumps(final), observations)) == "PASS":
        result, reason = "PASS", "exact"
    else:
        result, reason = "FAIL", "wrong_diagnosis"
    require(row["status"] == [grade(first), filtered, review, result]
            and row["reason"] == reason, "Grade or exception mismatch")


def verify(data):
    cases, rows, runs = data["cases"], data["sessions"], data["runs"]
    codes = {f"{s}{n:02}" for s in "HG" for n in range(1, 11)}
    matrix = set(product(codes, (7, 2026), ("wide", "minimum", "control")))
    require(set(cases) == codes and len(rows) == len(matrix) and
            {(r["code"], r["seed"], r["arm"]) for r in rows} == matrix, "Incomplete session matrix")
    for key in ("id", "transcript"):
        require(len({r[key] for r in rows}) == 120, f"Duplicate {key}")
    require(len(runs) == 4 and {(r["run"], r["slot"]) for r in rows} ==
            set(product(range(4), range(1, 31))), "Invalid run slots")
    for code, case in cases.items():
        reference = json.dumps({"findings": case["expected"]})
        require(grade(filter_answer(reference, case["observations"])) == "PASS",
                f"{code} reference disagrees with observed panels and sources")
    for row in rows:
        run = runs[row["run"]]
        require((run["series"], run["seed"]) == (row["code"][0], row["seed"]), "Wrong cohort")
        require(sha256(row["first"].encode()).hexdigest() == row["answer"], "Answer digest mismatch")
        check_access(row)
        if not row["control"]:
            check_diagnosis(row, cases[row["code"]]["observations"])

    totals = {}
    for arm in ("wide", "minimum"):
        batch = [r for r in rows if r["arm"] == arm]
        totals[arm] = tuple(sum(r["status"][i] == "PASS" for r in batch) for i in (0, 1, 3))
    totals["controls"] = Counter(r["removed"] for r in rows if r["control"])
    totals["exceptions"] = [(r["code"], r["seed"], r["status"][3]) for r in rows
                            if not r["control"] and r["status"][3] != "PASS"]
    # Pin all exported fields, including receipts whose source logs are private.
    payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    require(sha256(payload).hexdigest() == DATA_SHA256, "Published dataset digest mismatch")
    return totals


def check_sources(data):
    """Match the release to the pre-run code inventory and the public tool trace."""
    root = DEMO.parents[1]
    lock = (root / "demo/v5-freeze.json").read_bytes()
    require(sha256(lock).hexdigest() == data["freeze"], "V5 inventory mismatch")
    for name, digest in json.loads(lock)["code"].items():
        require(sha256((root / "lab" / name).read_bytes()).hexdigest() == digest,
                f"Frozen source differs: {name}")
    trace = root / "docs/openshell-decisions.csv"
    require(sha256(trace.read_bytes()).hexdigest() ==
            "5440d62309ad452d274f553f6d071055fd93c3a8c7869a0ef797f9cb10fac529",
            "Decision export digest mismatch")
    with trace.open(encoding="utf-8", newline="") as stream:
        records = iter(csv.DictReader(stream))
        totals = Counter()
        groups = {"wide": "full", "minimum": "trimmed", "control": "control"}
        for row in data["sessions"]:
            for index, (tool, verdict) in enumerate(row["calls"], 1):
                event = next(records, None)
                expected = dict(session_sha256=row["id"], scenario=row["code"], seed=str(row["seed"]),
                                policy_group=groups[row["arm"]], call=str(index), endpoint="POST /mcp",
                                engine="l7-mcp", method="tools/call", tool=tool, decision=verdict,
                                client_http_error="403" if verdict == "deny" else "",
                                active_version=str(row["version"]), loaded_policy_sha256=row["policy"])
                require(event and all(event[key] == value for key, value in expected.items()),
                        "OpenShell decision mismatch")
                totals[verdict] += 1
        require(next(records, None) is None, "Unexpected extra decision")
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("demo", nargs="?", type=Path, default=DEMO)
    try:
        data = load(parser.parse_args().demo)
        totals = verify(data)
        decisions = check_sources(data)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        parser.error(str(exc))
    print("VERIFIED 120 exported sessions across 20 scenarios and two seeds")
    print("OpenShell decisions", decisions["allow"], "allowed,", decisions["deny"], "denied")
    print("Exact diagnoses out of 40 (first, filtered, final)")
    for label, arm in (("6 tools", "wide"), ("3 tools", "minimum")):
        print(label, *totals[arm])
    print("Expected HTTP 403 controls", sum(totals["controls"].values()), "of 40")
    for code, seed, result in totals["exceptions"]:
        print("6 tools", code, "seed", seed, result)
    print("Offline consistency check only. Original logs and runtime are outside this export.")


if __name__ == "__main__":
    main()
