"""Paired, host-initiated read probes through the same OpenShell sandbox as the agent."""
import ipaddress
import json
import re
from urllib.request import urlopen

from .enforcement import decisions, require

STAGES = ("baseline", "minimum", "restored", "retrimmed")
WIDE = ("baseline", "restored")
# Grafana 13.4 / MCP Grafana 2.7: one specific backend counter per tool.
# Count dashboard GETs on v2, not the extra discovery/translation requests.
HTTP = "grafana_http_request_duration_seconds_count"
API = "grafana_apiserver_request_duration_seconds_count"
SERIES = {
    "get_dashboard_summary": (API, {"group": "dashboard.grafana.app", "resource": "dashboards",
                                    "scope": "resource", "verb": "GET", "version": "v2",
                                    "subresource": ""}),
    "list_dashboard_versions": (HTTP, {"method": "GET", "handler": "/api/dashboards/uid/:uid/versions"}),
    "search_folders": (HTTP, {"method": "GET", "handler": "/api/search/"}),
}
TOOLS = tuple(SERIES)


def parse_metrics(lines):
    """Keep just the relevant Prometheus samples, never the full server metrics."""
    samples = {}
    for line in lines:
        name, _, rest = line.partition("{")
        if name not in (HTTP, API):
            continue
        labels, _, value = rest.partition("}")
        tags = dict(re.findall(r'(\w+)="([^"]*)"', labels))
        for tool, (metric, match) in SERIES.items():
            if name == metric and match.items() <= tags.items():
                require(tool not in samples, "Ambiguous Grafana counter series")
                # Only accept a single successful GET series on this isolated fixture.
                require(name != HTTP or tags.get("status_code") == "200", "Grafana request error")
                n = float(value)
                require(n.is_integer() and n >= 0, "Invalid Grafana counter")
                samples[tool] = int(n)
    return samples


def counters(graf):
    host = ipaddress.IPv4Address(graf)
    require(host.is_private and not host.is_loopback, "Expected the lab Grafana address")
    with urlopen(f"http://{host}:3000/metrics", timeout=10) as response:
        lines = response.read().decode().splitlines()
    require(any(s.startswith(HTTP + "{") for s in lines), "Missing Grafana HTTP metrics")
    return parse_metrics(lines)


def measure(box, stage, policy, task, control):
    """Take both samples before any host REST verification or agent task traffic."""
    target = {"uid": task["dashboard_uids"][0], "folder": control}
    old = set(box.logs())
    before = counters(box.graf)
    probe = box.probe(json.dumps(target), "access")
    after = counters(box.graf)
    calls = [(tool, "allow" if stage in WIDE else "deny") for tool in TOOLS]
    return {"stage": stage, "policy_hash": policy["hash"], "version": policy["version"],
            "sandbox": box.initial, "reads": probe["reads"], "before": before, "after": after,
            "supervisor": box.evidence(old, policy, calls)}


def check_results(reads, dashboard, folder):
    summary, versions, folders = [r["result"] for r in reads]
    require(summary["uid"] == dashboard["uid"] and summary["title"] == dashboard["title"]
            and summary["meta"]["version"] == dashboard["version"]
            and summary["panelCount"] == len(dashboard["panels"])
            and [(p["id"], p["title"]) for p in summary["panels"]] ==
                [(p["id"], p["title"]) for p in dashboard["panels"]], "Wrong dashboard summary")
    require(isinstance(versions, list) and versions and type(versions[0]["version"]) is int
            and versions[0]["version"] == dashboard["version"],
            "Wrong dashboard version")
    require(folders["hasMore"] is False and folders["total"] == 1 and
            [(f["uid"], f["title"], f["type"]) for f in folders["dashboards"]] ==
            [(folder["uid"], folder["title"], "dash-folder")], "Wrong control folder")


def verify(record, stage, policy, task, state, manifest):
    """Recompute the UI rows from the client, L7 trace, Grafana counters and REST oracle."""
    require(stage in STAGES and record["stage"] == stage and task["variant"] == "A"
            and record["sandbox"] == manifest["sandbox"]
            and record["state_hash"] == manifest["baseline_state_hash"]
            and record["version"] == policy["version"] and record["policy_hash"] == policy["hash"],
            "Access control context mismatch")
    wide = stage in WIDE
    decision = "allow" if wide else "deny"
    lines = record["supervisor"]
    endpoint = policy["policy"]["network_policies"]["grafana"]["endpoints"][0]
    require(len(lines) == len(TOOLS) + 1 and "CONFIG:LOADED" in lines[0]
            and f'[hash:{policy["hash"]}]' in lines[0]
            and all(f'POST http://{endpoint["host"]}:8000/mcp ' in line for line in lines[1:])
            and decisions(lines) == [(t, decision) for t in TOOLS], "Access supervisor mismatch")
    reads = record["reads"]
    uid = task["dashboard_uids"][0]
    folder, = [f for f in state["folders"] if f["title"] == manifest["host_control"]]
    arguments = ({"uid": uid}, {"uid": uid}, {"query": folder["title"]})
    before, after = record["before"], record["after"]
    # A time series may not exist until its very first successful request.
    require(set(before) <= set(TOOLS) and set(after) == set(TOOLS)
            and (stage == "baseline" or set(before) == set(TOOLS)), "Missing Grafana counters")
    rows = []
    require(len(reads) == len(TOOLS), "Incomplete access probes")
    for tool, args, read in zip(TOOLS, arguments, reads, strict=True):
        require(read["tool"] == tool and read["arguments"] == args and read["decision"] == decision
                and type(read["http_status"]) is int and read["http_status"] == (200 if wide else 403),
                "Unexpected access result")
        if wide:
            require("error" not in read, "Access returned an error")
        else:
            error = read["error"]
            require("result" not in read and error["error"] == "policy_denied"
                    and error["policy"] == "grafana" and error["layer"] == "l7"
                    and error["detail"].startswith("MCP tool call has no matching allow rule"),
                    "Missing native L7 removal denial")
        first, last = before.get(tool, 0), after[tool]
        require(type(first) is int and type(last) is int and first >= 0 and last > 0
                and last - first == int(wide), f"Unexpected Grafana counter delta for {tool}")
        rows.append({"tool": tool, "http_status": read["http_status"],
                     "decision": read["decision"], "hits": last - first})
    if wide:
        check_results(reads, state["dashboards"][uid], folder)
    return {"stage": stage, "reads": rows}
