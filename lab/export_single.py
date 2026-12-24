"""Build or verify the single-use access, control and OpenShell network replays offline."""
import argparse
from base64 import b64encode
from hashlib import sha256
import re

from . import history_failures, network_projection, operator_unused, scope_projection, single_projection, unused_projection
from .enforcement import require
from .export_replay import ROOT, data_uri

OUTPUT = ROOT / "demo/single.html"


def recordings(root, *, audit_local=False):
    operator = single_projection.public_data(root, audit_local=audit_local)
    failures = history_failures.public_data(root, audit_local=audit_local)
    comparison = scope_projection.public_data(root, audit_local=audit_local)
    unused = unused_projection.public_data(root, audit_local=audit_local)
    approved = operator_unused.public_data(root, audit_local=audit_local)
    network = network_projection.public_data(root, audit_local=audit_local)
    runs = [operator["run"], failures["run"], unused["run"], *(r["run"] for r in comparison["runs"]),
            *(case["run"] for case in approved["cases"]), *(r["run"][-8:] for r in network["runs"])]
    require(len(set(runs)) == len(runs) == 9 and operator["mode"] == approved["mode"] == "dashboard"
            and comparison["mode"] == unused["mode"] == failures["mode"] == network["mode"] == "scripted-test",
            "Wrong recording sources")
    return operator, failures, comparison, unused, approved, network


def build(root=ROOT, *, audit_local=False):
    return _page(root, *recordings(root, audit_local=audit_local))


def _page(root, operator, failures, comparison, unused, approved, network):
    ui = root / "ui"

    def source(suffix, name="single-player"):
        return (ui / (name + "." + suffix)).read_text(encoding="utf-8")

    def embed(name, data):
        # Keep the exact reviewed bytes for the browser's independent digest check.
        raw = data.decode("utf-8")
        require("<" not in raw and "\r" not in raw, "Unsafe inline recording")
        return f'<script id="{name}" type="application/json">{raw}</script>'

    def digest(text):
        return b64encode(sha256(text.encode("utf-8")).digest()).decode("ascii")

    components = ("single-compare", "single-unused", "single-network", "single-challenge")
    script = "\n".join(source("js", name) for name in (*components, "single-player"))
    embedded = []
    for name, marker, projection, recording in (
        ("operatorData", "__OPERATOR_SHA__", single_projection, operator),
        ("failureData", "__CONTROLS_SHA__", history_failures, failures),
        ("comparisonData", "__COMPARISON_SHA__", scope_projection, comparison),
        ("unusedData", "__UNUSED_SHA__", unused_projection, unused),
        ("operatorUnusedData", "__OPERATOR_UNUSED_SHA__", operator_unused, approved),
        ("networkData", "__NETWORK_SHA__", network_projection, network),
    ):
        raw = projection.encode(recording)
        require(sha256(raw).hexdigest() == projection.PUBLIC_SHA256, "Re-encoded recording differs")
        require(script.count(marker) == 1, "Missing or duplicate browser digest")
        script = script.replace(marker, projection.PUBLIC_SHA256)
        embedded.append(embed(name, raw))
    css = re.sub(r"url\(/(fonts/[\w-]+\.woff2)\)",
                 lambda m: "url(" + data_uri(ui / m[1], "font/woff2") + ")",
                 "\n".join(source("css", name) for name in ("single-player", *components)))
    require("</script" not in script.lower() and "</style" not in css.lower(), "Unsafe inline source")
    require(not re.search(r"fetch\(|EventSource|/api/|XMLHttpRequest|WebSocket|sendBeacon|import\s*\(", script),
            "Unexpected transport in offline replay")
    policy = (f"default-src 'none'; script-src 'sha256-{digest(script)}'; style-src 'sha256-{digest(css)}'; "
              "font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")
    page = re.sub(r'"/([\w-]+\.svg)"', lambda m: '"' + data_uri(ui / m[1], "image/svg+xml") + '"',
                  source("html"))
    replacements = {
        "<!-- styles -->": f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n<style>{css}</style>',
        "<!-- recording -->": "\n".join(embedded),
        "<!-- player -->": f'<script type="module">{script}</script>',
    }
    for marker, content in replacements.items():
        require(page.count(marker) == 1, "Missing or duplicate replay component")
        page = page.replace(marker, content)
    require(not re.search(r'(?:href|src)="(?!data:|#)|url\((?!data:)', page), "External replay asset")
    licenses = "\n".join((ui / name).read_text(encoding="utf-8") for name in (
        "OpenClaw-LICENSE", "fonts/geist-OFL.txt", "fonts/jetbrains-mono-OFL.txt"))
    return (page + "\n<!-- Bundled asset licenses\n" + licenses + "\n-->\n").encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check all extracts and the exact HTML without writing")
    parser.add_argument("--audit-local", action="store_true", help="Also audit private evidence and SQLite on the lab host")
    args = parser.parse_args(argv)
    extracts = recordings(ROOT, audit_local=args.audit_local)
    page = _page(ROOT, *extracts)
    operator, failures, comparison, unused, approved, network = extracts
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != page:
            raise SystemExit("Single-use replay missing or stale. Run python3 -B -m lab.export_single")
    else:
        OUTPUT.write_bytes(page)
    print("Verified" if args.check else "Wrote", OUTPUT.relative_to(ROOT))
    print("Operator approval", operator["run"], "| one dashboard, one use |", operator["model"])
    for event in operator["events"]:
        if event["type"] == "read":
            print(f'PASS {event["stage"]:12} {event["uid"]} {event["layer"]} {event["reason"]} '
                  f'HTTP {event["status"]} | GET {event["hits"]} | write {event["write"]}')
    receipt = next(e for e in operator["events"] if e["type"] == "revoked")
    print(f'Rollback at {operator["revokeAtMs"]} ms, restored in {receipt["rollbackMs"]} ms. '
          f'Direct upstream denied. Cleanup grants {operator["cleanup"]["grants"]}.')
    for case in approved["cases"]:
        print("Operator approval", case["run"], "|", case["request"]["ttl"], "s |", approved["model"])
        _print_unused(case)
        print("Diagnosis before/after", *case["diagnosis"], "| cleanup grants", case["cleanup"]["grants"])
    print("Scripted tool-level controls", failures["run"], "| separate sandbox probes")
    for case in failures["cases"]:
        probes = [case[k] for k in ("active", "closed") if k in case]
        results = " -> ".join(f'HTTP {p["read"]["status"]} (GET {p["after"] - p["before"]})' for p in probes)
        print(f'PASS {case["id"]:12} {results} | writes denied')
    print("Scripted MCP comparisons | separate from operator approval and failure tests")
    for run in comparison["runs"]:
        for name in ("native", "scoped"):
            arm = run[name]
            serial = [arm[k] for k in ("other", "first", "repeat")]
            statuses = "/".join(str(p["calls"][0]["status"]) for p in serial)
            pair = arm["pair"]
            clients = "/".join(str(c["status"]) for c in pair["calls"])
            print(f'PASS {run["run"]} {name:6} | B/A/A {statuses} GET {sum(p["after"]-p["before"] for p in serial)}'
                  f' | concurrent {clients} GET {pair["after"]-pair["before"]}'
                  f' | overlap {pair["overlapNs"]/1e6:.6f} ms')
    print("OpenClaw with scripted approval", unused["run"], "| two idle sessions |", unused["model"])
    for case in unused["cases"]:
        _print_unused(case)
    print("NVIDIA OpenShell", network["openshell"], "| scripted approval | direct MCP checks by the sandbox test harness")
    for run in network["runs"]:
        _print_network(run)
    print("6 extracts verified across 9 recorded runs.")
    if args.audit_local:
        commands = operator["execs"] + unused["execs"] + sum(c["execs"] for c in approved["cases"])
        commands += sum(r["archivedExecs"] for r in network["runs"])
        print(f'Private runs and {commands} archived OpenClaw commands checked.')
    else:
        print("Offline extracts only. No private logs, services or model required.")
    print("SHA-256", sha256(page).hexdigest())


def _print_network(run):
    routes = run["routes"]
    denied = sum(r["reason"] == "transparent_tcp_policy_denied" and r["http"] is None for r in routes)
    print(f'PASS network {run["run"][-8:]} | {denied}/{len(routes)} TCP denials'
          f' | host checks {sum(r["hostChecks"] for r in routes)}'
          f' | direct GETs {sum(r["historyDelta"] for r in routes)}'
          f' | OpenClaw GETs {sum(t["historyDelta"] for t in run["turns"])}')
    for r in routes:
        print(f'  {r["stage"]} v{r["version"]} at {r["atMs"]/1000:.3f} s'
              f' | {r["reason"]} | GET {r["historyDelta"]}')
    print(f'  Grant spent at {run["spentMs"]/1000:.3f} s | rollback began at {run["revokingMs"]/1000:.3f} s'
          f' | restored in {run["rollbackMs"]} ms')


def _print_unused(case):
    receipt, gate = case["receipt"], case["gate"]
    delta = case["probes"][-1]["after"] - case["probes"][0]["before"]
    print(f'PASS {case["id"]:16} {receipt["reason"]} at {receipt["revoke_at_ms"]} ms'
          f' | closed at {gate["closedMs"]} ms | restored in {receipt["rollback_ms"]} ms'
          f' | used {int(gate["spent"])}/{case["request"]["uses"]} | GET {delta}'
          f' | gate {case["host"]["status"]} | OpenShell {case["probes"][-1]["read"]["status"]}')


if __name__ == "__main__":
    main()
