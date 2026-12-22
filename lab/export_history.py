"""Build or verify the offline approval replay and five separate failure controls."""
import argparse
from base64 import b64encode
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from . import history_failures
from .enforcement import require
from .export_replay import ROOT, data_uri

OUTPUT = ROOT / "demo/history.html"
RUN = "20261221T231618Z-history-5b2db206"
# The reviewed public projection contains the synthetic fixture and short run ID.
# A change to its shape or any added private fields requires a fresh review.
PUBLIC_SHA256 = "c71c93f76ea16fdb6aebd9c41ee170c8cbaae443732b72fd07cd545ed90d0a87"


def check_local(root, data):
    """Optional cross-check for the machine holding the private run directory."""
    from .history_replay import recording

    events = recording(root / "evidence", RUN)
    setup = events[0]
    events[0] = {k: setup[k] for k in ("type", "ts", "mode", "uid", "hash", "version")}
    events[0]["run"] = setup["run"][-8:]
    receipt = root / "evidence" / RUN / "approval/revocation.json"
    elapsed = json.loads(receipt.read_bytes())["revoke_at_ms"]
    require(data == dict(events=events, revokeAtMs=elapsed), "Private history and replay disagree")


def public_data(root, *, audit_local=False):
    encoded = (root / "docs/history-replay.json").read_text(encoding="utf-8")
    require(sha256(encoded.encode()).hexdigest() == PUBLIC_SHA256, "Unreviewed history projection")
    data = json.loads(encoded)
    if audit_local:
        check_local(root, data)
    with (root / "docs/temporary-access.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    events = data["events"]
    reads = [event for event in events if event["type"] == "read"]
    require(len(rows) == len(reads) == 3, "Expected three history decisions")
    for i, (row, read) in enumerate(zip(rows, reads)):
        # Supervisor decisions precede their matching dashboard checks.
        decision = datetime.fromisoformat(row["date_utc"] + "T" + row["time_utc"])
        require(events[[1, 5, 8][i]]["ts"] <= decision.replace(tzinfo=timezone.utc).timestamp() <= read["ts"]
                and row["run"] == events[0]["run"] and row["stage"] == read["stage"]
                and row["mcp_tool"] == "list_dashboard_versions"
                and row["openshell_decision"] == ("allow" if i == 1 else "deny")
                and row["read_tools"] == ("4" if i == 1 else "3")
                and row["policy_version"] == str(read["version"]) and row["policy_sha256"] == read["hash"]
                and row["history_http"] == str(read["status"])
                and row["grafana_history_gets"] == str(read["hits"])
                and row["create_folder_http"] == str(read["write"]), "History decision mismatch")
    return data


def between(source, start, end):
    first = source.index(start)
    return source[first:source.index(end, first)]


def build(root=ROOT, *, audit_local=False):
    return _page(root, public_data(root, audit_local=audit_local),
                 history_failures.public_data(root, audit_local=audit_local))


def _page(root, approval, failures):
    ui = root / "ui"

    def embed(name, data):
        payload = json.dumps(data, separators=(",", ":"), allow_nan=False).replace("<", r"\u003c")
        return f'<script type="application/json" id="{name}">{payload}</script>\n'

    def read(name):
        return (ui / name).read_text(encoding="utf-8")

    # Include only presentation functions from the local monitor. The offline
    # player has its own transport-free controls and never loads the monitor.
    js = read("history.js")
    script = "\n".join([
        'let english = true;',
        between(js, "const $ =", "let state ="),
        between(js, "const fmtTime =", "function status("),
        between(js, "function drawClock(", "function request("),
        between(js, "function result(", "function progress("),
        between(js, "function evidence(", "function render("),
        read("history-failures.js"),
        read("history-player.js"),
    ])
    css = "\n".join(read(f) for f in ("history.css", "navigation.css", "history-player.css", "history-failures.css"))
    css = re.sub(r"url\(/(fonts/[\w-]+\.woff2)\)",
                 lambda m: "url(" + data_uri(ui / m[1], "font/woff2") + ")", css)
    require("</script" not in script.lower() and "</style" not in css.lower(), "Unsafe inline source")
    require(not re.search(r"fetch\(|EventSource|/api/|XMLHttpRequest|WebSocket", script),
            "Live transport in public replay")
    digest = b64encode(sha256(script.encode()).digest()).decode("ascii")
    csp = (f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
           "font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")
    page = read("history.html").replace('<html lang="tr">', '<html lang="en">')
    page = page.replace("ClawTrim · Geçici erişim", "ClawTrim · Temporary access replay")
    page = page.replace('<link rel="stylesheet" href="/history.css">',
                        f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n<style>{css}</style>')
    page = page.replace('  <link rel="stylesheet" href="/navigation.css">\n', "")
    page = page.replace('<script type="module" src="/history.js"></script>',
                        embed("recording", approval) + embed("failureRecording", failures)
                        + f'<script type="module">{script}</script>')
    page = re.sub(r'"/([\w-]+\.svg)"', lambda m: '"' + data_uri(ui / m[1], "image/svg+xml") + '"', page)
    page = page.replace('href="/"', 'href="index.html#access"')
    page = page.replace('>Konsol<', '>Film<').replace('>Console<', '>Watch film<')
    page = page.replace(between(page, '<a aria-current="page" href="/history">', '</nav>'),
                        '<a id="showApproval" href="#check"></a>\n'
                        '        <a id="showFailures" href="#failures"></a>\n      ')
    page = page.replace('</body>', read("history-failures.html") + '</body>')
    page = page.replace(between(page, '<div id="controls"', '<div id="requestState"'), "")
    page = page.replace(between(page, '<button id="replay"', '</div>'),
                        '<button id="restart"></button>\n        <button id="replay" class="primary"></button>\n      ')
    require(not re.search(r'(?:href|src)="/|url\(/|id="(?:run|approve|decline)"', page), "Live dashboard markup")
    notices = "\n".join(read(f) for f in ("OpenClaw-LICENSE", "fonts/geist-OFL.txt",
                                         "fonts/jetbrains-mono-OFL.txt"))
    return (page + "\n<!-- Bundled asset licenses\n" + notices + "\n-->\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check exact bytes without writing")
    parser.add_argument("--audit-local", action="store_true", help="Also audit both original private runs")
    args = parser.parse_args()
    approval = public_data(ROOT, audit_local=args.audit_local)
    failures = history_failures.public_data(ROOT, audit_local=args.audit_local)
    page = _page(ROOT, approval, failures)
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != page:
            raise SystemExit("History replay missing or stale. Run python3 -B -m lab.export_history")
    else:
        OUTPUT.write_bytes(page)
    print("Verified" if args.check else "Wrote", OUTPUT.relative_to(ROOT))
    print("Checked operator replay", approval["events"][0]["run"], "and scripted tests", failures["run"])
    for case in failures["cases"]:
        probes = [case[k] for k in ("active", "closed") if k in case]
        states = " -> ".join(f'v{p["version"]} HTTP {p["read"]["status"]} '
                             f'({p["after"] - p["before"]} GET)' for p in probes)
        print(f'PASS {case["id"]:12} {states} | create_folder denied throughout')
    print("Original local records checked." if args.audit_local else "Offline extracts only.")


if __name__ == "__main__":
    main()
