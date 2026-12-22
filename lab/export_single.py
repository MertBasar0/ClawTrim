"""Build or verify the offline replay of one operator decision and five failure tests."""
import argparse
from base64 import b64encode
from hashlib import sha256
import re

from . import history_failures, single_projection
from .enforcement import require
from .export_replay import ROOT, data_uri

OUTPUT = ROOT / "demo/single.html"


def recordings(root, *, audit_local=False):
    operator = single_projection.public_data(root, audit_local=audit_local)
    failures = history_failures.public_data(root, audit_local=audit_local)
    require(operator["run"] != failures["run"] and operator["mode"] == "dashboard"
            and failures["mode"] == "scripted-test", "Wrong recording sources")
    return operator, failures


def build(root=ROOT, *, audit_local=False):
    return _page(root, *recordings(root, audit_local=audit_local))


def _page(root, operator, failures):
    ui = root / "ui"

    def source(suffix):
        return (ui / ("single-player." + suffix)).read_text(encoding="utf-8")

    def embed(name, data):
        # Keep the exact reviewed bytes for the browser's independent digest check.
        raw = data.decode("utf-8")
        require("<" not in raw and "\r" not in raw, "Unsafe inline recording")
        return f'<script id="{name}" type="application/json">{raw}</script>'

    def digest(text):
        return b64encode(sha256(text.encode("utf-8")).digest()).decode("ascii")

    op, controls = single_projection.encode(operator), history_failures.encode(failures)
    require(sha256(op).hexdigest() == single_projection.PUBLIC_SHA256 and
            sha256(controls).hexdigest() == history_failures.PUBLIC_SHA256, "Re-encoded recording differs")
    script = source("js").replace("__OPERATOR_SHA__", single_projection.PUBLIC_SHA256)
    script = script.replace("__CONTROLS_SHA__", history_failures.PUBLIC_SHA256)
    css = re.sub(r"url\(/(fonts/[\w-]+\.woff2)\)",
                 lambda m: "url(" + data_uri(ui / m[1], "font/woff2") + ")", source("css"))
    require("</script" not in script.lower() and "</style" not in css.lower(), "Unsafe inline source")
    require(not re.search(r"fetch\(|EventSource|/api/|XMLHttpRequest|WebSocket|sendBeacon|import\s*\(", script),
            "Unexpected transport in offline replay")
    policy = (f"default-src 'none'; script-src 'sha256-{digest(script)}'; style-src 'sha256-{digest(css)}'; "
              "font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")
    page = re.sub(r'"/([\w-]+\.svg)"', lambda m: '"' + data_uri(ui / m[1], "image/svg+xml") + '"',
                  source("html"))
    replacements = {
        "<!-- styles -->": f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n<style>{css}</style>',
        "<!-- recording -->": embed("operatorData", op) + "\n" + embed("failureData", controls),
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
    parser.add_argument("--check", action="store_true", help="Check both extracts and the exact HTML without writing")
    parser.add_argument("--audit-local", action="store_true", help="Also audit private evidence and SQLite on the lab host")
    args = parser.parse_args(argv)
    operator, failures = recordings(ROOT, audit_local=args.audit_local)
    page = _page(ROOT, operator, failures)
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
    print("Scripted tool-level controls", failures["run"], "| separate sandbox probes")
    for case in failures["cases"]:
        probes = [case[k] for k in ("active", "closed") if k in case]
        results = " -> ".join(f'HTTP {p["read"]["status"]} (GET {p["after"] - p["before"]})' for p in probes)
        print(f'PASS {case["id"]:12} {results} | writes denied')
    if args.audit_local:
        print(f'Private runs and {operator["execs"]} archived OpenClaw commands checked.')
    else:
        print("Offline extracts only. No private logs, services or model required.")
    print("SHA-256", sha256(page).hexdigest())


if __name__ == "__main__":
    main()
