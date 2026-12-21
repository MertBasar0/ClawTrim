"""Build or check the standalone, network-free replay from the published run pair."""
import argparse
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import re

from .enforcement import CANDIDATES, require
from .recording import recording

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "demo/replay.html"
SEARCH = "20261219T043735Z-agent-105f51"
DEMO = "20261219T044501Z-demo-5400f7"


def data_uri(path, mime):
    return f"data:{mime};base64," + b64encode(path.read_bytes()).decode("ascii")


def build(root=ROOT):
    evidence, ui = root / "evidence", root / "ui"
    events = recording(evidence, demo_name=DEMO)
    require([e["run"] for e in events if e["type"] == "done"] == [SEARCH, DEMO],
            "Published search and demo did not pass the paired audit")
    state = dict(phase="recorded", started=None, events=events, saved=True, candidates=CANDIDATES)
    payload = json.dumps(state, separators=(",", ":"), allow_nan=False).replace("<", r"\u003c")

    def read(name):
        return (ui / name).read_text(encoding="utf-8")

    page = read("index.html").replace('<html lang="tr">', '<html lang="en">')
    # The local navigation requires a running monitor. Preserve the standalone replay.
    page = re.sub(r"^ +<(?:nav |link )[^>]* data-live[^\n]*\n", "", page, flags=re.MULTILINE)
    page = page.replace("<title>ClawTrim</title>", "<title>ClawTrim · Offline recording</title>")
    page = re.sub(r'"/([\w-]+\.svg)"', lambda m: '"' + data_uri(ui / m[1], "image/svg+xml") + '"', page)
    policy = data_uri(evidence / DEMO / "verified-policy.yaml", "application/yaml")
    page = page.replace('href="/api/policy" download', f'href="{policy}" download="clawtrim-verified.yaml"')

    css = re.sub(r"url\(/(fonts/[\w-]+\.woff2)\)",
                 lambda m: "url(" + data_uri(ui / m[1], "font/woff2") + ")", read("style.css"))
    # Keep the original ES module exports. Only its one local import needs replacing.
    header, _, app = read("app.js").partition("\n")
    require(header.endswith('from "./lang.js";'), "Unexpected dashboard entry point")
    script = read("lang.js") + "\n" + app
    require("</script" not in script.lower() and "</style" not in css.lower(), "Unsafe inline source")
    digest = b64encode(sha256(script.encode()).digest()).decode("ascii")
    csp = (f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
           "font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")
    page = page.replace('<link rel="stylesheet" href="/style.css" />',
                        f'<meta http-equiv="Content-Security-Policy" content="{csp}" />\n<style>{css}</style>')
    page = page.replace('<script type="module" src="/app.js"></script>',
                        f'<script type="application/json" id="clawtrim-recording">{payload}</script>\n'
                        f'<script type="module">{script}</script>')
    require(not re.search(r'(?:href|src)="/|url\(/', page), "Unbundled resource")
    notices = "\n".join(read(f) for f in ("OpenClaw-LICENSE", "fonts/geist-OFL.txt",
                                          "fonts/jetbrains-mono-OFL.txt"))
    return (page + "\n<!-- Bundled asset licenses\n" + notices + "\n-->\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify exact bytes without writing")
    args = parser.parse_args()
    page = build()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != page:
            raise SystemExit("Replay missing or stale. Run python3 -B -m lab.export_replay")
    else:
        OUTPUT.write_bytes(page)
    print("Verified" if args.check else "Wrote", OUTPUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
