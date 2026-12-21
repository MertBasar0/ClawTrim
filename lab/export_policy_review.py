"""Build the standalone Grafana policy editor from the same reviews as CI."""
import argparse
from base64 import b64encode
from hashlib import sha256
import json
import re

from . import verify_demo
from .enforcement import CANDIDATES, require
from .export_replay import ROOT, data_uri
from .policy_review import ALLOW, MAX_BYTES, Catalog

OUTPUT = ROOT / "demo/policy-review.html"


def v5_groups():
    """Project the five permission sets actually used by V5, separately from search."""
    data = verify_demo.load()
    verify_demo.verify(data)
    verify_demo.check_sources(data)
    groups = {}
    for row in data["sessions"]:
        key = tuple(row["grants"])
        batch = groups.setdefault(key, {"arm": row["arm"], "total": 0, "exact": 0,
                                        "denied": 0, "inconclusive": 0})
        batch["total"] += 1
        batch["exact"] += row["status"][-1] == "PASS"
        batch["inconclusive"] += row["status"][-1] == "INCONCLUSIVE"
        batch["denied"] += row["http"] == 403
    return groups


def dataset():
    catalog = Catalog()
    groups = v5_groups()
    require(groups.keys() <= catalog.rows.keys(), "Unmatched V5 grants")
    entries = []
    for yaml, grants in catalog.policies.items():
        report = catalog.review(catalog.minimum, grants)
        entries.append({"review": report, "yaml": yaml, "v5": groups.get(grants)})
    return {"tools": CANDIDATES, "entries": entries, "proof": catalog.proof,
            "limit": MAX_BYTES, "allow": ALLOW}


def build():
    ui = ROOT / "ui"

    def read(name):
        return (ui / name).read_text(encoding="utf-8")

    payload = json.dumps(dataset(), separators=(",", ":"), allow_nan=False).replace("<", r"\u003c")
    page = read("policy-review.html")
    css = re.sub(r"url\(/(fonts/[\w-]+\.woff2)\)",
                 lambda m: "url(" + data_uri(ui / m[1], "font/woff2") + ")", read("policy-review.css"))
    script = read("policy-review.js")
    require("</script" not in script.lower() and "</style" not in css.lower(), "Unsafe inline source")
    digest = b64encode(sha256(script.encode()).digest()).decode("ascii")
    csp = (f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
           "font-src data:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")
    page = page.replace("<!-- styles -->",
                        f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n<style>{css}</style>')
    page = re.sub(r'src="/([\w-]+\.svg)"', lambda m: 'src="' + data_uri(ui / m[1], "image/svg+xml") + '"', page)
    page = page.replace("<!-- application -->",
                        f'<script type="application/json" id="catalog">{payload}</script>\n'
                        f'<script type="module">{script}</script>')
    require(not re.search(r'(?:href|src)="/|url\(/', page), "Unbundled resource")
    licenses = "\n".join(read("fonts/" + font + "-OFL.txt") for font in ("geist", "jetbrains-mono"))
    return (page + "\n<!-- Bundled font licenses\n" + licenses + "\n-->\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare exact bytes without writing")
    args = parser.parse_args()
    page = build()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != page:
            raise SystemExit("Policy editor missing or stale. Run python3 -B -m lab.export_policy_review")
    else:
        OUTPUT.write_bytes(page)
    print("Verified" if args.check else "Wrote", OUTPUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
