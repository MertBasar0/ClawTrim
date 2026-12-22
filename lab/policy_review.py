"""Compare a proposed OpenShell Grafana policy with an approved policy, offline."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys

from .enforcement import CANDIDATES, WRITE, decisions, render, require
from .export_replay import DEMO, ROOT, SEARCH
from .recording import recording

EVIDENCE = ROOT / "evidence"
REFERENCE = EVIDENCE / DEMO / "verified-policy.yaml"
MANAGED = ROOT / "policies/grafana.yaml"
MAX_BYTES = 4096
CODES = {"APPROVE": 0, "BLOCK": 1, "INVALID": 2, "REVIEW": 3}
MANIFESTS = {
    SEARCH: "41ddb316a32ebd017a9758e3c46843383965493e4c9c74b928128c8a4a900e41",
    DEMO: "7ef746d2b3b32b4522146919d7974d5bf379634f2e892d64c3efaddfad063057",
}
ALLOW = "          - allow: {method: tools/call, tool: "


class InvalidPolicy(ValueError):
    """Only fixed, safe diagnostics may reach the workflow summary."""


def read_policy(path):
    if path.is_symlink() or not path.is_file():
        raise InvalidPolicy("Expected a regular policy file.")
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def canonical(raw):
    """Normalize the order of one contiguous grant block and line endings only."""
    if len(raw) > MAX_BYTES or not raw.isascii():
        raise InvalidPolicy("Expected an ASCII lab policy of at most 4096 bytes.")
    lines = raw.decode("ascii").replace("\r\n", "\n").removesuffix("\n").split("\n")
    indexes = [i for i, line in enumerate(lines) if line.startswith(ALLOW)]
    if indexes and indexes[-1] - indexes[0] + 1 == len(indexes):
        start, end = indexes[0], indexes[-1] + 1
        lines[start:end] = sorted(lines[start:end])
    return "\n".join(lines) + "\n"


class Catalog:
    """The sole allowlist is the set of 64 complete, audited policy documents."""

    def __init__(self, evidence=EVIDENCE):
        for name, digest in MANIFESTS.items():
            manifest = evidence / name / "SHA256SUMS"
            require(sha256(manifest.read_bytes()).hexdigest() == digest, "Manifest drift")
        events = recording(evidence, demo_name=DEMO)
        require([e["run"] for e in events if e["type"] == "done"] == [SEARCH, DEMO],
                "Could not verify the recorded pair")
        source = evidence / SEARCH
        search = json.loads((source / "search.json").read_bytes())
        self.minimum = tuple(search["minimum"])
        self.proof = search["proof"]
        self.rows = {tuple(row["grants"]): row for row in search["trials"]
                     if row["stage"] in ("baseline", "search")}
        ip = json.loads((source / "policy-01.json").read_bytes())[
            "policy"]["network_policies"]["grafana"]["endpoints"][0]["host"]
        self.policies = {render(ip, grants): grants for grants in self.rows}
        self.reference = render(ip, self.minimum)
        require(len(self.policies) == 2 ** len(CANDIDATES)
                and self.reference.encode() == (evidence / DEMO / "verified-policy.yaml").read_bytes(),
                "Incomplete catalog or invalid reference")

    def identify(self, raw):
        policy = canonical(raw)
        if policy not in self.policies:
            raise InvalidPolicy("Unsupported policy. Keep the exact recorded endpoint, enforcement, "
                                "handshakes, filesystem, binaries and create_folder denial. "
                                "Use only unique, recorded read rules in the lab template.")
        return self.policies[policy]

    def review(self, baseline, candidate):
        """Compare known grant sets. A passing probe alone never approves a new grant."""
        row = self.rows[candidate]
        item = row["evidence"]
        added = sorted(set(candidate) - set(baseline))
        excess = sorted(set(candidate) - set(self.minimum))
        if row["status"] == "FAIL":
            verdict, reason = "BLOCK", "A required Grafana read was denied."
        elif excess:
            verdict, reason = "REVIEW", "The task passed with unnecessary read access."
        elif added:
            verdict, reason = "REVIEW", "The minimum would grant access absent from the baseline."
        else:
            require(row["status"] == "PASS" and candidate == self.minimum, "Unknown task result")
            verdict, reason = "APPROVE", "The recorded minimum passes without adding access."
        return {
            "verdict": verdict, "reason": reason, "source": SEARCH, "trial": row["trial"],
            "task": row["status"], "blocked": item["client"].get("blocked"),
            "calls": [{"tool": t, "decision": d} for t, d in decisions(item["supervisor"])],
            "findings": len(item["outcome"]["findings"]) if row["status"] == "PASS" else None,
            "policy_hash": item["policy_hash"], "write_denied": WRITE,
            "baseline": list(baseline), "baseline_trial": self.rows[baseline]["trial"],
            "candidate": list(candidate), "added": added, "excess": excess,
            "removed": sorted(set(baseline) - set(candidate)),
            "missing": sorted(set(self.minimum) - set(candidate)),
            "minimum": list(self.minimum), "minimum_trial": self.proof["minimum_trial"],
        }


def evaluate(baseline, candidate):
    try:
        catalog = Catalog()
    except (OSError, RuntimeError, ValueError, LookupError, TypeError):
        return {"verdict": "INVALID", "reason": "Recorded evidence failed verification."}
    grants = []
    for label, path in (("Baseline", baseline), ("Candidate", candidate)):
        try:
            grants.append(catalog.identify(read_policy(path)))
        except InvalidPolicy as exc:
            return {"verdict": "INVALID", "reason": f"{label} rejected. {exc}"}
        except OSError:
            return {"verdict": "INVALID", "reason": f"{label} could not be read."}
    return catalog.review(*grants)


def markdown(report):
    def names(items):
        return ", ".join(f"`{name}`" for name in items) or "—"

    lines = [f"## ClawTrim · {report['verdict']}", "", report["reason"], ""]
    if report["verdict"] != "INVALID":
        lines += [
            f"Grafana task **{report['task']}** · trial **#{report['trial']}** "
            f"· {len(report['baseline'])} → {len(report['candidate'])} read grants",
            "", "| Policy comparison | MCP tools |", "| --- | --- |",
            *[f"| {key.capitalize()} | {names(report[key])} |"
              for key in ("baseline", "candidate", "added", "removed", "missing", "excess")],
            f"| Minimum (#{report['minimum_trial']}) | {names(report['minimum'])} |",
            "", "### Recorded NVIDIA OpenShell decisions", "",
            *[f"{i}. `{call['tool']}` **{call['decision']}**"
              for i, call in enumerate(report["calls"], 1)],
            "", f"Fixed deny rule for `{WRITE}`. "
            f"Recorded policy hash `{report['policy_hash']}`.",
            f"Source `evidence/{SEARCH}/search.json`.", "",
        ]
    lines.append("Offline comparison only. No policy was applied and no agent was started.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=REFERENCE, help="Approved YAML")
    parser.add_argument("--candidate", type=Path, default=MANAGED, help="Proposed YAML")
    parser.add_argument("--json", type=Path, help="Create a JSON report")
    parser.add_argument("--markdown", type=Path, help="Create a Markdown summary")
    args = parser.parse_args(argv)
    report = evaluate(args.baseline, args.candidate)
    summary = markdown(report)
    try:
        outputs = [(args.json, json.dumps(report, indent=2) + "\n"), (args.markdown, summary)]
        # On Windows an exclusive open can follow a dangling symlink and create
        # its target. Inspect both directory entries without following links
        # before reserving either output. Keep exclusive creation as well.
        for path, _ in outputs:
            if path is not None:
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise FileExistsError(path)
        with ExitStack() as stack:
            files = [(stack.enter_context(path.open("x", encoding="utf-8", newline="\n")), text)
                     for path, text in outputs if path is not None]
            for stream, text in files:
                stream.write(text)
    except OSError:
        print("ClawTrim INVALID · report paths must be new, writable files.", file=sys.stderr)
        return CODES["INVALID"]
    print(summary, end="")
    return CODES[report["verdict"]]


if __name__ == "__main__":
    # Redirected Windows streams can default to a legacy code page. Match --markdown.
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    raise SystemExit(main())
