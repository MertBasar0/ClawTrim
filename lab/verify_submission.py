"""Check the ClawTrim submission offline from a trusted checkout."""
import argparse
from hashlib import file_digest
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
DEMO = frozenset("""
.nojekyll index.html history.html policy-review.html replay.html single.html
ClawTrim-V5-Demo.html ClawTrim-V5-Demo-Preview.png v5-freeze.json
ClawTrim-Architecture.png ClawTrim-Agent-Request.png ClawTrim-DEV-Cover.png
ClawTrim-NVIDIA-OpenShell-EN.mp4 ClawTrim-NVIDIA-OpenShell-EN-Poster.png
ClawTrim-NVIDIA-OpenShell-EN.gif
ClawTrim-OpenShell-Single-Use-EN-Cover.png
ClawTrim-OpenShell-Single-Use-EN.mp4 ClawTrim-OpenShell-Single-Use-EN.srt
ClawTrim-OpenShell-Temporary-Access-EN-Cover.png
ClawTrim-OpenShell-Temporary-Access-EN.mp4 ClawTrim-OpenShell-Temporary-Access-EN.srt
ClawTrim-V5-OpenShell-Cover.png ClawTrim-V5-OpenShell-EN.mp4 ClawTrim-V5-Captions-EN.srt
Presentation.md ClawTrim-cover.jpg ClawTrim-Demo-EN.mp4 ClawTrim.en.srt
""".split())
EXPECTED = {"demo/" + name for name in DEMO} | {
    "docs/recovery.json", "docs/agent-request.json",
    "docs/single-use-checks.csv", "docs/openshell-decisions.csv",
}
CHECKS = (
    ("lab.export_single", "--check"),
    ("lab.export_history", "--check"),
    ("lab.export_replay", "--check"),
    ("lab.export_policy_review", "--check"),
    ("lab.agent_request", "--check"),
    ("lab.verify_demo",),
    ("lab.policy_review",),
)


def _require_type(path, kind):
    info = path.lstat()
    if not kind(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"Unexpected file type or link at {path}")


def check_manifest(root):
    """Read only fixed paths, even if the manifest is malformed."""
    root = Path(root)
    for directory in (root, root / "docs", root / "demo"):
        _require_type(directory, stat.S_ISDIR)
    if {p.name for p in (root / "demo").iterdir()} != DEMO:
        raise ValueError("Unexpected or missing demo file")
    manifest = root / "docs/submission.sha256"
    _require_type(manifest, stat.S_ISREG)
    digests = {}
    lines = manifest.read_text(encoding="ascii").removesuffix("\n").split("\n")
    for number, line in enumerate(lines, 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        if not match or match[2] not in EXPECTED or match[2] in digests:
            raise ValueError(f"Invalid or duplicate manifest entry on line {number}")
        digests[match[2]] = match[1]
    if digests.keys() != EXPECTED:
        raise ValueError("Incomplete submission manifest")
    for name in sorted(EXPECTED):
        path = root / name
        _require_type(path, stat.S_ISREG)
        with path.open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != digests[name]:
                raise ValueError(f"SHA-256 mismatch for {name}")
    return len(digests)


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        count = check_manifest(ROOT)
        print(f"Matched {count} files against docs/submission.sha256", flush=True)
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        for args in CHECKS:
            subprocess.run([sys.executable, "-B", "-m", *args], cwd=ROOT, env=env, check=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Submission check failed. {exc}", file=sys.stderr)
        return 1
    print("PASS. Offline consistency only. The manifest cannot authenticate the source.")
    print("docs/recovery.json summarizes recorded tests. No live checks ran.")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    raise SystemExit(main())
