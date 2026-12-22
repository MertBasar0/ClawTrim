"""Exercise the published evidence and the real CLI with Windows-style defaults."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from lab.audit import audit
from lab.export_replay import ROOT, SEARCH
from lab.policy_review import REFERENCE


class PortabilityTests(unittest.TestCase):
    def test_manifest_requires_the_recorded_case_sensitive_order(self):
        with TemporaryDirectory() as tmp:
            bundle = shutil.copytree(ROOT / "evidence" / SEARCH, Path(tmp) / SEARCH)
            self.assertEqual(audit(bundle)["status"], "VERIFIED")
            manifest = bundle / "SHA256SUMS"
            lines = manifest.read_bytes().splitlines(keepends=True)
            # Windows Path ordering moves minimum-access.json ahead of minimum-B-after.json.
            folded = sorted(lines, key=lambda line: line.split(b"  ", 1)[1].lower())
            self.assertNotEqual(lines, folded)
            manifest.write_bytes(b"".join(folded))
            with self.assertRaisesRegex(RuntimeError, "Manifest mismatch"):
                audit(bundle)

    def review(self, *args):
        env = dict(os.environ, PYTHONUTF8="0", PYTHONIOENCODING="cp1254:strict")
        return subprocess.run([sys.executable, "-B", "-m", "lab.policy_review", *args],
                              cwd=ROOT, env=env, capture_output=True, timeout=30)

    def test_redirected_reports_keep_utf8_and_exit_codes(self):
        minimum = REFERENCE.read_bytes()
        inventory = b"          - allow: {method: tools/call, tool: list_datasources}\n"
        extra = inventory.replace(b"list_datasources", b"list_dashboard_versions")
        cases = [
            ("APPROVE", 0, minimum),
            ("BLOCK", 1, minimum.replace(inventory, b"")),
            ("INVALID", 2, b"unknown\n"),
            ("REVIEW", 3, minimum.replace(inventory, extra + inventory)),
        ]
        for verdict, code, candidate in cases:
            with self.subTest(verdict=verdict), TemporaryDirectory() as tmp:
                path = Path(tmp) / "öneri.yaml"
                path.write_bytes(candidate)
                report, summary = path.with_suffix(".json"), path.with_suffix(".md")
                result = self.review("--candidate", path, "--json", report, "--markdown", summary)
                self.assertEqual(result.stderr, b"")
                self.assertEqual(result.returncode, code)
                self.assertEqual(json.loads(report.read_bytes())["verdict"], verdict)
                self.assertEqual(result.stdout, summary.read_bytes())
                text = result.stdout.decode("utf-8")
                self.assertIn(f"## ClawTrim · {verdict}\n", text)
                if verdict != "INVALID":
                    self.assertIn(" → ", text)

    def test_redirected_file_error_stays_utf8_without_printing_approval(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rapor.md"
            path.write_bytes(b"existing")
            result = self.review("--candidate", REFERENCE, "--markdown", path)
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            self.assertIn("ClawTrim INVALID ·", result.stderr.decode("utf-8"))
            self.assertEqual(path.read_bytes(), b"existing")
