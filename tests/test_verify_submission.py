"""Check the submission verifier using temporary files and mocked child processes."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lab import verify_submission as submission


class SubmissionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for folder in ("demo", "docs"):
            (self.root / folder).mkdir()
        self.lines = []
        for name in sorted(submission.EXPECTED):
            data = name.encode("ascii")
            (self.root / name).write_bytes(data)
            self.lines.append(f"{sha256(data).hexdigest()}  {name}")
        self.manifest = self.root / "docs/submission.sha256"
        self.write_manifest(self.lines)

    def write_manifest(self, lines):
        self.manifest.write_text("\n".join(lines) + "\n", encoding="ascii")

    def test_complete_manifest_is_order_independent(self):
        self.write_manifest(reversed(self.lines))
        self.assertEqual(submission.check_manifest(self.root), 32)

    def test_shipped_media_and_evidence_match_manifest(self):
        self.assertEqual(submission.check_manifest(submission.ROOT), 32)

    def test_changes_and_missing_files_fail(self):
        page = self.root / "demo/single.html"
        page.write_bytes(b"edited")
        with self.assertRaisesRegex(ValueError, "demo/single.html"):
            submission.check_manifest(self.root)
        page.write_bytes(b"demo/single.html")
        (self.root / "docs/recovery.json").rename(self.root / "moved")
        with self.assertRaises(FileNotFoundError):
            submission.check_manifest(self.root)

    def test_reject_extra_file_in_demo(self):
        (self.root / "demo/other.mp4").touch()
        with self.assertRaisesRegex(ValueError, "demo"):
            submission.check_manifest(self.root)

    def test_manifest_syntax_and_inventory(self):
        first, *others = self.lines
        digest, name = first.split("  ")
        for invalid in ([], [first, first], [digest + " " + name], ["A" * 64 + "  " + name],
                        [digest + "  ../outside"], [digest + "  /etc/hosts"],
                        [digest + r"  demo\single.html"], [digest + "  demo/unknown"],
                        [digest + "  demo/../" + name], [first + " "], [first, ""]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.write_manifest(invalid + others)
                submission.check_manifest(self.root)

    def test_reject_links_even_when_bytes_match(self):
        for name in ("docs/recovery.json", "docs/submission.sha256", "demo"):
            path = self.root / name
            saved = path.rename(self.root / "saved")
            try:
                path.symlink_to(saved, target_is_directory=saved.is_dir())
            except OSError as exc:
                self.skipTest(f"Symlink fixture unavailable. {exc}")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "link"):
                submission.check_manifest(self.root)
            path.unlink()
            saved.rename(path)

    def test_cli_runs_only_read_only_checks(self):
        with patch.object(submission, "ROOT", self.root), patch("builtins.print"), \
                patch.object(submission.subprocess, "run") as run:
            self.assertEqual(submission.main([]), 0)
        calls = run.call_args_list
        modules = ["export_single", "export_history", "export_replay", "export_policy_review",
                   "agent_request", "verify_demo", "policy_review"]
        self.assertEqual(len(calls), len(modules))
        for call, name in zip(calls, modules):
            flags = ["--check"] if name.startswith("export_") or name == "agent_request" else []
            self.assertEqual(call.args[0], [sys.executable, "-B", "-m", "lab." + name, *flags])
            self.assertEqual(call.kwargs["cwd"], self.root)
            self.assertEqual(call.kwargs["env"]["PYTHONIOENCODING"], "utf-8")
            self.assertIs(call.kwargs["check"], True)

    def test_cli_stops_on_failure(self):
        with patch.object(submission, "ROOT", self.root), patch("builtins.print"), \
                patch.object(submission.subprocess, "run", side_effect=subprocess.CalledProcessError(2, "x")) as run:
            self.assertEqual(submission.main([]), 1)
            run.assert_called_once()
            self.write_manifest(self.lines[:-1])
            self.assertEqual(submission.main([]), 1)
            run.assert_called_once()
