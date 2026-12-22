"""Check the entire portable recording without depending on the private lab."""
from base64 import b64encode
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import export_single as export
from lab import history_failures, single_projection


class SingleExportTests(unittest.TestCase):
    def test_file_contains_both_reviewed_extracts_and_no_transport(self):
        raw = export.OUTPUT.read_bytes()
        self.assertEqual(export.build(), raw)
        page = raw.decode("utf-8")
        self.assertIn('<html lang="en">', page)
        self.assertIn("connect-src 'none'", page)
        self.assertNotRegex(page, r'(?:href|src)="(?!data:|#)|url\((?!data:)|/api/|<form|X-ClawTrim')
        self.assertNotRegex(page, r"fetch\(|XMLHttpRequest|WebSocket|EventSource|localStorage|ct-grant\.|agent:clawtrim")
        self.assertIn("OpenClaw Foundation", page)
        self.assertIn("SIL OPEN FONT LICENSE", page)
        for tag, directive in (("script type=\"module\"", "script"), ("style", "style")):
            source, = re.findall(r"<" + tag + r">(.*?)</" + directive + r">", page, re.S)
            digest = b64encode(sha256(source.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(directive + "-src 'sha256-" + digest + "'", page)
        for label, filename, digest in (
            ("operatorData", "single-use.json", single_projection.PUBLIC_SHA256),
            ("failureData", "history-failures.json", history_failures.PUBLIC_SHA256),
        ):
            data, = re.findall(r'<script id="' + label + r'" type="application/json">(.*?)</script>', page, re.S)
            self.assertEqual(data.encode("utf-8"), (export.ROOT / "docs" / filename).read_bytes())
            self.assertIn(digest, page)
        self.assertEqual(re.findall('data-case="([a-z-]+)"', page), ["operator", *history_failures.CASES])

    def test_check_reports_both_sources_and_six_results(self):
        stream = StringIO()
        with redirect_stdout(stream), patch.object(single_projection, "project") as op, \
                patch.object(history_failures, "project") as failures:
            export.main(["--check"])
            op.assert_not_called()
            failures.assert_not_called()
        out = stream.getvalue()
        self.assertIn("Operator approval 622ad2b8", out)
        self.assertIn("Scripted tool-level controls 8b17a9e4", out)
        for stage in (*single_projection.STAGES, *history_failures.CASES):
            self.assertEqual(out.count("PASS " + stage + " "), 1)
        self.assertIn(sha256(export.OUTPUT.read_bytes()).hexdigest(), out)

    def test_check_rejects_missing_or_modified_html_without_rewriting_it(self):
        original = export.OUTPUT.read_bytes()
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "single.html"
            with patch.object(export, "OUTPUT", output):
                with self.assertRaisesRegex(SystemExit, "missing or stale"):
                    export.main(["--check"])
                self.assertFalse(output.exists())
                for token in (b"622ad2b8", b"8b17a9e4", b"One dashboard. One read."):
                    self.assertIn(token, original)
                    altered = original.replace(token, b"altered", 1)
                    output.write_bytes(altered)
                    with self.assertRaisesRegex(SystemExit, "missing or stale"):
                        export.main(["--check"])
                    self.assertEqual(output.read_bytes(), altered)

    def test_no_private_records_needed_and_neither_input_can_be_changed(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            shutil.copytree(export.ROOT / "ui", root / "ui")
            files = ("single-use.json", "history-failures.json")
            for name in files:
                shutil.copyfile(export.ROOT / "docs" / name, root / "docs" / name)
            self.assertEqual(export.build(root), export.OUTPUT.read_bytes())
            for name in files:
                path = root / "docs" / name
                raw = path.read_bytes()
                path.write_bytes(raw + b"\n")
                with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
                    export.build(root)
                path.write_bytes(raw)
            script = root / "ui/single-player.js"
            script.write_bytes(script.read_bytes() + b"\nfetch('/api/single/state')")
            with self.assertRaisesRegex(RuntimeError, "transport"):
                export.build(root)

    def test_local_check_also_reaudits_both_runs(self):
        op, failures = export.recordings(export.ROOT)
        with patch.object(single_projection, "project", return_value=op) as original, \
                patch.object(history_failures, "project", return_value=failures) as controls, \
                redirect_stdout(StringIO()):
            export.main(["--check", "--audit-local"])
            original.assert_called_once_with(export.ROOT)
            controls.assert_called_once_with(export.ROOT)
            controls.return_value = failures | {"run": op["run"]}
            with self.assertRaisesRegex(RuntimeError, "Private failure"):
                export.main(["--check", "--audit-local"])
