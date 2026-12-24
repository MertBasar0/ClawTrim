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
from lab import history_failures, network_projection, operator_unused, scope_projection, single_projection
from lab import unused_projection


class SingleExportTests(unittest.TestCase):
    def test_file_contains_all_reviewed_extracts_and_no_transport(self):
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
            ("comparisonData", "scope-comparison.json", scope_projection.PUBLIC_SHA256),
            ("unusedData", "unused-grants.json", unused_projection.PUBLIC_SHA256),
            ("operatorUnusedData", "operator-unused.json", operator_unused.PUBLIC_SHA256),
            ("networkData", "network-audit.json", network_projection.PUBLIC_SHA256),
        ):
            data, = re.findall(r'<script id="' + label + r'" type="application/json">(.*?)</script>', page, re.S)
            self.assertEqual(data.encode("utf-8"), (export.ROOT / "docs" / filename).read_bytes())
            self.assertIn(digest, page)
        self.assertEqual(re.findall('data-case="([a-z-]+)"', page),
                         ["operator", *operator_unused.CASES, "network", "compare", "concurrent",
                          *unused_projection.CASES, *history_failures.CASES])

    def test_challenge_entry_points_and_recorded_clocks(self):
        for path in ("demo/index.html", "docs/DEV-Submission.md", "docs/SINGLE-USE.md"):
            self.assertIn("single.html#challenge", (export.ROOT / path).read_text(encoding="utf-8"))
        page = export.OUTPUT.read_text(encoding="utf-8")
        self.assertIn('id="challengeJump" href="#challenge"', page)
        self.assertIn('id="gameBoard" hidden', page)
        operator, _, _, _, approved, network = export.recordings(export.ROOT)
        limit = next(e["ttl"] for e in operator["events"] if e["type"] == "request")
        self.assertEqual([(e["result"], round(limit - e["atMs"] / 1000, 1)) for e in operator["gate"]],
                         [("wrong-uid", 77.8), ("allow", 65.4), ("spent", 53.7)])
        expiry = next(c for c in approved["cases"] if c["id"] == "operator-expired")
        self.assertEqual(expiry["request"]["ttl"], 45)
        self.assertFalse(expiry["gate"]["spent"])
        for run in network["runs"]:
            direct = next(p for p in run["routes"] if p["stage"] == "spent")
            self.assertLess(run["spentMs"], direct["atMs"])
            self.assertLess(direct["atMs"], run["revokingMs"])
            self.assertIsNone(direct["http"])

    def test_check_reports_all_sources_and_comparison_results(self):
        stream = StringIO()
        with redirect_stdout(stream), patch.object(single_projection, "project") as op, \
                patch.object(history_failures, "project") as failures, \
                patch.object(scope_projection, "project") as pairs, patch.object(unused_projection, "project") as unused, \
                patch.object(operator_unused, "project") as approved, \
                patch.object(network_projection, "project") as network:
            export.main(["--check"])
            op.assert_not_called()
            failures.assert_not_called()
            pairs.assert_not_called()
            unused.assert_not_called()
            approved.assert_not_called()
            network.assert_not_called()
        out = stream.getvalue()
        self.assertIn("Operator approval 622ad2b8", out)
        self.assertIn("Scripted tool-level controls 8b17a9e4", out)
        for run, pair, ms in (("26e6abf3", "200/403", "3.475908"), ("a335997d", "403/200", "3.269936")):
            self.assertIn(f"{run} native | B/A/A 200/200/200 GET 3 | concurrent 200/200 GET 2", out)
            self.assertIn(f"{run} scoped | B/A/A 403/200/403 GET 1 | concurrent {pair} GET 1 | overlap {ms} ms", out)
        self.assertIn("OpenClaw with scripted approval " + unused_projection.RUN[-8:], out)
        self.assertIn("Operator approval d0d72b64 | 90 s", out)
        self.assertIn("Operator approval 3ae0d207 | 45 s", out)
        self.assertIn("agent-exit at 25871.8 ms | closed at 25872.3 ms | restored in 1177.9 ms", out)
        self.assertIn("expired at 45000.2 ms | closed at 45000.7 ms | restored in 1197.3 ms", out)
        self.assertEqual(out.count("used 0/1 | GET 0 | gate 403 | OpenShell 403"), 4)
        self.assertEqual(out.count("Diagnosis before/after 3 3 | cleanup grants 0"), 2)
        self.assertIn("NVIDIA OpenShell 0.1.9 | scripted approval", out)
        for run in ("759d8cfe", "14b491ff"):
            self.assertIn(f"PASS network {run} | 4/4 TCP denials | host checks 8 | direct GETs 0 | OpenClaw GETs 1", out)
        for stage, times in (("armed", ("1.595", "1.586")), ("spent", ("26.587", "27.669"))):
            for time in times:
                self.assertIn(f"{stage} v4 at {time} s | transparent_tcp_policy_denied | GET 0", out)
        self.assertEqual(out.count("transparent_tcp_policy_denied | GET 0"), 8)
        self.assertIn("Grant spent at 24.028 s | rollback began at 38.325 s | restored in 1181.5 ms", out)
        self.assertIn("Grant spent at 25.101 s | rollback began at 40.365 s | restored in 1179.5 ms", out)
        self.assertIn("6 extracts verified across 9 recorded runs", out)
        for stage in (*single_projection.STAGES, *operator_unused.CASES, *history_failures.CASES, *unused_projection.CASES):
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
                for token in (b"622ad2b8", b"8b17a9e4", b"26e6abf3", b"a335997d", b"04d4626a",
                              b"d0d72b64", b"3ae0d207", b"759d8cfe", b"14b491ff", b"One dashboard. One read."):
                    self.assertIn(token, original)
                    altered = original.replace(token, b"altered", 1)
                    output.write_bytes(altered)
                    with self.assertRaisesRegex(SystemExit, "missing or stale"):
                        export.main(["--check"])
                    self.assertEqual(output.read_bytes(), altered)

    def test_network_runs_must_be_separate_from_operator_approvals(self):
        operator, *_, network = export.recordings(export.ROOT)
        first, second = network["runs"]
        reused = first | {"run": first["run"][:-8] + operator["run"]}
        for altered in (network | {"mode": "dashboard"}, network | {"runs": [reused, second]}):
            with patch.object(network_projection, "public_data", return_value=altered):
                with self.assertRaisesRegex(RuntimeError, "Wrong recording sources"):
                    export.recordings(export.ROOT)

    def test_no_private_records_needed_and_no_input_can_be_changed(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            shutil.copytree(export.ROOT / "ui", root / "ui")
            files = ("single-use.json", "history-failures.json", "scope-comparison.json",
                     "unused-grants.json", "operator-unused.json", "network-audit.json")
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

    def test_local_check_also_reaudits_all_runs(self):
        op, failures, comparison, unused, approved, network = export.recordings(export.ROOT)
        with patch.object(single_projection, "project", return_value=op) as original, \
                patch.object(history_failures, "project", return_value=failures) as controls, \
                patch.object(scope_projection, "project", return_value=comparison) as pairs, \
                patch.object(unused_projection, "project", return_value=unused) as idle, \
                patch.object(operator_unused, "project", return_value=approved) as new_runs, \
                patch.object(network_projection, "project", return_value=network) as audit, \
                redirect_stdout(StringIO()) as output:
            export.main(["--check", "--audit-local"])
            original.assert_called_once_with(export.ROOT)
            controls.assert_called_once_with(export.ROOT)
            pairs.assert_called_once_with(export.ROOT)
            idle.assert_called_once_with(export.ROOT)
            new_runs.assert_called_once_with(export.ROOT)
            audit.assert_called_once_with(export.ROOT)
            self.assertIn("45 archived OpenClaw commands checked", output.getvalue())
            audit.return_value = network | {"runs": network["runs"][:1]}
            with self.assertRaisesRegex(RuntimeError, "Private network"):
                export.main(["--check", "--audit-local"])
            audit.return_value = network
            new_runs.return_value = approved | {"cases": []}
            with self.assertRaisesRegex(RuntimeError, "Private operator"):
                export.main(["--check", "--audit-local"])
            new_runs.return_value = approved
            controls.return_value = failures | {"run": op["run"]}
            with self.assertRaisesRegex(RuntimeError, "Private failure"):
                export.main(["--check", "--audit-local"])
