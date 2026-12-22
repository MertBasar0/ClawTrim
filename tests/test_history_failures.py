"""Offline failure proofs must be sufficient without a private integration run."""
from copy import deepcopy
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from lab import export_history, history_failures as failures
from lab.export_history import OUTPUT, ROOT


class FailureTests(unittest.TestCase):
    def setUp(self):
        self.data = failures.public_data(ROOT)

    def test_all_five_controls_are_in_the_standalone_player(self):
        page = OUTPUT.read_text(encoding="utf-8")
        match = re.search(r'id="failureRecording">(.*?)</script>', page)
        self.assertEqual(json.loads(match[1]), self.data)
        self.assertIn('href="#failures"', page)
        index = (ROOT / "demo/index.html").read_text(encoding="utf-8")
        self.assertIn('href="history.html#failures"', index)
        self.assertNotRegex(match[1], r'session|sandbox|prompt|challenge|instance|oc-|ct-|http://|172\.19\.')
        self.assertEqual(self.data["run"], "8b17a9e4")
        self.assertEqual(self.data["mode"], "scripted-test")
        cases = self.data["cases"]
        self.assertEqual([c["id"] for c in cases],
                         ["declined", "timeout", "task-error", "expired", "owner-lost"])
        probes = [c[k] for c in cases for k in ("active", "closed") if k in c]
        self.assertEqual([p["version"] for p in probes], [16, 16, 17, 18, 19, 20, 21, 22])
        self.assertEqual([p["read"]["status"] for p in probes], [403, 403, 200, 403, 200, 403, 200, 403])
        self.assertEqual([p["after"] - p["before"] for p in probes], [0, 0, 1, 0, 1, 0, 1, 0])
        self.assertEqual([p["write"]["status"] for p in probes], [403] * 8)
        self.assertEqual([(c["receipt"]["revoke_at_ms"], c["receipt"]["rollback_ms"]) for c in cases[2:]],
                         [(2304.8, 1165.3), (8002.9, 1163.7), (2335.9, 1172.7)])

    def test_check_requires_neither_private_records_nor_regeneration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "docs"
            path.mkdir()
            file = path / "history-failures.json"
            file.write_bytes(failures.encode(self.data))
            self.assertEqual(failures.public_data(path.parent), self.data)
            file.write_bytes(failures.encode({**self.data, "extra": "private"}))
            with self.assertRaisesRegex(RuntimeError, "Unreviewed failure"):
                failures.public_data(path.parent)

    def test_stale_html_fails_without_rewriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            stale = Path(tmp) / "history.html"
            original = OUTPUT.read_bytes().replace(b"8002.9", b"7002.9")
            self.assertNotEqual(original, OUTPUT.read_bytes())
            stale.write_bytes(original)
            with patch.object(export_history, "OUTPUT", stale), patch("sys.argv", ["export_history", "--check"]):
                with self.assertRaisesRegex(SystemExit, "stale"):
                    export_history.main()
            self.assertEqual(stale.read_bytes(), original)

    def test_missing_or_reordered_cases_and_mixed_sources(self):
        cases = self.data["cases"]
        for changes in ({"mode": "dashboard"}, {"run": "5b2db206"}, {"cases": cases[:-1]},
                        {"cases": cases[::-1]}, {"cases": [cases[0], *cases]}):
            with self.assertRaises(RuntimeError):
                failures.validate(self.data | changes)

    def test_reject_individual_inconsistencies_even_before_the_digest_check(self):
        cases = self.data["cases"]
        for index, path, value in [
            (0, "active", cases[2]["active"]),
            (0, "receipt", cases[2]["receipt"]),
            (0, "request.decision", "approved"),
            (0, "request.policy_hash", "0" * 64),
            (1, "request.decided", "2026-12-21T07:52:37.500+00:00"),
            (1, "closed.version", 17),
            (1, "closed.read.at", cases[0]["closed"]["read"]["at"]),
            (2, "active.loaded", cases[0]["closed"]["loaded"]),
            (2, "active.read.tool", "search_dashboards"),
            (2, "active.read.decision", "deny"),
            (2, "active.after", 7),
            (2, "closed.after", 11),
            (2, "closed.read.status", 200),
            (2, "closed.write.status", 200),
            (2, "closed.write.decision", "allow"),
            (3, "receipt.ttl", 9),
            (3, "receipt.revoke_at_ms", 7999.9),
            (3, "receipt.rollback_ms", 1193.7),
            (3, "closed.hash", "0" * 64),
            (3, "closed.read.at", "2026-12-21T07:52:54.000+00:00"),
            (4, "receipt.reason", "completed"),
            (4, "closed.write.at", cases[4]["closed"]["read"]["at"]),
            (4, "closed.before", 17),
            (4, "request.version", 19),
            (4, "request.added", ["list_dashboard_versions", "create_folder"]),
        ]:
            copy = deepcopy(self.data)
            obj = copy["cases"][index]
            *parents, field = path.split(".")
            for name in parents:
                obj = obj[name]
            obj[field] = value
            with self.subTest(case=index, path=path), self.assertRaises(RuntimeError):
                failures.validate(copy)

    def test_original_comparison_does_not_accept_a_different_extract(self):
        with patch.object(failures, "project", return_value={**self.data, "mode": "dashboard"}):
            with self.assertRaisesRegex(RuntimeError, "Private failure controls"):
                failures.public_data(ROOT, audit_local=True)
