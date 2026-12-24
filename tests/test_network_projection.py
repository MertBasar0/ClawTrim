"""Exercise the TCP evidence separately from the agent's HTTP results."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import network_projection as projection


ROOT = Path(__file__).resolve().parents[1]


class NetworkProjectionTests(unittest.TestCase):
    def setUp(self):
        self.data = projection.public_data(ROOT)
        self.first, self.second = self.data["runs"]

    def reject(self, *changes):
        for path, value in changes:
            with self.subTest(path=path, value=value), self.assertRaises(RuntimeError):
                data = deepcopy(self.data)
                row = data
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = value
                projection.validate(data)

    def test_both_recordings_measure_before_and_after_the_one_use(self):
        self.assertEqual(self.data["mode"], "scripted-test")
        self.assertEqual(tuple(r["run"] for r in self.data["runs"]), projection.RUNS)
        times = set()
        for run in self.data["runs"]:
            self.assertEqual([t["http"] for t in run["turns"]], [403, 403, 200, 403, 403])
            self.assertEqual([t["historyDelta"] for t in run["turns"]], [0, 0, 1, 0, 0])
            self.assertEqual([r["http"] for r in run["routes"]], [None] * 4)
            self.assertEqual(sum(r["hostChecks"] for r in run["routes"]), 8)
            self.assertEqual(run["archivedExecs"], 9)
            times.update(r["utc"] for r in run["routes"])
            _, active, spent, _ = run["routes"]
            self.assertEqual(active["hash"], spent["hash"])
            self.assertLess(active["atMs"], run["spentMs"])
            self.assertLess(run["spentMs"], spent["atMs"])
            self.assertLess(spent["atMs"], run["revokingMs"])
        self.assertEqual(len(times), 8)

    def test_rejects_mislabelled_or_reused_run_and_bad_timing(self):
        self.reject(
            (("mode",), "dashboard"),
            (("runs",), [self.first]),
            (("runs",), [self.second, self.first]),
            (("runs", 1, "run"), self.first["run"]),
            (("runs", 1, "startedUtc"), self.first["startedUtc"]),
            (("runs", 0, "routes", 2, "utc"), self.first["routes"][1]["utc"]),
            (("runs", 0, "openedMs"), self.first["routes"][1]["atMs"]),
            (("runs", 0, "spentMs"), self.first["routes"][2]["atMs"]),
            (("runs", 0, "revokingMs"), self.first["routes"][2]["atMs"]),
            (("runs", 1, "restoredMs"), self.second["routes"][3]["atMs"]),
            (("runs", 1, "rollbackMs"), 0),
            (("runs", 1, "turns", 3, "atMs"), float("nan")),
            (("runs", 1, "turns", 3, "atMs"), self.second["routes"][2]["atMs"]),
            (("runs", 1, "diagnosis"), [3, 2]),
            (("runs", 1, "archivedExecs"), 8),
        )

    def test_requires_direct_network_denials_and_distinct_enforcement_layers(self):
        self.reject(
            (("runs", 1, "routes", 2, "stage"), "armed"),
            (("runs", 1, "routes", 2, "version"), 5),
            (("runs", 1, "routes", 2, "hash"), self.second["routes"][0]["hash"]),
            (("runs", 0, "routes", 3, "hash"), self.first["routes"][1]["hash"]),
            (("runs", 1, "routes", 2, "http"), 403),
            (("runs", 1, "routes", 2, "reason"), "policy_denied"),
            (("runs", 0, "routes", 1, "hostChecks"), 1),
            (("runs", 0, "routes", 1, "historyDelta"), False),
            (("runs", 1, "routes", 2, "historyDelta"), 1),
            (("runs", 0, "turns", 1, "target"), "A"),
            (("runs", 0, "turns", 1, "layer"), "openshell"),
            (("runs", 0, "turns", 2, "historyDelta"), True),
            (("runs", 1, "turns", 3, "reason"), "wrong-uid"),
            (("runs", 1, "turns", 3, "write"), 200),
        )

    def test_public_copy_has_no_private_fields_and_needs_no_lab(self):
        raw = projection.encode(self.data)
        self.assertNotRegex(raw.decode(), r"session|sandbox|challenge|prompt|instance|token|agent:|oc-|ct-grant"
                            r"|https?://|/home/|/tmp/|ct-[0-9a-f]{12}|\b(?:\d{1,3}\.){3}\d{1,3}\b")
        self.reject((("runs", 0, "routes", 1, "ip"), "host"), (("runs", 1, "turns", 0, "uid"), "dashboard"))
        with TemporaryDirectory() as tmp, patch.object(projection, "project", return_value=self.data) as audit:
            root = Path(tmp)
            path = root / "docs/network-audit.json"
            path.parent.mkdir()
            path.write_bytes(raw)
            self.assertEqual(projection.public_data(root), self.data)
            audit.assert_not_called()
            self.assertEqual(projection.public_data(root, audit_local=True), self.data)
            audit.assert_called_once_with(root)
            audit.return_value = self.data | {"runs": [self.first]}
            with self.assertRaisesRegex(RuntimeError, "Private network"):
                projection.public_data(root, audit_local=True)
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
                projection.public_data(root)
            self.assertEqual(path.read_bytes(), raw + b"\n")

    def test_untrusted_local_package_is_rejected_before_execution(self):
        with TemporaryDirectory() as tmp, patch.object(projection.subprocess, "run") as run:
            root = Path(tmp)
            package = root / "submit-local/route-20261224-0701-other"
            package.mkdir(parents=True)
            (package / "SHA256SUMS").write_bytes(b"")
            with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
                projection.project(root)
            run.assert_not_called()
