"""Audit the portable, model-free history access comparison."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab import scope_projection as projection


ROOT = Path(__file__).resolve().parents[1]


class ScopeProjectionTests(unittest.TestCase):
    def setUp(self):
        self.data = projection.public_data(ROOT)
        self.runs = self.data["runs"]

    def test_both_scripted_comparisons_allow_the_requested_read(self):
        self.assertEqual([r["run"] for r in self.runs], ["26e6abf3", "a335997d"])
        self.assertEqual((self.data["mode"], self.data["ttl"], self.data["gateTtl"]),
                         ("scripted-test", 60, 30))
        for run in self.runs:
            for arm, statuses, gets in (("native", [200, 200, 200], 3), ("scoped", [403, 200, 403], 1)):
                window = run[arm]
                probes = [window[key] for key in ("other", "first", "repeat")]
                self.assertEqual([p["target"] for p in probes], ["B", "A", "A"])
                self.assertEqual([p["calls"][0]["status"] for p in probes], statuses)
                self.assertEqual([p["decision"] for p in probes], ["allow"] * 3)
                self.assertEqual(probes[-1]["after"] - probes[0]["before"], gets)
                self.assertEqual(window["before"]["hash"], window["after"]["hash"])
                self.assertTrue(all(window[k]["decision"] == "deny" for k in ("before", "after")))
                self.assertTrue(all(p["write"] == 403 for p in window.values()))

    def test_pairs_retain_client_order_and_use_different_scoped_grants(self):
        for run, native_ns, scoped_ns, statuses in (
            (self.runs[0], 8411791, 3475908, [200, 403]),
            (self.runs[1], 7321218, 3269936, [403, 200]),
        ):
            for arm, overlap, codes, gets in (
                ("native", native_ns, [200, 200], 2), ("scoped", scoped_ns, statuses, 1),
            ):
                pair = run[arm]["pair"]
                self.assertEqual(pair["overlapNs"], overlap)
                self.assertEqual([c["status"] for c in pair["calls"]], codes)
                self.assertEqual(pair["decision"], "allow")
                self.assertEqual(pair["after"] - pair["before"], gets)
            self.assertEqual(run["native"]["pair"]["version"], run["native"]["repeat"]["version"])
            scope = run["scoped"]
            self.assertLess(scope["after"]["version"], scope["pair"]["version"])
            self.assertEqual(scope["retry"]["calls"][0]["reason"], "spent")
            self.assertEqual(scope["restored"]["hash"], scope["before"]["hash"])
            self.assertEqual(scope["restored"]["decision"], "deny")

    def test_public_check_needs_only_the_pinned_redaction(self):
        raw = projection.encode(self.data)
        self.assertNotRegex(raw.decode("utf-8"), r"session|sandbox|challenge|prompt|instance|archive|"
                            r"agent:|oc-|ct-grant\.|https?://|/home/|/tmp/|\b(?:\d{1,3}\.){3}\d{1,3}\b")
        with TemporaryDirectory() as tmp, patch.object(projection, "project") as private:
            root = Path(tmp)
            path = root / "docs/scope-comparison.json"
            path.parent.mkdir()
            path.write_bytes(raw)
            self.assertEqual(projection.public_data(root), self.data)
            private.assert_not_called()
            private.return_value = self.data
            self.assertEqual(projection.public_data(root, audit_local=True), self.data)
            private.assert_called_once_with(root)
            private.return_value = self.data | {"runs": self.runs[::-1]}
            with self.assertRaisesRegex(RuntimeError, "Private comparison"):
                projection.public_data(root, audit_local=True)
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
                projection.public_data(root)
            self.assertEqual(path.read_bytes(), raw + b"\n")

    def test_zero_overlap_and_duplicated_client_rejected_even_if_overlap_recomputed(self):
        pair = self.runs[0]["native"]["pair"]
        first, second = pair["calls"]
        second["startNs"] = first["endNs"]
        pair["overlapNs"] = 0
        with self.assertRaisesRegex(RuntimeError, "overlap"):
            projection.validate(self.data)
        pair["calls"][1] = dict(first)
        pair["overlapNs"] = first["endNs"]
        with self.assertRaisesRegex(RuntimeError, "duplicated"):
            projection.validate(self.data)

    def test_gate_must_consume_before_denial_inside_each_client_interval(self):
        winner, loser = self.runs[0]["scoped"]["pair"]["calls"]
        winner["gateNs"], loser["gateNs"] = loser["gateNs"], winner["gateNs"]
        with self.assertRaisesRegex(RuntimeError, "consume"):
            projection.validate(self.data)
        loser["gateNs"] = loser["endNs"] + 1
        with self.assertRaisesRegex(RuntimeError, "outside"):
            projection.validate(self.data)

    def test_inconsistent_extract_fails_without_relying_on_digest(self):
        for path, value in [
            (("mode",), "dashboard"),
            (("ttl",), 90),
            (("gateTtl",), 60),
            (("tool",), "create_folder"),
            (("runs",), self.runs[:1]),
            (("runs",), self.runs[::-1]),
            (("runs", 1, "B"), self.runs[0]["A"]),
            (("runs", 0, "A"), self.runs[0]["B"]),
            (("runs", 0, "native", "first", "target"), "B"),
            (("runs", 1, "native", "pair", "overlapNs"), 123),
            (("runs", 0, "native", "pair", "calls", 0, "gateNs"), 1),
            (("runs", 0, "native", "other", "calls", 0, "status"), 403),
            (("runs", 0, "native", "repeat", "calls", 0, "endNs"), False),
            (("runs", 0, "native", "after", "after"), 8),
            (("runs", 1, "scoped", "before", "before"), 4),
            (("runs", 1, "scoped", "other", "calls", 0, "layer"), "openshell"),
            (("runs", 1, "scoped", "first", "calls", 0, "ip"), "private"),
            (("runs", 1, "scoped", "repeat", "calls", 0, "reason"), "wrong-uid"),
            (("runs", 0, "scoped", "pair", "decision"), "deny"),
            (("runs", 1, "scoped", "pair", "calls", 0, "status"), 200),
            (("runs", 1, "scoped", "pair", "calls", 1, "startNs"), 1),
            (("runs", 0, "scoped", "pair", "version"), 10),
            (("runs", 0, "scoped", "pair", "hash"), "0" * 64),
            (("runs", 0, "scoped", "pair", "write"), 200),
            (("runs", 0, "scoped", "pair", "writeDecision"), "allow"),
            (("runs", 0, "scoped", "pair", "readAt"), self.runs[0]["scoped"]["pair"]["readAt"][:1]),
            (("runs", 1, "scoped", "pair", "readAt"), self.runs[1]["scoped"]["pair"]["readAt"][::-1]),
            (("runs", 1, "scoped", "pair", "loaded"), self.runs[1]["scoped"]["repeat"]["loaded"]),
            (("runs", 0, "scoped", "retry", "after"), 10),
            (("runs", 0, "scoped", "restored", "hash"), "0" * 64),
        ]:
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                data = deepcopy(self.data)
                node = data
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                projection.validate(data)
