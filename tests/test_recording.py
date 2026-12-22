"""Offline playback checks using disposable copies of captured evidence."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from lab.audit import audit
from lab.recording import recording
from tests.fs_support import make_symlink


EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"
SEARCH = "20261219T001501Z-agent-5ac01e"
DEMO = "20261219T001858Z-demo-5aa9a1"


class DiscoveryTests(unittest.TestCase):
    def test_missing_and_partial_bundles(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.assertEqual(recording(root / "missing"), [])
        demo = root / DEMO
        demo.mkdir()
        self.assertEqual(recording(root), [])

    def test_symlink_in_bundle_or_in_place_of_bundle(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        demo = root / DEMO
        demo.mkdir()
        summary = demo / "summary.json"
        summary.write_text(json.dumps({"status": "VERIFIED", "run": DEMO}))
        link = demo / "link"
        make_symlink(link, summary)
        with patch("lab.recording.audit") as audit:
            self.assertEqual(recording(root), [])
            link.unlink()
            demo.rename(root / "backup")
            make_symlink(demo, root / "backup", directory=True)
            self.assertEqual(recording(root), [])
            audit.assert_not_called()


class RecordingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundles = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        for name in (SEARCH, DEMO):
            shutil.copytree(EVIDENCE / name, cls.bundles / name)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(self.bundles, self.root, dirs_exist_ok=True)

    def test_replays_search_then_demo_with_supervisor_timestamps(self):
        events = recording(self.root)
        self.assertEqual(events[0], dict(type="begin", mode="search", run=SEARCH, ts=1797639301.0))
        self.assertEqual(events[1]["model"], "gpt-oss:20b")
        self.assertEqual(events[4]["ts"], 1797639324.753)
        self.assertEqual(events[-1], dict(type="done", mode="demo", run=DEMO, ts=1797639573.035))
        self.assertTrue(all(isinstance(e["ts"], float) for e in events))
        self.assertEqual(events, sorted(events, key=lambda e: e["ts"]))
        trials = [e for e in events if e["type"] == "trial"]
        self.assertEqual([t["index"] for t in trials], list(range(1, 72)))
        self.assertEqual(trials[1]["blocked"], "search_dashboards")
        self.assertIsNone(trials[0]["blocked"])
        tasks = [e for e in events if e["type"] == "task"]
        self.assertEqual([e["stage"] for e in tasks], ["baseline-A", "minimum-A", "minimum-B", "demo-A"])
        self.assertTrue(all(e["unchanged"] and e["panels"] == 5 and e["findings"] for e in tasks))
        self.assertEqual([e["reported"] for e in tasks], [3, 3, 2, 3])
        self.assertEqual(len([e for e in events if e["type"] == "mcp"]), 17)
        self.assertEqual((events[-4]["tool"], events[-4]["decision"]), ("create_folder", "deny"))
        self.assertEqual((events[-2]["actor"], events[-2]["status"]), ("agent", 403))
        minimum, = [e for e in events if e["type"] == "minimum"]
        self.assertEqual(minimum["hash"], events[-2]["hash"])

    def test_newer_inconclusive_does_not_hide_verified_demo(self):
        latest = self.root / "20261219T010000Z-demo-aaaaaa"
        latest.mkdir()
        (latest / "summary.json").write_text('{"status":"INCONCLUSIVE"}')
        self.assertEqual(recording(self.root)[-1]["run"], DEMO)

    def test_both_audits_required(self):
        for run in (SEARCH, DEMO):
            with self.subTest(run=run):
                manifest = self.root / run / "SHA256SUMS"
                manifest.write_text("tampered")
                self.assertEqual(recording(self.root), [])
                shutil.copyfile(self.bundles / run / "SHA256SUMS", manifest)

    def rehash(self, demo):
        (demo / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in sorted(demo.iterdir(), key=lambda p: p.name) if p.name != "SHA256SUMS"
        ), encoding="utf-8", newline="\n")

    def test_individually_valid_demo_with_other_policy_yaml(self):
        demo = self.root / DEMO
        summary = json.loads((demo / "summary.json").read_bytes())
        for name in ("verified-policy.yaml", "cleanup-effective.json",
                     "demo-A-verification.json", "demo-A-agent.json"):
            path = demo / name
            path.write_bytes(path.read_bytes().replace(b"172.19.0.3", b"172.19.0.4"))
        summary["yaml_sha256"] = hashlib.sha256((demo / "verified-policy.yaml").read_bytes()).hexdigest()
        (demo / "summary.json").write_text(json.dumps(summary))
        self.rehash(demo)
        self.assertEqual(audit(demo)["status"], "VERIFIED")
        self.assertEqual(recording(self.root), [])

    def test_source_cannot_leave_evidence_directory(self):
        demo = self.root / DEMO
        summary = json.loads((demo / "summary.json").read_bytes())
        summary["source_run"] = "../" + SEARCH
        (demo / "summary.json").write_text(json.dumps(summary))
        self.rehash(demo)
        # Keep both the outside run and the evidence directory inside the temporary root.
        nested = self.root / "evidence"
        nested.mkdir()
        demo.rename(nested / DEMO)
        self.assertEqual(recording(nested), [])


if __name__ == "__main__":
    unittest.main()
