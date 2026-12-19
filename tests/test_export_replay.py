"""The distributable file must only reproduce the pinned, audited experiment."""
from base64 import b64decode
import json
from pathlib import Path
import re
import tempfile
import unittest

from lab.export_replay import DEMO, OUTPUT, ROOT, SEARCH, build
from lab.recording import recording


class ExportTests(unittest.TestCase):
    def test_standalone_matches_audited_events_and_yaml(self):
        data = OUTPUT.read_bytes()
        self.assertEqual(build(), data)
        page = data.decode()
        state = json.loads(re.search(r'id="clawtrim-recording">(.*?)</script>', page)[1])
        events = recording(ROOT / "evidence", demo_name=DEMO)
        self.assertEqual(state["phase"], "recorded")
        self.assertEqual(state["events"], events)
        self.assertEqual([e["run"] for e in events if e["type"] == "done"], [SEARCH, DEMO])
        policy = re.search(r'href="data:application/yaml;base64,([^"]+)"', page)[1]
        self.assertEqual(b64decode(policy), (ROOT / "evidence" / DEMO / "verified-policy.yaml").read_bytes())
        self.assertIn("connect-src 'none'", page)
        self.assertNotRegex(page, r'(?:href|src)="(?:https?:|/)|url\(/')
        self.assertIn("OpenClaw Foundation", page)
        self.assertIn("SIL OPEN FONT LICENSE", page)

    def test_missing_requested_demo_does_not_fall_back_to_another_run(self):
        self.assertEqual(recording(ROOT / "evidence", demo_name="missing-demo-id"), [])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "paired audit"):
                build(Path(tmp))
