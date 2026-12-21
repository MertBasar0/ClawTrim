"""Public replay builds entirely from the published projection and browser assets."""
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from lab.export_history import OUTPUT, ROOT, build, public_data


class HistoryExportTests(unittest.TestCase):
    def test_matches_published_projection_and_policy_records(self):
        page = OUTPUT.read_text(encoding="utf-8")
        self.assertEqual(OUTPUT.read_bytes(), build())
        payload = json.loads(re.search(r'id="recording">(.*?)</script>', page)[1])
        self.assertEqual(payload, public_data(ROOT))
        events = payload["events"]
        self.assertEqual(events[0]["run"], "5b2db206")
        self.assertEqual(events[0]["mode"], "dashboard")
        self.assertEqual(events[4]["decision"], "approved")
        self.assertEqual([e["status"] for e in events if e["type"] == "read"], [403, 200, 403])
        self.assertEqual(events[0]["hash"], events[8]["hash"])
        self.assertEqual(events[8]["rollbackMs"], 1163.4)
        self.assertEqual(payload["revokeAtMs"], 16709.1)
        self.assertTrue(events[-1]["verified"])

    def test_read_only_asset_bundle(self):
        page = OUTPUT.read_text(encoding="utf-8")
        script = re.search(r'<script type="module">(.*?)</script>', page, re.S)[1]
        digest = b64encode(sha256(script.encode()).digest()).decode()
        self.assertIn("script-src 'sha256-" + digest + "'", page)
        self.assertIn("connect-src 'none'", page)
        self.assertNotRegex(page, r'(?:href|src)="(?:https?:|/)|url\(/|id="(?:run|approve|decline)"')
        self.assertNotRegex(page, r"EventSource|XMLHttpRequest|fetch\(|/api/|WebSocket|X-ClawTrim")
        self.assertIn("OpenClaw Foundation", page)
        self.assertIn("SIL OPEN FONT LICENSE", page)

    def test_rejects_private_fields_and_disagreements_without_raw_runs(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            projection = root / "docs/history-replay.json"
            csv = root / "docs/temporary-access.csv"
            text = (ROOT / "docs/history-replay.json").read_text(encoding="utf-8")
            rows = (ROOT / "docs/temporary-access.csv").read_text(encoding="utf-8")
            csv.write_text(rows, encoding="utf-8")
            projection.write_text(text, encoding="utf-8")
            self.assertEqual(public_data(root), public_data(ROOT))
            csv.write_text(rows.replace(",allow,", ",deny,"), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "decision mismatch"):
                public_data(root)
            csv.write_text(rows, encoding="utf-8")
            projection.write_text(text.replace('"setup"', '"setup", "session":"sensitive"'), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Unreviewed history"):
                public_data(root)
