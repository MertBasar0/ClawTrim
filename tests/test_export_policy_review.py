"""Keep the interactive editor and the offline gate on identical public evidence."""
from base64 import b64encode
from hashlib import sha256
import json
import re
import unittest

from lab import export_policy_review as export
from lab.policy_review import Catalog, REFERENCE


class PolicyExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = export.OUTPUT.read_text(encoding="utf-8")
        cls.data = json.loads(re.search(r'id="catalog">(.*?)</script>', cls.html)[1])

    def test_file_is_standalone_and_current(self):
        self.assertEqual(export.OUTPUT.read_bytes(), export.build())
        self.assertNotRegex(self.html, r'(?:href|src)="(?:https?:|/)|url\(/')
        self.assertIn("connect-src 'none'", self.html)
        self.assertIn("SIL OPEN FONT LICENSE", self.html)
        script, = re.findall(r'<script type="module">(.*?)</script>', self.html, re.S)
        digest = b64encode(sha256(script.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}'", self.html)
        for name in ("replay.html", "ClawTrim-V5-Demo.html"):
            self.assertIn(f'href="{name}"', self.html)
            self.assertTrue((export.OUTPUT.parent / name).is_file())
        index = (export.OUTPUT.parent / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="policy-review.html"', index)

    def test_all_downloadable_policies_and_reviews_match_cli(self):
        catalog = Catalog()
        self.assertEqual(len(self.data["entries"]), 64)
        for index, entry in enumerate(self.data["entries"], start=1):
            raw = entry["yaml"].encode()
            grants = catalog.identify(raw)
            report = entry["review"]
            self.assertEqual(report["trial"], index)
            self.assertEqual(report, catalog.review(catalog.minimum, grants))
            self.assertEqual(report["verdict"] == "APPROVE", raw == REFERENCE.read_bytes())

    def test_only_five_grant_sets_link_to_separate_v5_results(self):
        batches = {e["review"]["trial"]: e["v5"] for e in self.data["entries"] if e["v5"]}
        self.assertEqual(set(batches), {1, 11, 12, 21, 31})
        self.assertEqual(sum(b["total"] for b in batches.values()), 120)
        self.assertEqual(batches[1], dict(arm="wide", total=40, exact=37, denied=0, inconclusive=1))
        self.assertEqual(batches[31], dict(arm="minimum", total=40, exact=40, denied=0, inconclusive=0))
        for trial, count in [(11, 12), (12, 16), (21, 12)]:
            self.assertEqual(batches[trial], dict(arm="control", total=count, exact=0,
                                                  denied=count, inconclusive=0))


if __name__ == "__main__":
    unittest.main()
