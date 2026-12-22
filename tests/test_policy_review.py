"""Offline policy checks against the recorded Grafana search, with disposable inputs."""
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from itertools import combinations, product
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lab import policy_review as policy
from lab.enforcement import CANDIDATES, render
from tests.fs_support import make_symlink


PANELS = "get_dashboard_panel_queries"
INVENTORY = "list_datasources"
SEARCH = "search_dashboards"
VERSIONS = "list_dashboard_versions"
MINIMUM = (PANELS, INVENTORY, SEARCH)
SWAP = (PANELS, VERSIONS, SEARCH)
EXTRA = (PANELS, VERSIONS, INVENTORY, SEARCH)
SUBSETS = [grants for n in range(7) for grants in combinations(CANDIDATES, n)]


def document(grants):
    return render("172.19.0.3", grants).encode("ascii")


class PolicyReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = policy.Catalog()

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_every_baseline_and_candidate(self):
        required = set(MINIMUM)
        self.assertEqual(len(SUBSETS), 64)
        self.assertEqual(self.catalog.minimum, MINIMUM)
        self.assertEqual(policy.REFERENCE.read_bytes(), document(MINIMUM))
        totals, against_minimum = Counter(), Counter()
        for baseline, candidate in product(SUBSETS, repeat=2):
            with self.subTest(baseline=baseline, candidate=candidate):
                old, new = set(baseline), set(candidate)
                report = self.catalog.review(baseline, candidate)
                if required - new:
                    expected = "BLOCK"
                elif new != required or new - old:
                    expected = "REVIEW"
                else:
                    expected = "APPROVE"
                self.assertEqual(report["verdict"], expected)
                self.assertEqual(report["task"], "FAIL" if required - new else "PASS")
                self.assertEqual(report["missing"], sorted(required - new))
                self.assertEqual(report["excess"], sorted(new - required))
                self.assertEqual(report["added"], sorted(new - old))
                self.assertEqual(report["removed"], sorted(old - new))
                self.assertEqual(report["minimum"], list(MINIMUM))
                self.assertEqual(report["minimum_trial"], 31)
                self.assertEqual(report["write_denied"], "create_folder")
                totals[expected] += 1
                if baseline == MINIMUM:
                    against_minimum[expected] += 1
        self.assertEqual(totals, {"APPROVE": 8, "REVIEW": 504, "BLOCK": 3584})
        self.assertEqual(against_minimum, {"APPROVE": 1, "REVIEW": 7, "BLOCK": 56})

    def test_trials_match_recorded_client_and_effective_policy(self):
        source = policy.EVIDENCE / policy.SEARCH / "search.json"
        trials = json.loads(source.read_bytes())["trials"][:64]
        for row in trials:
            grants = tuple(row["grants"])
            data = row["evidence"]
            result = self.catalog.review(MINIMUM, grants)
            self.assertEqual(result["trial"], row["trial"])
            self.assertEqual(result["source"], policy.SEARCH)
            self.assertEqual(result["policy_hash"], data["policy_hash"])
            self.assertEqual(result["blocked"], data["client"].get("blocked"))
            self.assertEqual(result["findings"], 3 if row["status"] == "PASS" else None)
            self.assertEqual(result["calls"], [
                {"tool": call["tool"], "decision": call["decision"]} for call in data["client"]["calls"]
            ])

    def test_restoring_a_missing_read_requires_review_even_when_the_policy_shrinks(self):
        old = tuple(tool for tool in CANDIDATES if tool != INVENTORY)
        report = self.catalog.review(old, MINIMUM)
        self.assertEqual(report["verdict"], "REVIEW")
        self.assertEqual(report["added"], [INVENTORY])
        self.assertEqual(len(report["removed"]), 3)
        self.assertEqual(report["excess"], [])
        self.assertEqual(self.catalog.review(CANDIDATES, MINIMUM)["verdict"], "APPROVE")

    def test_all_documents_accept_rule_order_crlf_and_optional_last_newline(self):
        for grants in SUBSETS:
            raw = document(grants)
            lines = raw.splitlines()
            prefix = policy.ALLOW.encode()
            reads = [line for line in lines if line.startswith(prefix)]
            reordered = b"\n".join(reads.pop() if line.startswith(prefix) else line for line in lines)
            for value in (raw, reordered, reordered.replace(b"\n", b"\r\n") + b"\r\n"):
                self.assertEqual(self.catalog.identify(value), grants)

    def test_unknown_ambiguous_or_out_of_scope_documents_are_invalid(self):
        raw = document(MINIMUM)
        first = next(line for line in raw.splitlines() if line.startswith(policy.ALLOW.encode()))
        deny = b"          - {method: tools/call, tool: create_folder}\n"
        changes = (
            (first, first + b"\n" + first), (first, first + b" # comment"),
            (b"list_datasources", b"*"), (b"list_datasources", b"unknown"),
            (b"list_datasources", b"create_folder"), (b"list_datasources", b"list_datasources, tool: *"),
            (deny, b""), (b"deny_rules:", b"allow_rules:"), (b"enforce\n", b"observe\n"),
            (b"172.19.0.3", b"127.0.0.1"), (b"8000", b"8001"), (b"/mcp", b"/"),
            (b"protocol: mcp", b"protocol: http"), (b"tools/list", b"tools/call"),
            (b"/usr/local/bin/python3.12", b"/bin/sh"), (b"/sandbox", b"/"),
            (b"version: 1", b"version: 1\nversion: 2"), (b"grafana:", b"grafana: &alias"),
        )
        invalid = [b"", b"\xef\xbb\xbf" + raw, raw + b"\x00", raw + b"\n", raw + b"---\n" + raw,
                   raw.replace(b"grafana", "grafanä".encode()), b"x" * (policy.MAX_BYTES + 1)]
        for original, replacement in changes:
            self.assertIn(original, raw)
            invalid.append(raw.replace(original, replacement))
        for i, candidate in enumerate(invalid):
            with self.subTest(i=i), self.assertRaises(policy.InvalidPolicy):
                self.catalog.identify(candidate)

    def test_evidence_failure_is_closed(self):
        manifest = self.root / policy.SEARCH / "SHA256SUMS"
        manifest.parent.mkdir()
        manifest.write_text("changed")
        with self.assertRaises(RuntimeError):
            policy.Catalog(self.root)
        with patch.object(policy, "recording", return_value=[]):
            result = policy.evaluate(policy.REFERENCE, policy.REFERENCE)
        self.assertEqual(result["verdict"], "INVALID")
        self.assertNotIn("trial", result)

    def run_cli(self, *args):
        out, err = StringIO(), StringIO()
        with patch.object(policy, "Catalog", return_value=self.catalog), \
                redirect_stdout(out), redirect_stderr(err):
            code = policy.main(list(map(str, args)))
        return code, out.getvalue(), err.getvalue()

    def test_cli_json_markdown_and_exit_codes(self):
        proposed = self.root / "input.yaml"
        for grants, trial, verdict, code in ((SWAP, 29, "BLOCK", 1), (MINIMUM, 31, "APPROVE", 0),
                                            (EXTRA, 50, "REVIEW", 3), (None, None, "INVALID", 2)):
            proposed.write_bytes(document(grants) if grants else b"::warning::untrusted-input\n")
            data = self.root / (verdict + ".json")
            summary = self.root / (verdict + ".md")
            actual, out, err = self.run_cli("--candidate", proposed, "--json", data, "--markdown", summary)
            self.assertEqual((actual, err), (code, ""))
            self.assertEqual(summary.read_text(encoding="utf-8"), out)
            self.assertIn(verdict, out)
            self.assertNotIn("untrusted-input", out + data.read_text(encoding="utf-8"))
            report = json.loads(data.read_bytes())
            self.assertEqual(report["verdict"], verdict)
            if grants:
                self.assertEqual(report["trial"], trial)
                self.assertEqual(report["baseline_trial"], 31)
                self.assertEqual(report["candidate"], list(grants))
                self.assertIn(f"#{trial}", out)
                self.assertIn(report["policy_hash"], out)
                self.assertIn("create_folder", out)
                if grants == SWAP:
                    self.assertEqual(report["blocked"], INVENTORY)
                    self.assertIn("`list_datasources` **deny**", out)
            else:
                self.assertIn("Candidate", report["reason"])
                self.assertNotIn("trial", report)

    def assert_rejected_on_both_sides(self, path):
        for baseline, candidate in ((path, policy.REFERENCE), (policy.REFERENCE, path)):
            code, out, err = self.run_cli("--baseline", baseline, "--candidate", candidate)
            self.assertEqual((code, err), (2, ""))
            self.assertIn("Baseline" if path == baseline else "Candidate", out)
            self.assertNotIn("private-content", out)

    def test_cli_rejects_unsafe_files_on_both_sides(self):
        malformed = self.root / "malformed.yaml"
        malformed.write_bytes(b"private-content" * policy.MAX_BYTES)
        for path in (malformed, self.root, self.root / "missing"):
            self.assert_rejected_on_both_sides(path)

    def test_cli_rejects_symlinks_on_both_sides(self):
        link = self.root / "link.yaml"
        make_symlink(link, policy.REFERENCE)
        self.assert_rejected_on_both_sides(link)

    def test_output_collision_cannot_emit_a_misleading_approval(self):
        path = self.root / "same-output"
        code, out, err = self.run_cli("--candidate", policy.REFERENCE, "--json", path, "--markdown", path)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("INVALID", err)
        self.assertFalse(path.exists() and path.read_bytes())

    def assert_report_rejected(self, path):
        candidate = self.root / "candidate.yaml"
        candidate.write_bytes(document(MINIMUM))
        for option in ("--json", "--markdown"):
            code, out, err = self.run_cli("--candidate", candidate, option, path)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("INVALID", err)
            self.assertEqual(candidate.read_bytes(), document(MINIMUM))

    def test_reports_never_overwrite_existing_files(self):
        self.assert_report_rejected(self.root / "candidate.yaml")

    def test_both_output_entries_are_checked_before_either_is_created(self):
        first = self.root / "report.json"
        second = self.root / "report.md"
        second.write_bytes(b"keep")
        code, out, err = self.run_cli("--json", first, "--markdown", second)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("INVALID", err)
        self.assertFalse(first.exists())
        self.assertEqual(second.read_bytes(), b"keep")

    def test_reports_never_follow_symlinks(self):
        target = self.root / "new"
        link = self.root / "dangling"
        make_symlink(link, target)
        self.assert_report_rejected(link)
        first = self.root / "report.json"
        code, out, err = self.run_cli("--json", first, "--markdown", link)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("INVALID", err)
        self.assertFalse(first.exists())
        self.assertTrue(link.is_symlink())
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
