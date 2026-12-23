"""Exercise the offline examples advertised by the OpenClaw workspace skill."""
import re
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "clawtrim" / "SKILL.md"
FULL = "evidence/20261219T043735Z-agent-105f51/baseline.yaml"
MINIMUM = "evidence/20261219T044501Z-demo-5400f7/verified-policy.yaml"
DEMO = Path("demo")
EXAMPLES = {
    ("lab.export_single", "--check"): (
        f"Verified {DEMO / 'single.html'}", "PASS operator-exit", "PASS operator-expired",
    ),
    ("lab.agent_request", "--check"): (
        "VERIFIED 96c0ee8e operator approved, one use, one Grafana history GET",
        "HTTP 403 403 200 403 403", "The agent's explanation remains unverified.",
    ),
    ("lab.export_history", "--check"): (f"Verified {DEMO / 'history.html'}", "PASS declined"),
    ("lab.export_replay", "--check"): (f"Verified {DEMO / 'replay.html'}",),
    ("lab.export_policy_review", "--check"): (f"Verified {DEMO / 'policy-review.html'}",),
    ("lab.verify_demo",): ("VERIFIED 120 exported sessions", "Expected HTTP 403 controls 40 of 40"),
    ("lab.policy_review", "--baseline", FULL, "--candidate", MINIMUM): (
        "ClawTrim · APPROVE", "Grafana task **PASS** · trial **#31** · 6 → 3 read grants",
    ),
}


class ClawTrimSkillTests(unittest.TestCase):
    def test_skill_lists_only_reviewed_examples(self):
        skill = SKILL.read_text(encoding="utf-8")
        self.assertRegex(skill, r"^---\nname: clawtrim\ndescription: [^\n]+\n---\n")
        blocks = re.findall(r"^```[^\n]*\n(.*?)^```$", skill, re.MULTILINE | re.DOTALL)
        self.assertCountEqual(
            [line for block in blocks for line in block.splitlines() if line],
            ["python3 -B -m " + " ".join(args) for args in EXAMPLES],
        )

    def run_example(self, args, expected_code, expected_output):
        # Only execute fixed argument vectors from this test, never Markdown or a shell.
        result = subprocess.run(
            [sys.executable, "-B", "-m", *args], cwd=ROOT,
            capture_output=True, encoding="utf-8", timeout=60,
        )
        self.assertEqual(result.returncode, expected_code, result.stdout + result.stderr)
        for message in expected_output:
            self.assertIn(message, result.stdout)

    def test_offline_examples(self):
        for args, expected in EXAMPLES.items():
            with self.subTest(module=args[0]):
                self.run_example(args, 0, expected)

    def test_reversing_the_example_requires_review_despite_task_success(self):
        self.run_example(
            ("lab.policy_review", "--baseline", MINIMUM, "--candidate", FULL),
            3, ("ClawTrim · REVIEW", "Grafana task **PASS** · trial **#1** · 3 → 6 read grants"),
        )
