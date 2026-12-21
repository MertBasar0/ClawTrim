"""Run the workflow's actual Bash step against local Git objects, without a network."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from textwrap import dedent
import unittest

from lab.export_replay import DEMO, ROOT, SEARCH


FLOW = (ROOT / ".github/workflows/policy-review.yml").read_text(encoding="utf-8")
SCRIPT = dedent(FLOW.split("        run: |\n", 1)[1])
POLICY = "policies/grafana.yaml"
MINIMUM = (ROOT / "evidence" / DEMO / "verified-policy.yaml").read_bytes()
INVENTORY = b"          - allow: {method: tools/call, tool: list_datasources}\n"
MISSING = MINIMUM.replace(INVENTORY, b"")
EXTRA = MINIMUM.replace(INVENTORY, INVENTORY.replace(b"list_datasources", b"list_dashboard_versions") + INVENTORY)
# A fetch may start detached maintenance on newer Git versions. These repositories
# live only for the test and must have no background writers during cleanup.
ENV = dict(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
           GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0",
           PATH=os.environ["PATH"], GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
           GIT_ALLOW_PROTOCOL="file", GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_NAME="Fixture",
           GIT_AUTHOR_EMAIL="test@example.com", GIT_COMMITTER_NAME="Fixture",
           GIT_COMMITTER_EMAIL="test@example.com")


def git(repo, *args, data=None):
    return subprocess.check_output(["git", *args], cwd=repo, env=ENV, input=data).decode().strip()


@unittest.skipUnless(Path("/usr/bin/python3").is_file() and all(
    shutil.which(name) for name in ("git", "bash", "sha256sum")),
    "Requires the Linux runner tools (WSL is supported)")
class PolicyWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workspace = tempfile.TemporaryDirectory()
        cls.addClassCleanup(workspace.cleanup)
        cls.origin = repo = Path(workspace.name)
        git(repo, "init", "-q", "-b", "main")
        for name in (SEARCH, DEMO):
            shutil.copytree(ROOT / "evidence" / name, repo / "evidence" / name)
        git(repo, "add", "evidence")
        cls.legacy = git(repo, "commit-tree", git(repo, "write-tree"), "-m", "Before adoption")
        (repo / "lab").mkdir()
        shutil.copyfile(ROOT / "lab/base.yaml", repo / "lab/base.yaml")
        for src in (ROOT / "lab").glob("*.py"):
            shutil.copyfile(src, repo / "lab" / src.name)
        git(repo, "add", "lab")
        cls.base = cls.commit(git(repo, "write-tree"), {POLICY: MINIMUM}, cls.legacy)
        git(repo, "update-ref", "refs/heads/main", cls.base)

    @classmethod
    def commit(cls, tree, changes, *parents):
        # Only the disposable test repository's index is modified.
        git(cls.origin, "read-tree", tree)
        for path, content in changes.items():
            if content is None:
                git(cls.origin, "update-index", "--force-remove", "--", path)
            else:
                mode, data = content if isinstance(content, tuple) else ("100644", content)
                blob = git(cls.origin, "hash-object", "-w", "--stdin", data=data)
                git(cls.origin, "update-index", "--add", "--cacheinfo", mode, blob, path)
        args = [arg for sha in parents for arg in ("-p", sha)]
        return git(cls.origin, "commit-tree", git(cls.origin, "write-tree"), *args, "-m", "Fixture")

    def exercise(self, changes, expected, *, event="pull_request", base=None, stale=False):
        base = base or self.base
        ref = "refs/heads/main"
        sha = self.commit(base, changes, base) if changes else base
        if event == "pull_request":
            ref = "refs/pull/7/merge"
            sha = self.commit(sha, {}, base, sha)
            git(self.origin, "update-ref", ref, sha)
        with tempfile.TemporaryDirectory() as temp:
            runner = Path(temp)
            git(runner, "init", "-q", "-b", "main")
            git(runner, "remote", "add", "origin", str(self.origin))
            git(runner, "fetch", "--quiet", "--depth=1", "origin", base)
            git(runner, "checkout", "-q", "--detach", "FETCH_HEAD")
            summary = runner / "summary.md"
            env = dict(ENV, GITHUB_SHA=base if stale else sha, GITHUB_EVENT_NAME=event,
                       GITHUB_REF=ref, GITHUB_STEP_SUMMARY=str(summary), RUNNER_TEMP=temp)
            run = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", SCRIPT], cwd=runner,
                                 env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(run.returncode, expected, run.stdout)
            self.assertEqual(git(runner, "rev-parse", "HEAD"), base)
            self.assertFalse((runner / "untrusted").exists())
            self.assertEqual("::error file=policies/grafana.yaml::" in run.stdout, expected != 0)
            text = summary.read_text(encoding="utf-8")
            self.assertIn(base, text)
            self.assertIn(env["GITHUB_SHA"], text)
            reports = list(runner.glob("clawtrim.*/review.json"))
            if not reports:
                self.assertIn("INVALID" if expected else "Bootstrap", text)
                return None
            result = json.loads(reports[0].read_bytes())
            self.assertIn(result["verdict"], text)
            self.assertIn(reports[0].with_suffix(".md").read_text(encoding="utf-8"), text)
            return result

    def test_event_routing_and_checkout(self):
        self.assertIn("  pull_request:\n", FLOW)
        self.assertIn("  push:\n    branches: [main]", FLOW)
        self.assertIn("  workflow_dispatch:", FLOW)
        self.assertIn("permissions:\n  contents: read\n\n", FLOW)
        self.assertIn("ref: ${{ github.event.pull_request.base.sha || github.event.before || "
                      "github.event.repository.default_branch }}", FLOW)
        self.assertIn("persist-credentials: false", FLOW)
        self.assertRegex(FLOW, r"uses: actions/checkout@[0-9a-f]{40}\b")
        self.assertNotIn("${{", SCRIPT)
        self.assertNotIn("pull_request_target", FLOW)

    def test_pr_uses_the_base_reviewer_and_evidence_even_when_candidate_changes_both(self):
        report = self.exercise({
            POLICY: MISSING,
            "lab/policy_review.py": b"open('untrusted', 'w').close()",
            f"evidence/{SEARCH}/search.json": b"{}",
        }, 1)
        self.assertEqual(report["verdict"], "BLOCK")
        self.assertEqual(report["missing"], ["list_datasources"])

    def test_pr_expansion_requests_review_and_never_silently_passes(self):
        report = self.exercise({POLICY: EXTRA}, 3)
        self.assertEqual(report["verdict"], "REVIEW")
        self.assertEqual(report["added"], ["list_dashboard_versions"])

    def test_push_compares_to_before_even_when_proposal_is_the_verified_minimum(self):
        for previous, expected in [(EXTRA, 0), (MISSING, 3)]:
            with self.subTest(expected=expected):
                before = self.commit(self.base, {POLICY: previous}, self.base)
                report = self.exercise({POLICY: MINIMUM}, expected, event="push", base=before)
                self.assertEqual(report["verdict"], "APPROVE" if not expected else "REVIEW")

    def test_manual_review_on_default_branch(self):
        self.assertEqual(self.exercise({}, 0, event="workflow_dispatch")["verdict"], "APPROVE")

    def test_unrecognized_or_weakened_yaml(self):
        result = self.exercise({POLICY: MINIMUM.replace(b"create_folder", b"other")}, 2)
        self.assertEqual(result["verdict"], "INVALID")

    def test_unmanaged_paths_modes_and_sizes_fail_before_the_cli(self):
        for change in [{POLICY: None}, {POLICY: None, "policies/new.yaml": MINIMUM},
                       {"policies/sub/extra.yaml": MINIMUM}, {POLICY: b"x" * 4097},
                       {POLICY: ("120000", b"../target")}, {POLICY: ("100755", MINIMUM)}]:
            with self.subTest(paths=list(change)):
                self.assertIsNone(self.exercise(change, 2))

    def test_first_adoption_only_accepts_the_pinned_policy(self):
        self.assertIsNone(self.exercise({POLICY: MINIMUM}, 0, base=self.legacy))
        self.assertIsNone(self.exercise({POLICY: EXTRA}, 2, base=self.legacy))

    def test_partial_installation_never_reenters_bootstrap(self):
        for path in ("lab/policy_review.py", POLICY):
            with self.subTest(path=path):
                incomplete = self.commit(self.base, {path: None}, self.base)
                self.assertIsNone(self.exercise({POLICY: MINIMUM}, 2, base=incomplete))

    def test_invalid_base_evidence_is_not_repaired_by_the_proposal(self):
        path = f"evidence/{SEARCH}/search.json"
        damaged = self.commit(self.base, {path: b"{}"}, self.base)
        report = self.exercise({path: (ROOT / path).read_bytes()}, 2, base=damaged)
        self.assertEqual(report["verdict"], "INVALID")

    def test_moved_pr_merge_ref(self):
        self.assertIsNone(self.exercise({POLICY: MINIMUM}, 2, stale=True))
