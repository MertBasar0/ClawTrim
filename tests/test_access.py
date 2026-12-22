"""Recheck the real four-stage access comparison and reject mismatched evidence."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from lab import access
from lab.audit import audit
from lab.export_replay import DEMO, ROOT, SEARCH
from lab.recording import recording


class CounterTests(unittest.TestCase):
    def test_select_only_the_three_relevant_get_series(self):
        samples = [
            access.API + '{group="dashboard.grafana.app",resource="dashboards",scope="resource",'
            'subresource="",verb="GET",version="v2"} 2',
            access.HTTP + '{method="GET",handler="/api/search/",status_code="200"} 3',
            access.HTTP + '{handler="/api/dashboards/uid/:uid/versions",method="GET",status_code="200"} 7',
        ]
        self.assertEqual(access.parse_metrics(samples + [
            samples[0].replace("v2", "v1"), samples[1].replace("GET", "POST"),
            samples[2].replace("versions", "annotations"), "# HELP other", "other 90",
        ]), dict(zip(access.TOOLS, [2, 7, 3])))
        for extra in [samples[0], samples[2].replace("200", "500"),
                      samples[1].replace(" 3", " 1.5"), samples[1].replace(" 3", " -1")]:
            with self.subTest(extra=extra), self.assertRaises(RuntimeError):
                access.parse_metrics([samples[0], extra])


class AccessTests(unittest.TestCase):
    bundle = ROOT / "evidence" / SEARCH

    def read(self, name):
        return json.loads((self.bundle / name).read_bytes())

    def test_audited_recording_keeps_probes_out_of_agent_and_search_counts(self):
        result = audit(self.bundle)
        self.assertEqual(result["agent_sessions"], 5)
        events = recording(ROOT / "evidence", demo_name=DEMO)
        self.assertEqual(events, sorted(events, key=lambda e: e["ts"]))
        self.assertEqual(sum(e["type"] == "trial" for e in events), 71)
        self.assertEqual(sum(e["type"] == "mcp" for e in events), 25)
        tasks = [e for e in events if e["type"] == "task"]
        self.assertEqual([e["reported"] for e in tasks], [3, 3, 3, 3, 2, 3])
        self.assertEqual(len({e["session"] for e in tasks}), 6)
        probes = [e for e in events if e["type"] == "access"]
        self.assertEqual([e["stage"] for e in probes], ["baseline", "minimum", "restored", "retrimmed"])
        for event, verified, status, delta in zip(probes, result["access"], [200, 403, 200, 403],
                                                  [1, 0, 1, 0], strict=True):
            self.assertEqual(event["reads"], verified["reads"])
            self.assertEqual([r["tool"] for r in event["reads"]], list(access.TOOLS))
            self.assertEqual([(r["http_status"], r["hits"]) for r in event["reads"]], [(status, delta)] * 3)

    def test_probe_requires_correct_target_data_denial_and_counters(self):
        manifest = self.read("manifest.json")
        before = self.read("A-before.json")
        for stage in access.STAGES:
            record = self.read(stage + "-access.json")
            policy = self.read(stage + "-A-verification.json")["effective"]
            mutations = [
                lambda r: r["reads"].pop(),
                lambda r: r["reads"][0]["arguments"].update(uid="other"),
                lambda r: r["reads"][1].update(http_status=500),
                lambda r: r["reads"][2].update(decision="unknown"),
                lambda r: r["after"].pop("search_folders"),
                lambda r: r["after"].update(list_dashboard_versions=999),
                lambda r: r["supervisor"].pop(),
                lambda r: r["sandbox"].update(restart_count=999),
                lambda r: r.update(state_hash="wrong"),
            ]
            if stage in access.WIDE:
                mutations.extend([
                    lambda r: r["reads"][0]["result"].update(uid="other"),
                    lambda r: r["reads"][1].update(result=[]),
                    lambda r: r["reads"][2]["result"].update(total=0),
                ])
            else:
                mutations.extend([
                    lambda r: r["reads"][0]["error"].update(layer="unknown"),
                    lambda r: r["reads"][1]["error"].update(detail="MCP request blocked by a deny rule"),
                    lambda r: r["reads"][2].update(result=[]),
                ])
            for mutate in mutations:
                with self.subTest(stage=stage, line=mutate.__code__.co_firstlineno):
                    bad = deepcopy(record)
                    mutate(bad)
                    with self.assertRaises(RuntimeError):
                        access.verify(bad, stage, policy, before["task"], before["state"], manifest)

    def test_audit_rechecks_raw_reads_after_checksums_are_rebuilt(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())) / SEARCH
        shutil.copytree(self.bundle, root)

        def reuse_denial(record):
            record["supervisor"][1] = self.read("minimum-access.json")["supervisor"][1]

        for name, mutation, reason in [
            ("minimum-access.json", lambda r: r["after"].update(search_folders=999), "counter delta"),
            ("summary.json", lambda r: r["access"].pop(), "Access summary"),
            ("restored-guard.json", lambda r: r["probe"].update(http_status=401), "write denial"),
            ("retrimmed-access.json", reuse_denial, "outside agent stage"),
            ("restored-access.json", None, "Incomplete access comparison"),
        ]:
            with self.subTest(name=name):
                path = root / name
                if mutation:
                    item = self.read(name)
                    mutation(item)
                    path.write_text(json.dumps(item))
                else:
                    path.unlink()
                (root / "SHA256SUMS").write_text("".join(
                    f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                    for p in sorted(root.iterdir(), key=lambda p: p.name) if p.name != "SHA256SUMS"
                ), encoding="utf-8", newline="\n")
                with self.assertRaisesRegex(RuntimeError, reason):
                    audit(root)
                shutil.copyfile(self.bundle / name, path)
