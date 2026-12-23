"""Exercise scoped teardown against a simulated Docker inventory only."""
import json
import subprocess
import unittest
from unittest.mock import patch

from lab import scope_docker


NET = "ct-scope-1234567890ab"
OWNER = "ct-grant.Abcd1234"
NAME = "oc-test123"
UID = "01234567-89ab-4cde-8012-3456789abcde"
MAIN = f"openshell-default--{NAME}-{UID}"
SIDE = MAIN + "-supervisor"
VOLUMES = ["openshell-" + kind + "-" + str(index) * 32
           for index, kind in enumerate(("channel", "control", "supervisor"))]
LABELS = {"openshell.ai/isolation-backend": "openshell-sandbox", "openshell.ai/managed-by": "openshell",
          "openshell.ai/sandbox-id": UID, "openshell.ai/sandbox-namespace": "default"}


class ScopeDockerTests(unittest.TestCase):
    def setUp(self):
        self.resources = scope_docker.ScopeDocker(NET, OWNER)
        self.sandbox = dict(name=NAME, id=UID, phase="Ready")
        self.net = dict(Name=NET, Id="f" * 64, Internal=True, Labels={"clawtrim.scope": OWNER})
        self.rows = {MAIN: ("a" * 64, ""), SIDE: ("b" * 64, ""), "unrelated": ("9" * 64, "other")}
        self.rows.update({f"{NET}-{part}": (str(i) * 64, OWNER)
                          for i, part in enumerate(("grafana", "mcp", "gate"), 1)})
        self.actions = []
        self.volumes = {}
        self.keep_volumes = False
        self.stuck = self.lost = False
        self.delay = 0
        self.run = self.enterContext(patch.object(scope_docker.subprocess, "run", side_effect=self.command))
        self.sleep = self.enterContext(patch.object(scope_docker.time, "sleep"))

    def command(self, args, **kwargs):
        self.assertTrue(kwargs["check"])
        self.assertGreater(kwargs["timeout"], 0)
        self.assertTrue(kwargs["capture_output"])
        op = args[:3]
        output = ""
        if op == ("docker", "container", "ls"):
            self.assertIn("--all", args)
            self.assertIn("--no-trunc", args)
            if self.delay and "delete" in self.actions:
                self.delay -= 1
                if not self.delay:
                    del self.rows[MAIN], self.rows[SIDE]
            output = "".join(f"{cid} {name} {json.dumps(tag)}\n" for name, (cid, tag) in self.rows.items())
        elif op == ("openshell", "sandbox", "get"):
            self.assertEqual(args[3:], (NAME, "-o", "json"))
            if self.lost:
                raise subprocess.TimeoutExpired(args, kwargs["timeout"])
            output = json.dumps(self.sandbox)
        elif op == ("openshell", "sandbox", "delete"):
            self.assertEqual(args[3:], (NAME,))
            self.actions.append("delete")
        elif op == ("docker", "container", "rm"):
            self.assertEqual(args[3], "--force")
            self.actions.extend(args[4:])
            if not self.stuck:
                self.rows = {key: row for key, row in self.rows.items() if row[0] not in args[4:]}
        elif op == ("docker", "volume", "ls"):
            self.assertEqual(args[3:], ("--filter", "label=openshell.ai/sandbox-id=" + UID,
                                        "--format", "{{.Name}}"))
            self.assertNotIn(MAIN, self.rows)
            self.assertNotIn(SIDE, self.rows)
            output = "\n".join(self.volumes)
        elif op == ("docker", "volume", "inspect"):
            self.assertEqual(args[3:], tuple(self.volumes))
            output = json.dumps(list(self.volumes.values()))
        elif op == ("docker", "volume", "rm"):
            self.assertEqual(args[3:], tuple(self.volumes))
            self.actions.extend(args[3:])
            if not self.keep_volumes:
                self.volumes.clear()
        elif op == ("docker", "network", "ls"):
            self.assertIn("--no-trunc", args)
            if self.net:
                output = f"{'f' * 64} {NET}\n"
        elif op == ("docker", "network", "inspect"):
            self.assertEqual(args[3:], ("f" * 64,))
            output = json.dumps([self.net])
        elif op == ("docker", "network", "rm"):
            self.assertEqual(args[3:], ("f" * 64,))
            self.actions.append(args[3])
            self.net = None
        else:
            self.fail(f"Unexpected command {args}")
        return subprocess.CompletedProcess(args, 0, stdout=output)

    def test_async_gateway_delete_then_idempotent_cleanup(self):
        self.resources.bind(NAME)
        self.delay = 3
        self.assertFalse(self.resources.cleanup())
        self.sleep.assert_called()
        self.assertFalse(self.resources.cleanup())
        self.assertEqual(self.actions, ["delete", *[i * 64 for i in "123f"]])
        self.assertEqual(list(self.rows), ["unrelated"])

    def test_gateway_timeout_removes_both_pinned_containers_by_id(self):
        self.resources.bind(NAME)
        self.lost = True
        self.volumes = {name: dict(Name=name, Labels=LABELS) for name in VOLUMES}
        self.assertTrue(self.resources.cleanup())
        self.assertEqual(self.actions, [*[i * 64 for i in "ab123"], *VOLUMES, "f" * 64])
        self.assertFalse(self.resources.cleanup())

    def test_one_residual_volume_after_gateway_removal(self):
        self.resources.bind(NAME)
        self.delay = 1
        name = VOLUMES[0]
        self.volumes[name] = dict(Name=name, Labels=LABELS)
        self.assertTrue(self.resources.cleanup())
        self.assertIn(name, self.actions)

    def test_reject_entire_volume_batch_before_any_removal(self):
        self.resources.bind(NAME)
        self.delay = 1
        good, bad = VOLUMES[:2]
        self.volumes[good] = dict(Name=good, Labels=LABELS)
        for change in (dict(Name=good), dict(Labels=LABELS | {"openshell.ai/sandbox-id": "other"}),
                       dict(Labels=LABELS | {"extra": "value"}), dict(Labels={})):
            self.volumes[bad] = dict(Name=bad, Labels=LABELS) | change
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "volumes"):
                self.resources.cleanup()
            self.assertTrue(set(VOLUMES).isdisjoint(self.actions))
        self.volumes[bad.upper()] = self.volumes.pop(bad)
        with self.assertRaisesRegex(RuntimeError, "volume name"):
            self.resources.cleanup()
        self.assertTrue(set(VOLUMES).isdisjoint(self.actions))

    def test_volume_deletion_verified_against_fresh_inventory(self):
        self.resources.bind(NAME)
        self.keep_volumes = True
        self.volumes[VOLUMES[0]] = dict(Name=VOLUMES[0], Labels=LABELS)
        with self.assertRaisesRegex(RuntimeError, "volumes still exist"):
            self.resources.cleanup()

    def test_gateway_finishes_volume_cleanup_while_removal_is_in_flight(self):
        def race(args, **kwargs):
            if args[:3] == ("docker", "volume", "rm"):
                self.volumes.clear()
                raise subprocess.CalledProcessError(1, args)
            return self.command(args, **kwargs)

        self.resources.bind(NAME)
        self.delay = 1
        self.volumes[VOLUMES[0]] = dict(Name=VOLUMES[0], Labels=LABELS)
        self.run.side_effect = race
        self.assertFalse(self.resources.cleanup())

    def test_accepted_delete_with_survivors_uses_fallback(self):
        self.resources.bind(NAME)
        self.assertTrue(self.resources.cleanup())
        self.assertEqual(self.actions, ["delete", *[i * 64 for i in "ab123f"]])

    def test_changed_gateway_identity_never_issues_delete_by_name(self):
        self.resources.bind(NAME)
        self.sandbox["id"] = "b" + UID[1:]
        self.assertTrue(self.resources.cleanup())
        self.assertNotIn("delete", self.actions)

    def test_container_name_reuse_and_renames_block_deletion(self):
        self.resources.bind(NAME)
        self.rows["renamed"] = self.rows[MAIN]
        self.rows[MAIN] = ("c" * 64, "")
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            self.resources.cleanup()
        self.assertNotIn("delete", self.actions)
        self.assertNotIn("a" * 64, self.actions)
        self.assertNotIn("c" * 64, self.actions)

    def test_unbound_setup_failure_removes_only_labelled_services(self):
        del self.rows[NET + "-gate"]
        self.assertFalse(self.resources.cleanup())
        self.assertEqual(self.actions, [i * 64 for i in "12f"])
        self.assertEqual(set(self.rows), {MAIN, SIDE, "unrelated"})

    def test_wrong_label_or_unexpected_name_preserved(self):
        self.rows[NET + "-gate"] = ("3" * 64, "wrong")
        self.rows[NET + "-other"] = ("4" * 64, OWNER)
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            self.resources.cleanup()
        self.assertEqual(self.actions, [i * 64 for i in "12"])

    def test_network_requires_exact_name_full_id_internal_and_label(self):
        original = self.net
        for change in (dict(Name=NET + "x"), dict(Id="e" * 64), dict(Internal=False), dict(Labels=None)):
            self.net = original | change
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "network"):
                self.resources.cleanup()
            self.assertNotIn("f" * 64, self.actions)

    def test_successful_command_is_not_proof_of_removal(self):
        self.stuck = True
        with self.assertRaisesRegex(RuntimeError, "remains"):
            self.resources.cleanup()
        self.assertNotIn("f" * 64, self.actions)

    def test_incomplete_binding_blocks_task(self):
        for change in (dict(name="oc-other"), dict(id="bad")):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.sandbox = dict(name=NAME, id=UID, phase="Ready") | change
                self.resources.bind(NAME)
        self.sandbox["id"] = UID
        del self.rows[SIDE]
        with self.assertRaisesRegex(RuntimeError, "supervisor"):
            self.resources.bind(NAME)
        self.assertEqual(self.actions, [])
        self.assertTrue(self.resources.cleanup())
        self.assertEqual(self.actions, ["delete", *[i * 64 for i in "a123f"]])

    def test_failed_bootstrap_retains_exact_identity_for_cleanup(self):
        self.sandbox["phase"] = "Failed"
        with self.assertRaisesRegex(RuntimeError, "not ready"):
            self.resources.bind(NAME)
        self.delay = 1
        self.assertFalse(self.resources.cleanup())
        self.assertIn("delete", self.actions)

    def test_bad_inventory_fails_closed(self):
        self.rows[MAIN] = ("a" * 12, "")
        with self.assertRaisesRegex(RuntimeError, "inventory"):
            self.resources.cleanup()
        self.run.side_effect = subprocess.CalledProcessError(1, ["docker"])
        with self.assertRaisesRegex(RuntimeError, "failed"):
            self.resources.cleanup()
        self.assertEqual(self.actions, [])
