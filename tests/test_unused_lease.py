"""Real process exits with a local file-backed policy and an in-memory gate."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from lab import history_lease as lease
from lab.scope_gate import Grant
from test_history_lease import FileBox, SESSION, UID, answer


@unittest.skipUnless(hasattr(os, "pidfd_open"), "Linux process descriptors required")
class UnusedLeaseTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = root / "lease"
        self.box = FileBox(root)
        self.base = self.box.effective()
        self.process = self.enterContext(subprocess.Popen(
            [sys.executable, "-I", "-c", "import sys; sys.stdin.read(1)"], stdin=subprocess.PIPE))
        self.addCleanup(self.process.kill)
        self.fd = os.pidfd_open(self.process.pid)
        self.addCleanup(os.close, self.fd)
        self.gate = Grant()

    def control(self, operation, **fields):
        if operation == "arm":
            return self.gate.arm(**fields)
        if operation == "close-unused":
            return self.gate.close(only_unused=True)
        if operation == "spent":
            return self.gate.consumed()
        self.assertEqual(operation, "close")
        return self.gate.close()

    def grant(self, *, ttl=10, single=True, relay=None):
        binding = lease.AgentBinding(self.fd, relay or self.control)
        return lease.temporary(self.box, self.base, UID, SESSION, self.out, ttl=ttl,
                               responder=answer, single=single, binding=binding)

    def finish(self):
        # Explicit data, not EOF. The watchdog inherits a duplicate stdin writer.
        self.process.stdin.write(b"x")
        self.process.stdin.flush()
        self.assertEqual(self.process.wait(timeout=3), 0)

    def check_rollback(self, reason):
        deadline = time.monotonic() + 4
        path = self.out / "revocation.json"
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(.01)
        receipt = json.loads(path.read_text())
        gate = json.loads((self.out / "gate.json").read_text())
        window = json.loads((self.out / "window.json").read_text())
        clock = receipt["monotonic"]
        self.assertEqual(receipt["reason"], reason)
        self.assertEqual(gate["uid"], UID)
        self.assertEqual(gate["events"], [])
        self.assertIs(gate["spent"], False)
        self.assertEqual(gate["until"], window["until"])
        self.assertEqual(window["until"], clock["started"] + receipt["ttl"])
        self.assertLessEqual(clock["granted"], gate["started"])
        self.assertLessEqual(clock["revoking"], gate["closed"])
        self.assertLessEqual(gate["closed"], clock["revoked"])
        self.assertEqual(gate["closed"] >= gate["until"], reason == "expired")
        self.assertEqual(self.box.effective()["hash"], self.base["hash"])

    def test_agent_exit_revokes_without_waiting_for_host_or_expiry(self):
        with self.assertRaises(lease.AgentExited), self.grant():
            self.finish()
            self.check_rollback("agent-exit")

    def test_expiry_revokes_while_agent_and_host_are_present(self):
        with self.assertRaises(lease.Expired), self.grant(ttl=1):
            self.check_rollback("expired")
            self.assertIsNone(self.process.poll())

    def test_agent_exit_does_not_mask_failed_probe(self):
        with self.assertRaisesRegex(ValueError, "bad probe"), self.grant():
            self.finish()
            self.check_rollback("agent-exit")
            raise ValueError("bad probe")

    def test_relay_failure_still_restores_native_policy_and_fails(self):
        def broken(op, **fields):
            if op == "close":
                raise OSError("relay lost")
            return self.control(op, **fields)

        with self.assertRaisesRegex(RuntimeError, "Watchdog failed"), self.grant(relay=broken):
            self.assertNotEqual(self.box.effective()["hash"], self.base["hash"])
        self.assertEqual(self.box.effective()["hash"], self.base["hash"])
        self.assertFalse((self.out / "revocation.json").exists())

    def test_exited_agent_cannot_arm(self):
        self.finish()
        with self.assertRaises(RuntimeError), self.grant():
            self.fail("Agent exited before activation")
        self.assertEqual(self.box.effective()["hash"], self.base["hash"])
        self.assertFalse((self.out / "window.json").exists())

    def test_process_binding_requires_single_use(self):
        with self.assertRaisesRegex(RuntimeError, "single-use"), self.grant(single=False):
            self.fail("Unsafe tool-wide grant")
        self.assertFalse(self.out.exists())

    def live(self, *, relay=None, ttl=10):
        self.binding = lease.TurnBinding(relay or self.control)
        self.addCleanup(self.binding.close)
        return lease.temporary(self.box, self.base, UID, SESSION, self.out, ttl=ttl,
                               responder=answer, single=True, binding=self.binding)

    def test_live_disconnect_before_agent_binding_records_unused_revocation(self):
        with self.assertRaisesRegex(RuntimeError, "Unexpected revocation reason"), self.live():
            self.binding.host.close()
            self.check_rollback("owner-lost")
        self.assertNotIn("agent_bound", json.loads((self.out / "revocation.json").read_text()))

    def test_live_agent_death_revokes_while_host_is_still_busy(self):
        with self.assertRaises(lease.AgentExited), self.live():
            self.binding.attach(self.fd)
            with self.assertRaisesRegex(RuntimeError, "replace"):
                self.binding.attach(self.fd)
            self.process.kill()
            self.process.wait(timeout=3)
            self.check_rollback("agent-exit")
        receipt = json.loads((self.out / "revocation.json").read_text())
        self.assertLessEqual(receipt["agent_bound"], receipt["agent_exit"])

    def test_live_idle_agent_expires(self):
        with self.assertRaises(lease.Expired), self.live(ttl=1):
            self.binding.attach(self.fd)
            self.check_rollback("expired")
            self.assertIsNone(self.process.poll())

    def test_unrelated_control_turns_cannot_end_the_lease(self):
        with self.assertRaises(lease.AgentExited), self.live():
            subprocess.run([sys.executable, "-I", "-c", "pass"], check=True)
            self.binding.attach(self.fd)
            self.finish()
            self.check_rollback("agent-exit")

    def test_live_spent_exit_keeps_the_retry_blocked(self):
        marker = self.out / "spent"

        def consume(op, **fields):
            if op == "close-unused":
                self.assertEqual(self.gate.take({"uid": UID}), "allow")
                self.assertEqual(self.control(op), {"spent": True})
                self.assertEqual(self.gate.take({"uid": UID}), "spent")
                marker.touch()
                return {"spent": True}
            return self.control(op, **fields)

        with self.live(relay=consume):
            self.binding.attach(self.fd)
            self.finish()
            until = time.monotonic() + 3
            while not marker.exists() and time.monotonic() < until:
                time.sleep(.01)
            self.assertTrue(marker.exists())
            self.assertFalse((self.out / "gate.json").exists())
        gate = json.loads((self.out / "gate.json").read_text())
        self.assertIs(gate["spent"], True)
        self.assertEqual([e["result"] for e in gate["events"]], ["allow", "spent"])
        self.assertEqual(json.loads((self.out / "revocation.json").read_text())["reason"], "completed")
