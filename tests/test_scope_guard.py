"""Isolated launch and interruption tests without Docker, a GPU or a real agent."""
from contextlib import closing
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lab import scope_guard as guard


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.db = self.root / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
        self.db.parent.mkdir(parents=True)
        self.folder = self.root / "backup"

    def test_committed_wal_is_copied_without_overwriting_old_evidence(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("CREATE TABLE events (value)")
            conn.execute("INSERT INTO events VALUES (42)")
            conn.commit()
            conn.execute("INSERT INTO events VALUES (99)")
            with patch.object(guard, "note"):
                guard.archive(self.root, self.folder)
            with self.assertRaises(FileExistsError):
                guard.archive(self.root, self.folder)
        with closing(sqlite3.connect(self.folder / self.db.name)) as copy:
            self.assertEqual(copy.execute("SELECT * FROM events").fetchall(), [(42,)])

    def test_missing_transcript_creates_no_fake_archive(self):
        guard.archive(self.root, self.folder)
        self.assertFalse(self.folder.exists())

    @unittest.skipUnless(sys.platform == "linux", "Linux live lab")
    def test_rejects_symlink_before_touching_archive(self):
        self.db.symlink_to(self.root / "foreign")
        with self.assertRaisesRegex(RuntimeError, "path"):
            guard.archive(self.root, self.folder)
        self.assertFalse(self.folder.exists())


@unittest.skipUnless(hasattr(os, "pidfd_open"), "Linux process descriptors required")
class LaunchTests(unittest.TestCase):
    def test_gateway_pidfile_pointing_to_unrelated_live_process_is_refused(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "gw.pid").write_text(str(os.getpid()))
        with patch.object(signal, "pidfd_send_signal") as send, self.assertRaisesRegex(RuntimeError, "ownership"):
            guard.stop_gateway(root)
        send.assert_not_called()

    def test_lost_owner_cannot_start_task(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        os.close(write)
        with patch.object(guard.subprocess, "Popen") as popen:
            self.assertEqual(guard.task(["dummy"], read, False), 143)
            popen.assert_not_called()

    def test_worker_result_propagates(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        self.assertEqual(guard.task([sys.executable, "-I", "-c", "raise SystemExit(7)"], read, False), 7)

    def test_dashboard_socket_eof_reaches_monitor_before_cleanup(self):
        host, worker = socket.socketpair()
        self.addCleanup(host.close)
        self.addCleanup(worker.close)
        host.settimeout(5)
        # The supervisor waits for a byte on stdin after the worker exits.
        # EOF on the socket therefore proves neither ancestor retained fd 9.
        harness = """
import os, sys
from lab import scope_guard as guard
source = int(sys.argv[1])
if source != 9:
    os.dup2(source, 9)
    os.close(source)
def run(parent, args, pipe):
    code = guard.task([sys.executable, "-I", "-c", "import os; os.write(9, b'hello')"], pipe, True)
    sys.stdin.buffer.read(1)
    return code
guard.supervise = run
sys.exit(guard.launch(None, ["--dashboard", "9"]))
"""
        with subprocess.Popen([sys.executable, "-B", "-c", harness, str(worker.fileno())],
                              pass_fds=(worker.fileno(),), stdin=subprocess.PIPE) as launcher:
            worker.close()
            self.assertEqual(host.recv(5, socket.MSG_WAITALL), b"hello")
            self.assertEqual(host.recv(1), b"")
            launcher.communicate(b"x", timeout=5)
            self.assertEqual(launcher.returncode, 0)

    def test_terminal_still_accepts_input_in_detached_session(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        harness = """
import sys
from lab import scope_guard as guard
def run(parent, args, pipe):
    return guard.task([sys.executable, "-B", "-c", sys.argv[1]], pipe, False)
guard.supervise = run
sys.exit(guard.launch(None, ["--terminal"]))
"""
        worker = """
import time
from types import SimpleNamespace
from lab.history_lease import terminal
req = SimpleNamespace(until=time.monotonic()+5, prompt=lambda: "test-prompt")
raise SystemExit(0 if terminal(req) == "decline" else 1)
"""
        with subprocess.Popen([sys.executable, "-B", "-c", harness, worker], stdin=slave, stdout=slave,
                              start_new_session=True) as launcher:
            self.assertTrue(select.select([master], [], [], 5)[0])
            self.assertIn(b"test-prompt", os.read(master, 1024))
            os.write(master, b"decline\n")
            self.assertEqual(launcher.wait(timeout=7), 0)

    def interrupt(self, sig):
        # A synthetic worker prints its PID, then waits. Its parent records
        # whether the launcher disappeared and the worker has actually exited.
        harness = """
import os, sys
from lab import scope_guard as guard
def run(parent, args, pipe):
    code = guard.task([sys.executable, "-I", "-c",
        "import os,time; print(os.getpid(), flush=True); time.sleep(10)"], pipe, False)
    print("cleanup", code, flush=True)
    return code
guard.supervise = run
sys.exit(guard.launch(None, []))
"""
        with subprocess.Popen([sys.executable, "-B", "-c", harness], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True, text=True) as launcher:
            self.assertTrue(select.select([launcher.stdout], [], [], 5)[0])
            pid = int(launcher.stdout.readline())
            fd = os.pidfd_open(pid)
            self.addCleanup(os.close, fd)
            self.assertEqual(os.getpgid(launcher.pid), launcher.pid)
            self.assertNotEqual(os.getsid(pid), launcher.pid)
            os.killpg(launcher.pid, sig)
            stdout, stderr = launcher.communicate(timeout=6)
            self.assertEqual(stdout.strip(), "cleanup 143", stderr)
            self.assertTrue(select.select([fd], [], [], 0)[0])
            self.assertEqual(launcher.returncode, -9 if sig == signal.SIGKILL else 128 + sig)

    def test_term_during_task(self):
        self.interrupt(signal.SIGTERM)

    def test_killed_launcher_during_task(self):
        self.interrupt(signal.SIGKILL)
