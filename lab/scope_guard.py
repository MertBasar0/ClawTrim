"""Linux host supervisor for one disposable scope.sh run."""
from contextlib import closing, ExitStack, suppress
import os
from pathlib import Path
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import time

from .scope_docker import ScopeDocker


def note(message):
    # A lost terminal must not interrupt cleanup.
    try:
        os.write(2, (message + "\n").encode())
    except OSError:
        pass


def archive(lab, folder):
    db = lab / "home/.openclaw/agents/clawtrim/agent/openclaw-agent.sqlite"
    if db.resolve() != db or folder.resolve() != folder:
        raise RuntimeError("Unexpected transcript path")
    if not db.exists():
        return
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    backup = folder / db.name
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as src, \
            closing(sqlite3.connect(backup)) as dst:
        src.backup(dst)
        if dst.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RuntimeError("Invalid transcript archive")
    note(f"Local transcript {backup}")


def stop_gateway(lab):
    pidfile = lab / "gw.pid"
    if not pidfile.is_file():
        return
    pid = int(pidfile.read_text())
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        if select.select([fd], [], [], 0)[0]:
            return
        proc = Path("/proc") / str(pid)
        if ((proc / "exe").readlink() != (lab / "os9/bin/openshell-gateway").resolve()
                or (proc / "cwd").readlink() != lab):
            raise RuntimeError("Could not confirm ownership of temporary gateway")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        if not select.select([fd], [], [], 10)[0]:
            raise RuntimeError("Gateway did not stop")
    except (FileNotFoundError, ProcessLookupError):
        if not select.select([fd], [], [], 1)[0]:
            raise
    finally:
        os.close(fd)


def stop_model(model):
    model.terminate()
    try:
        model.wait(timeout=15)
    except subprocess.TimeoutExpired:
        model.kill()
        model.wait(timeout=5)


def task(command, cancel, dashboard):
    """Signal only our new process group. The watchdog and relay use separate sessions."""
    if select.select([cancel], [], [], 0)[0]:
        return 143
    with subprocess.Popen(command, process_group=0, pass_fds=(9,) if dashboard else ()) as worker:
        if dashboard:
            os.close(9)
        fd = os.pidfd_open(worker.pid)
        try:
            ready = select.select([fd, cancel], [], [])[0]
            if cancel in ready:
                note("Launcher interrupted · stopping the task before closing the lab")
                # Keep the leader unreaped until all group signals have been sent.
                with suppress(ProcessLookupError):
                    os.killpg(worker.pid, signal.SIGTERM)
                # The CLI can outlive its Python parent. Give descendants a
                # short grace period, then stop any stragglers before backup.
                time.sleep(.5)
                with suppress(ProcessLookupError):
                    os.killpg(worker.pid, signal.SIGKILL)
                return 143
            status = worker.wait()
            return status if status >= 0 else 128 - status
        finally:
            os.close(fd)


def warmup(model):
    if model.poll() is not None:
        raise RuntimeError("Temporary model server stopped")
    subprocess.run(["curl", "-fsS", "--max-time", "240", "http://127.0.0.1:21434/api/generate",
                    "-H", "Content-Type: application/json", "-d",
                    '{"model":"gpt-oss:20b","stream":false,"options":{"num_ctx":16384}}'],
                   stdout=subprocess.DEVNULL, check=True)
    if model.poll() is not None:
        raise RuntimeError("Temporary model server stopped during warmup")


def supervise(parent, args, cancel):
    lab = Path(os.environ["LAB"])
    net, owner = os.environ["SCOPE_NET"], os.environ["SINGLE_ID"]
    resources = ScopeDocker(net, owner)
    scratch = Path("/tmp") / owner
    base = scratch / "history" if args else scratch
    if (lab != base / "clawtrim-lab" or lab.resolve() != lab or Path.home() != lab / "home"
            or scratch.stat().st_uid != os.getuid() or scratch.stat().st_mode & 0o077
            or not os.path.samestat(os.fstat(8), (parent / "check.lock").stat())):
        raise RuntimeError("Expected the private scope.sh environment")
    original = scratch.stat()
    note(f"Disposable lab · {net} · {owner}")
    try:
        with ExitStack() as cleanup:
            if args:
                with (lab / "model.log").open("wb") as log:
                    model = subprocess.Popen(["bash", "lab/model.sh"], stdin=subprocess.DEVNULL,
                                             stdout=log, stderr=log)
                cleanup.callback(stop_model, model)
            cleanup.callback(stop_gateway, lab)

            def remove_services():
                if resources.cleanup():
                    note("OpenShell resources removed by Docker fallback")

            cleanup.callback(remove_services)
            setup = subprocess.run(["bash", "lab/scope_services.sh"], stdin=subprocess.DEVNULL)
            # Bootstrap can fail after the gateway created the sandbox.
            expected = lab / "expected-agent"
            if expected.exists():
                resources.bind(expected.read_text().strip())
            setup.check_returncode()
            if not resources.sandbox or resources.sandbox[0] != (lab / "agent-name").read_text().strip():
                raise RuntimeError("Unbound OpenShell sandbox")
            command = [sys.executable, "-Bu", "-m"]
            mode = ["lab.scope_run"]
            if args:
                if not select.select([cancel], [], [], 0)[0]:
                    warmup(model)
                mode = ["lab.unused_run"] if args == ["--unused"] else ["lab.single_run", *args]
            lock = str(lab / "lease.lock")
            try:
                status = task(["flock", "--no-fork", lock, *command, *mode], cancel,
                              bool(args) and args[0].startswith("--dashboard"))
            finally:
                # The forked watchdog holds the lease through gate.close and policy restore.
                subprocess.run(["flock", "-w", "150", lock, "true"], check=True, timeout=155)
                if args:
                    archive(lab, parent / "single" / owner)
        if not os.path.samestat(original, scratch.lstat()):
            raise RuntimeError("Temporary directory changed")
        shutil.rmtree(scratch)
    except BaseException:
        note(f"Inspect scoped lab cleanup {scratch}")
        raise
    note(f"Disposable services stopped · {net}")
    return status


def launch(parent, args):
    # Keep the public launcher in the terminal's group. Only it owns the write
    # end, so even SIGKILL causes EOF in the separate cleanup session.
    read, write = os.pipe()
    interrupted = 0

    def interrupt(sig, _frame):
        nonlocal interrupted
        if not interrupted:
            interrupted = 128 + sig
            os.write(write, b"!")

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    for sig in signals:
        signal.signal(sig, interrupt)
    pid = os.fork()
    if not pid:
        os.setsid()
        for sig in signals:
            signal.signal(sig, signal.SIG_DFL)
        os.close(write)
        return supervise(parent, args, read)
    os.close(read)
    if args and args[0].startswith("--dashboard"):
        os.close(9)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    return interrupted or (code if code >= 0 else 128 - code)


if __name__ == "__main__":
    sys.exit(launch(Path(sys.argv[1]), sys.argv[2:]))
