"""Integration-only failure injection. Never runs in the human approval lab."""
import json
import os
import signal
import time

from .enforcement import require
from .history import TOOL, expected
from .history_audit import BASE, EXPANDED
from .history_lease import Expired, check, save, temporary
from .optimizer import optimize


def accept(request):
    return request.challenge


def late(request):
    time.sleep(max(0, request.until - time.monotonic()) + .05)
    return request.challenge


def wait_receipt(path, timeout=30):
    deadline = time.monotonic() + timeout
    while not path.is_file():
        require(time.monotonic() < deadline, "Missing revocation after owner loss")
        time.sleep(.05)
    return json.loads(path.read_text())


def exercise(audit):
    box = audit.box
    require(box.lab.parts[-3:] == ("integration", "history", "clawtrim-lab"),
            "Use the separate integration sandbox")
    results = {}
    original = box.effective()

    def lease(label, *, responder=accept, ttl=30, wait=30):
        return temporary(box, box.effective(), audit.uid, audit.session, audit.out / label,
                         ttl=ttl, responder=responder, wait=wait)

    def verify_closed(label):
        current = box.effective()
        check(box, current, BASE)
        require(current["hash"] == original["hash"], "Wrong restored policy")
        decision = json.loads((audit.out / label / "decision.json").read_text())
        if label in ("declined", "timeout"):
            require(current == original and decision["decision"] == label, "Unexpected policy change")
        else:
            receipt = wait_receipt(audit.out / label / "revocation.json")
            require(receipt["reason"] == label and receipt["restored_hash"] == original["hash"]
                    and decision["decision"] == "approved", "Wrong rollback reason")
        audit.measure(label + "-closed", current, BASE)
        results[label] = "PASS"

    for label, reply in (("declined", lambda _: "DECLINE"), ("timeout", late)):
        with lease(label, responder=reply, wait=1) as policy:
            require(policy is None, "Read granted without approval")
        verify_closed(label)

    class InvalidReport(Exception):
        pass

    try:
        with lease("task-error") as active:
            audit.measure("task-error-active", active, EXPANDED)
            raise InvalidReport()
    except InvalidReport:
        verify_closed("task-error")

    try:
        with lease("expired", ttl=8) as active:
            audit.measure("expired-active", active, EXPANDED)
            # The owner is blocked. Wait for evidence BEFORE leaving the scope.
            wait_receipt(audit.out / "expired/revocation.json")
            check(box, box.effective(), BASE)
    except Expired:
        verify_closed("expired")
    require("expired" in results, "Expired access counted as success")

    # Kill only this short-lived test owner. The watchdog must notice EOF.
    pid = os.fork()
    if pid == 0:
        try:
            with lease("owner-lost") as active:
                audit.measure("owner-lost-active", active, EXPANDED)
                os.kill(os.getpid(), signal.SIGKILL)
        finally:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    require(os.waitstatus_to_exitcode(status) == -signal.SIGKILL, "Owner-loss injection failed")
    wait_receipt(audit.out / "owner-lost/revocation.json")
    verify_closed("owner-lost")

    # Optimize only the requested increment. Keep all three diagnosis grants.
    trial = 0

    def evaluate(delta, stage):
        nonlocal trial
        trial += 1
        name = f"delta-{trial}-{stage}"
        if delta:
            with lease(name) as active:
                row = audit.measure(name + "-read", active, EXPANDED)
            return {"status": "PASS", "outcome": expected(audit.truth),
                    "policy_hash": row["policy"]["hash"]}
        row = audit.measure(name + "-read", box.effective(), BASE)
        return {"status": "FAIL", "policy_hash": row["policy"]["hash"]}

    proof = optimize((TOOL,), evaluate, exhaustive=True)
    save(audit.out / "delta.json", proof)
    require(proof["status"] == "VERIFIED" and proof["minimum"] == [TOOL],
            "Could not verify minimum added access")
    audit.measure("delta-closed", box.effective(), BASE)
    results["minimum_addition"] = proof["minimum"]
    return results
