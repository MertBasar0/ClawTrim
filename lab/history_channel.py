"""Private channel between one isolated history job and its local monitor."""
import json
import select
import socket
import time

from .enforcement import require
from .study4_verify import _unique


def epoch(deadline):
    """Translate this process's monotonic deadline for the browser clock."""
    return time.time() + (deadline - time.monotonic())


class Dashboard:
    def __init__(self, fd):
        require(type(fd) is int and fd >= 3, "Expected a private dashboard descriptor")
        self.stream = socket.socket(fileno=fd)
        self.stream.set_inheritable(False)
        require(self.stream.family == socket.AF_UNIX and self.stream.type == socket.SOCK_STREAM,
                "Expected a local stream socket")
        self.stream.setblocking(False)
        self.automated = False

    def fileno(self):
        return self.stream.fileno()

    def emit(self, kind, **fields):
        """No backpressure from a stalled or closed browser may block revocation."""
        line = json.dumps({"type": kind, "ts": time.time(), **fields},
                          allow_nan=False, separators=(",", ":")).encode() + b"\n"
        try:
            if self.stream.send(line) == len(line):
                return True
        except OSError:
            pass
        # Never mix a partial message with another event. EOF also cancels a lease.
        try:
            self.stream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        return False

    def __call__(self, request):
        """Consume at most one bounded reply, never a previous or queued answer."""
        scope = {"uses": 1, "uid": request.uid} if request.single else {}
        if request.reason is not None:
            scope["reason"] = request.reason
        if (select.select([self], [], [], 0)[0]
                or not self.emit("request", challenge=request.challenge,
                                 until=epoch(request.until), ttl=request.ttl, **scope)):
            return ""
        raw = b""
        try:
            while b"\n" not in raw:
                left = request.until - time.monotonic()
                if left <= 0 or not select.select([self], [], [], left)[0]:
                    return None
                data = self.stream.recv(128 - len(raw))
                if not data:
                    return ""
                raw += data
            if raw.count(b"\n") != 1 or not raw.endswith(b"\n"):
                return ""
            reply = json.loads(raw, object_pairs_hook=_unique)
        except (OSError, ValueError):
            return ""
        if not isinstance(reply, dict) or type(reply.get("automated", False)) is not bool:
            return ""
        self.automated = reply.pop("automated", False)
        return request.challenge if reply == {"answer": request.challenge} else ""
