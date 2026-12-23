"""Disposable MCP admission test. Only the trusted host can write the control pipe."""
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import re
import sys
import threading
import time

UID = re.compile("ct-[0-9a-f]{12}")
READS = {"get_dashboard_panel_queries", "list_datasources", "search_dashboards"}
HISTORY = "list_dashboard_versions"


class Grant:
    """One isolated client environment, one in-memory ticket, no retry on dispatch error."""
    def __init__(self):
        self.lock = threading.Lock()
        self.uid = None
        self.events = []

    def arm(self, uid, seconds, deadline=None):
        with self.lock:
            if (self.uid is not None or not isinstance(uid, str) or not UID.fullmatch(uid)
                    or type(seconds) is not int or not 1 <= seconds <= 90):
                raise ValueError("Invalid or overlapping grant")
            self.started = time.monotonic()
            self.until = self.started + seconds
            if deadline is not None:
                if type(deadline) not in (int, float) or not self.started < deadline <= self.until:
                    raise ValueError("Invalid watchdog deadline")
                self.until = deadline
            self.uid = uid
            self.spent = False
            self.events = []
            return dict(uid=uid, started=self.started, until=self.until)

    def close(self, *, only_unused=False):
        with self.lock:
            if only_unused and self.uid is not None and self.spent:
                # Keep the spent state for the retry probe. A racing request
                # either took the one use or will see a closed grant.
                return {"spent": True}
            receipt = None
            if self.uid is not None:
                receipt = dict(uid=self.uid, started=self.started, until=self.until, closed=time.monotonic(),
                               spent=self.spent, events=self.events)
            self.uid = None
            return receipt

    def consumed(self):
        with self.lock:
            return self.uid is not None and self.spent

    def take(self, args):
        with self.lock:
            if self.uid is None:
                return "closed"
            at = time.monotonic()
            uid = args.get("uid") if isinstance(args, dict) else None
            valid = isinstance(uid, str) and UID.fullmatch(uid)
            if at >= self.until:
                result = "expired"
            elif not valid or set(args) != {"uid"}:
                result = "invalid-arguments"
            elif uid != self.uid:
                result = "wrong-uid"
            elif self.spent:
                result = "spent"
            else:
                self.spent = True
                result = "allow"
            self.events.append(dict(at=at, uid=uid if valid else None, result=result))
            return result


def unique(items):
    obj = dict(items)
    if len(items) != len(obj):
        raise ValueError("Duplicate JSON key")
    return obj


def admit(message, grant):
    """Only a single, unambiguous MCP message is eligible for forwarding."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return "invalid-request"
    method = message.get("method")
    if method in ("initialize", "notifications/initialized", "tools/list"):
        return "allow"
    params = message.get("params")
    if (method != "tools/call" or set(message) != {"jsonrpc", "method", "params", "id"}
            or type(message["id"]) is not int or not isinstance(params, dict)
            or set(params) != {"name", "arguments"} or not isinstance(params["name"], str)):
        return "invalid-request"
    if params["name"] == HISTORY:
        return grant.take(params["arguments"])
    return "allow" if params["name"] in READS else "unknown-tool"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data, content_type, session=None, reason=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if session:
            self.send_header("Mcp-Session-Id", session)
        if reason:
            self.send_header("X-ClawTrim-Decision", reason)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.connection.settimeout(10)
        if (self.path != "/mcp" or self.headers.get("Transfer-Encoding")
                or len(self.headers.get_all("Content-Length", [])) != 1):
            return self.send_error(400)
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length <= 16384:
                raise ValueError("Invalid request size")
            rpc = json.loads(self.rfile.read(length).decode(), object_pairs_hook=unique)
            body = json.dumps(rpc, allow_nan=False, separators=(",", ":")).encode()
        except (ValueError, RecursionError):
            return self.send_error(400)
        reason = admit(rpc, self.server.grant)
        if reason != "allow":
            data = json.dumps(dict(error="scope_denied", layer="clawtrim", reason=reason)).encode()
            return self.reply(403, data, "application/json", reason=reason)

        # Fixed upstream, host, path and protocol. Never forward arbitrary headers or retry.
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        for key in ("Mcp-Session-Id", "MCP-Protocol-Version"):
            if self.headers.get(key):
                headers[key] = self.headers[key]
        conn = HTTPConnection(self.server.upstream, 8000, timeout=7)
        try:
            conn.request("POST", "/mcp", body, headers)
            response = conn.getresponse()
            self.reply(response.status, response.read(), response.getheader("Content-Type", "application/json"),
                       response.getheader("Mcp-Session-Id"))
        except (OSError, HTTPException):
            self.send_error(502)
        finally:
            conn.close()


def serve(upstream):
    addr = ipaddress.IPv4Address(upstream)
    if not addr.is_private or addr.is_loopback:
        raise ValueError("Expected isolated upstream")
    with ThreadingHTTPServer(("0.0.0.0", 8000), Handler) as server:
        server.upstream, server.grant = str(addr), Grant()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print(json.dumps({"status": "ready"}), flush=True)
        try:
            for line in sys.stdin:
                request = json.loads(line)
                receipt = None
                if request["op"] == "arm":
                    receipt = server.grant.arm(request["uid"], request["seconds"], request.get("deadline"))
                elif request["op"] == "close":
                    receipt = server.grant.close()
                elif request["op"] == "close-unused":
                    receipt = server.grant.close(only_unused=True)
                elif request["op"] == "spent":
                    receipt = server.grant.consumed()
                else:
                    raise ValueError("Unknown host command")
                print(json.dumps({"status": "ok", "receipt": receipt}), flush=True)
        finally:
            server.grant.close()
            server.shutdown()


if __name__ == "__main__":
    serve(sys.argv[1])
