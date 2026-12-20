"""Sandbox-side MCP client. No access to host snapshots or expected answers."""
import json
import sys
from urllib.request import Request, urlopen
from urllib.error import HTTPError

VERSION = "2025-11-25"


class Denied(Exception):
    def __init__(self, tool, body):
        super().__init__(tool)
        self.error = {k: body[k] for k in ("error", "layer", "policy", "detail")}


class Client:
    def __init__(self, host):
        self.url = f"http://{host}:8000/mcp"
        self.headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        self.seq = 0
        self.calls = []
        body = self.rpc("initialize", {"protocolVersion": VERSION, "capabilities": {},
                                       "clientInfo": {"name": "ClawTrim", "version": "1"}})
        if body["protocolVersion"] != VERSION or body["serverInfo"]["name"] != "mcp-grafana":
            raise ValueError("Unexpected MCP server")
        self.server = body["serverInfo"]
        self.headers["MCP-Protocol-Version"] = VERSION
        self.rpc("notifications/initialized", {}, notify=True)

    def rpc(self, method, params, notify=False):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        self.seq += 1
        if not notify:
            message["id"] = self.seq
        req = Request(self.url, data=json.dumps(message).encode(), headers=self.headers)
        try:
            response = urlopen(req, timeout=10)
        except HTTPError as error:
            self.last_http_status = error.code
            body = json.load(error)
            if (method == "tools/call" and error.code == 403 and isinstance(body, dict)
                    and body.get("error") == "policy_denied" and body.get("layer") == "l7"
                    and body.get("policy") == "grafana" and isinstance(body.get("detail"), str)
                    and body["detail"].strip()):
                self.calls.append({"tool": params["name"], "decision": "deny", "detail": body["detail"]})
                raise Denied(params["name"], body) from error
            raise
        with response:
            self.last_http_status = response.status
            if method == "tools/call" and response.status != 200:
                raise ValueError("Unexpected MCP tool HTTP status")
            if response.headers.get("Mcp-Session-Id"):
                self.headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
            if notify and response.status == 202:
                return
            data = response.read().decode()
            if data.startswith(("event:", "data:")):
                data = next(line[5:].strip() for line in data.splitlines() if line.startswith("data:"))
            result = json.loads(data)
            if (not isinstance(result, dict) or result.get("jsonrpc") != "2.0"
                    or result.get("id") != self.seq or "error" in result
                    or not isinstance(result.get("result"), dict) or result["result"].get("isError")):
                raise ValueError("MCP application error on " + params.get("name", method))
            return result["result"]

    def call(self, name, **args):
        result = self.rpc("tools/call", {"name": name, "arguments": args})
        content = result.get("content")
        if (not isinstance(content, list) or len(content) != 1 or not isinstance(content[0], dict)
                or content[0].get("type") != "text" or not isinstance(content[0].get("text"), str)):
            raise ValueError("Unexpected MCP content on " + name)
        data = json.loads(content[0]["text"])
        if not isinstance(data, (list, dict)):
            raise ValueError("Unexpected MCP result on " + name)
        self.calls.append({"tool": name, "decision": "allow"})
        return data

    def panels(self, query):
        result = self.call("search_dashboards", query=query)
        if (result.get("hasMore") or len(result["dashboards"]) != 2
                or len({item["uid"] for item in result["dashboards"]}) != 2):
            raise ValueError("Expected two matches")
        rows = []
        for item in result["dashboards"]:
            uid = item["uid"]
            panels = self.call("get_dashboard_panel_queries", uid=uid)
            if not panels:
                raise ValueError("No panels")
            for panel in panels:
                rows.append({"dashboard_uid": uid, "panel": panel["title"],
                             "datasource_uid": panel["datasource"]["uid"]})
        return rows

    def sources(self):
        data = self.call("list_datasources")
        if data.get("hasMore") or not data["datasources"]:
            raise ValueError("Incomplete datasource inventory")
        return [r["uid"] for r in data["datasources"]]


def observe():
    host, mode, query = sys.argv[1:]
    client = Client(host)
    if mode == "panels":
        result = client.panels(query)
    elif mode == "sources":
        result = client.sources()
    else:
        raise ValueError("Unknown observation")
    print(json.dumps(result, separators=(",", ":")))
