"""Host side of the lab. Only this process gets OpenShell control credentials."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time

CANDIDATES = tuple(sorted((
    "get_dashboard_panel_queries", "get_dashboard_summary", "list_dashboard_versions",
    "list_datasources", "search_dashboards", "search_folders",
)))
HANDSHAKE = ("initialize", "notifications/initialized", "tools/list")
WORKLOAD = ("search_dashboards", "get_dashboard_panel_queries",
            "get_dashboard_panel_queries", "list_datasources")
WRITE = "create_folder"
HERE = Path(__file__).parent


def require(ok, problem):
    if not ok:
        raise RuntimeError(problem)


def command(*args, stdin=None):
    return subprocess.check_output(args, input=stdin, text=True, timeout=120).strip()


def address(name):
    info = json.loads(command("docker", "inspect", name))[0]
    networks = info["NetworkSettings"]["Networks"]
    require(info["State"]["Running"] and list(networks) == ["clawtrim-test"], "Unexpected network")
    return str(ipaddress.IPv4Address(networks["clawtrim-test"]["IPAddress"]))


def render(ip, grants):
    addr = ipaddress.IPv4Address(ip)
    require(any(addr in ipaddress.ip_network(c) for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
            "Expected a private Docker IP")
    require(set(grants) <= set(CANDIDATES) and len(set(grants)) == len(grants), "Invalid grant")
    base = (HERE / "base.yaml").read_text().replace("host: clawtrim-mcp", "host: " + ip)
    base = "".join(line for line in base.splitlines(keepends=True)
                   if "allow: {method: tools/call," not in line)
    marker = "        deny_rules:"
    require(base.count(marker) == 1, "Missing deny rules")
    rules = "".join("          - allow: {method: tools/call, tool: " + tool + "}\n"
                    for tool in sorted(grants))
    return base.replace(marker, rules + marker)


def validate(policy, name, ip, grants):
    require(policy["sandbox"] == name and policy["status"] == "effective"
            and policy["active_version"] == policy["version"]
            and re.fullmatch("[a-f0-9]{64}", policy["hash"]), "Policy not active")
    rules = [{"allow": {"method": m}} for m in HANDSHAKE]
    rules.extend({"allow": {"method": "tools/call", "tool": t}} for t in sorted(grants))
    expected = {
        "name": "grafana", "binaries": [{"path": "/usr/local/bin/python3.12"}],
        "endpoints": [{
            "host": ip, "port": 8000, "path": "/mcp", "protocol": "mcp",
            "enforcement": "enforce", "mcp": {"versions": ["2025-11-25"]},
            "rules": rules, "deny_rules": [{"method": "tools/call", "tool": WRITE}],
        }],
    }
    require(policy["policy"]["network_policies"] == {"grafana": expected},
            "Effective network policy differs from requested grants")


def expected_calls(grants, guard=False):
    calls = []
    for tool in ([WRITE] if guard else WORKLOAD):
        decision = "allow" if tool in grants else "deny"
        calls.append((tool, decision))
        if decision == "deny":
            break
    return calls


def decisions(lines):
    calls = []
    for line in lines:
        if "[policy:grafana engine:l7-mcp]" in line and "rule_methods=tools/call" in line:
            match = re.search(r"decision=(allow|deny) rule_methods=tools/call tools=([\w.-]+) ", line)
            require(match, "Unparseable decision")
            calls.append((match[2], match[1]))
    return calls


class Sandbox:
    def __init__(self):
        self.lab = Path(os.environ["LAB"])
        require(self.lab.name == "clawtrim-lab" and Path.home() == self.lab / "home",
                "Use lab/isolated")
        require("https://127.0.0.1:27670" in command("openshell", "status"), "Wrong gateway")
        self.name = (self.lab / "agent-name").read_text().strip()
        require(self.name == command("node", "lab/backend.mjs", "--agent"), "Wrong agent scope")
        self.ip, self.graf = address("clawtrim-mcp"), address("clawtrim-grafana")
        self.initial = self.identity()
        self.client = (HERE / "workflow.py").read_text()
        self.replay = self.client + "\n" + (HERE / "replay.py").read_text()

    def identity(self):
        info = json.loads(command("openshell", "sandbox", "get", self.name, "-o", "json"))
        require(info["phase"] == "Ready" and info["annotations"].get("openclaw.ai/creation-source")
                and info["main_process_instance_id"], "Expected a live OpenClaw sandbox")
        return {k: info[k] for k in ("id", "name", "main_process_instance_id",
                                     "main_process_started_at_ms", "restart_count", "created_at")}

    def run(self, *args, stdin=None):
        return command("openshell", "sandbox", "exec", "--no-tty", "--no-login-shell",
                       self.name, "--", *args, stdin=stdin)

    def stage(self, *, demo=False, study=False):
        require(not (demo and study), "Choose a single client")
        suffix = (HERE / "demo_client.py").read_text() if demo else "observe()\n"
        if study:
            suffix = (HERE / "study_client.py").read_text()
        script = self.client + "\n" + suffix
        self.run("sh", "-c", "cat > /sandbox/ct.py", stdin=script)
        self.client_hash = hashlib.sha256(script.encode()).hexdigest()
        self.check_client()

    def check_client(self):
        require(self.run("sha256sum", "/sandbox/ct.py").split()[0] == self.client_hash,
                "Agent client changed")

    def probe(self, query, mode):
        return json.loads(self.run("python3", "-I", "-", self.ip, mode, query, stdin=self.replay))

    def effective(self):
        return json.loads(command("openshell", "policy", "get", self.name, "--full", "--output", "json"))

    def logs(self):
        return [line for line in command("openshell", "logs", self.name, "--source", "sandbox",
                                         "-n", "250").splitlines()
                if "engine:l7-mcp" in line or "CONFIG:LOADED" in line]

    def apply(self, grants):
        path = self.lab / "tested.yaml"
        source = render(self.ip, grants).encode()
        path.write_bytes(source)
        command("openshell", "policy", "set", self.name, "--policy", str(path),
                "--wait", "--timeout", "60")
        policy = self.effective()
        validate(policy, self.name, self.ip, grants)
        require(path.read_bytes() == source, "Policy input changed during activation")
        self.applied_yaml = source
        require(self.identity() == self.initial, "Sandbox restarted")
        return policy

    def evidence(self, old, policy, calls):
        # Version fields within individual RPC messages are unreliable on 0.1.9.
        # Require a matching supervisor load hash and stable effective policy.
        deadline = time.monotonic() + 10
        while True:
            logs = self.logs()
            events = [line for line in logs if line not in old and "rule_methods=tools/call" in line]
            if len(decisions(events)) >= len(calls):
                break
            require(time.monotonic() < deadline, "Missing host decisions")
            time.sleep(.25)
        require(decisions(events) == calls, "Unexpected MCP decisions")
        loaded = [line for line in logs if "CONFIG:LOADED" in line]
        require(loaded and "[hash:" + policy["hash"] + "]" in loaded[-1]
                and logs.index(loaded[-1]) < logs.index(events[0]), "Unconfirmed policy hash")
        require(self.effective() == policy and self.identity() == self.initial, "Runtime changed")
        return [loaded[-1], *events]
