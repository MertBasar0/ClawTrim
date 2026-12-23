"""Teardown of one disposable lab, including a lost OpenShell gateway."""
import json
import re
import subprocess
import time


def _run(*args):
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, check=True,
                              encoding="utf-8", timeout=12).stdout
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise RuntimeError(f"Scoped cleanup command failed: {' '.join(args[:3])}") from exc


def _json(*args):
    try:
        return json.loads(_run(*args))
    except ValueError as exc:
        raise RuntimeError("Invalid resource identity response") from exc


def _containers():
    # Include stopped and never-started containers. Avoid inspecting environment
    # variables, which include the throwaway Grafana administrator password.
    fmt = '{{.ID}} {{.Names}} {{json (.Label "clawtrim.scope")}}'
    rows, seen = {}, set()
    for line in _run("docker", "container", "ls", "--all", "--no-trunc", "--format", fmt).splitlines():
        cid, _, rest = line.partition(" ")
        name, _, label = rest.partition(" ")
        if not re.fullmatch("[0-9a-f]{64}", cid) or not name or not label or name in rows or cid in seen:
            raise RuntimeError("Invalid Docker container inventory")
        seen.add(cid)
        rows[name] = (cid, label)
    return rows


def _sandbox(name):
    obj = _json("openshell", "sandbox", "get", name, "-o", "json")
    if (not isinstance(obj, dict) or obj.get("name") != name
            or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", str(obj.get("id")))):
        raise RuntimeError("Unverified OpenShell sandbox identity")
    return obj


class ScopeDocker:
    def __init__(self, network, owner):
        if not re.fullmatch("ct-scope-[0-9a-f]{12}", network) or not re.fullmatch(r"ct-grant\.[a-zA-Z0-9]{8}", owner):
            raise ValueError("Invalid lab scope")
        self.network = network
        self.owner = owner
        self.services = {network + "-" + part for part in ("grafana", "mcp", "gate")}
        self.sandbox = None
        self.pair = {}
        self.closed = False

    def _pin(self, rows):
        name, uid = self.sandbox
        main = f"openshell-default--{name}-{uid}"
        self.pair = {key: rows[key][0] if key in rows else None for key in (main, main + "-supervisor")}

    def bind(self, name):
        """Pin both Docker IDs before the agent can request a grant."""
        if self.closed or self.sandbox is not None or not re.fullmatch("oc-[a-z0-9]+", name):
            raise RuntimeError("Invalid or repeated sandbox binding")
        obj = _sandbox(name)
        # Bootstrap may fail after Docker resources are allocated. Keep the
        # verified identity for teardown even when the task cannot start.
        self.sandbox = (name, obj["id"])
        self._pin(_containers())
        if obj.get("phase") != "Ready":
            raise RuntimeError("OpenShell sandbox is not ready")
        if None in self.pair.values():
            raise RuntimeError("Missing OpenShell sandbox or supervisor container")

    def _delete_sandbox(self, rows):
        if not self.pair:  # The first inventory failed during bootstrap.
            self._pin(rows)
        if any((key in self.pair or cid in self.pair.values()) and self.pair.get(key) != cid
               for key, (cid, _) in rows.items()):
            return
        name, uid = self.sandbox
        try:
            if _sandbox(name)["id"] != uid:
                return
            _run("openshell", "sandbox", "delete", name)
        except RuntimeError:
            return  # A failed gateway cannot confirm removal. Check Docker below.
        for _ in range(6):
            if self.pair.keys().isdisjoint(_containers()):
                break
            time.sleep(.25)

    def _remove_volumes(self):
        uid = self.sandbox[1]
        query = ("docker", "volume", "ls", "--filter", "label=openshell.ai/sandbox-id=" + uid,
                 "--format", "{{.Name}}")
        names = _run(*query).splitlines()
        if not names:
            return False
        if len(set(names)) != len(names) or not all(
                re.fullmatch(r"openshell-(channel|control|supervisor)-[0-9a-f]{32}", name) for name in names):
            raise RuntimeError("Unexpected OpenShell volume name")
        labels = {"openshell.ai/isolation-backend": "openshell-sandbox", "openshell.ai/managed-by": "openshell",
                  "openshell.ai/sandbox-id": uid, "openshell.ai/sandbox-namespace": "default"}
        try:
            data = _json("docker", "volume", "inspect", *names)
        except RuntimeError:
            if not _run(*query).strip():  # Gateway finished asynchronous volume deletion.
                return False
            raise
        if (not isinstance(data, list) or len(data) != len(names)
                or not all(isinstance(vol, dict) and vol.get("Labels") == labels
                           and isinstance(vol.get("Name"), str) for vol in data)
                or {vol["Name"] for vol in data} != set(names)):
            raise RuntimeError("Unverified OpenShell volumes")
        # Docker volumes are addressed by name. Never force removal of an
        # attached volume, even after validating the entire batch.
        try:
            _run("docker", "volume", "rm", *names)
        except RuntimeError:
            if _run(*query).strip():
                raise
            return False  # The gateway won the race after the inspection.
        if _run(*query).strip():
            raise RuntimeError("OpenShell volumes still exist")
        return True

    def _network_ids(self):
        rows = _run("docker", "network", "ls", "--no-trunc", "--filter", "name=" + self.network,
                    "--format", "{{.ID}} {{.Name}}")
        ids = []
        for row in rows.splitlines():
            nid, _, name = row.partition(" ")
            if not re.fullmatch("[0-9a-f]{64}", nid) or not name:
                raise RuntimeError("Invalid Docker network inventory")
            if name == self.network:
                ids.append(nid)
        return ids

    def _remove_network(self):
        ids = self._network_ids()
        if not ids:
            return
        if len(ids) != 1:
            raise RuntimeError("Ambiguous lab network")
        data = _json("docker", "network", "inspect", ids[0])
        net = data[0] if isinstance(data, list) and len(data) == 1 else None
        if (not isinstance(net, dict) or net.get("Name") != self.network or net.get("Id") != ids[0]
                or net.get("Internal") is not True or not isinstance(net.get("Labels"), dict)
                or net["Labels"].get("clawtrim.scope") != self.owner):
            raise RuntimeError("Unverified lab network")
        _run("docker", "network", "rm", ids[0])
        if self._network_ids():
            raise RuntimeError("Lab network still exists")

    def cleanup(self):
        """Return whether Docker had to remove bound OpenShell resources."""
        if self.sandbox and not self.closed:
            self._delete_sandbox(_containers())
        rows = _containers()
        pinned = [cid for key, cid in self.pair.items() if cid and rows.get(key, (None,))[0] == cid]
        label = json.dumps(self.owner)
        services = [cid for name, (cid, tag) in rows.items() if name in self.services and tag == label]
        if pinned or services:
            try:
                _run("docker", "container", "rm", "--force", *pinned, *services)
            except RuntimeError:
                # --rm and asynchronous sandbox deletion can race with this call.
                # A fresh successful inventory is the only proof of absence.
                pass
        for name, (cid, tag) in _containers().items():
            if (name in self.services or name in self.pair or cid in self.pair.values()
                    or cid in services or tag == label):
                raise RuntimeError("Scoped container remains or ownership changed: " + name)
        try:
            volumes = self.sandbox is not None and self._remove_volumes()
        finally:
            self._remove_network()
        self.closed = True
        return bool(pinned) or volumes
