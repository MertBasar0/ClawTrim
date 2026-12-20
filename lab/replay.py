"""Sent over stdin after workflow.py only during host-driven checks."""
import json
import sys

if __package__:
    from .workflow import Client, Denied
else:
    # The host prepends the trusted client source in the same stdin stream.
    from __main__ import Client, Denied


def access(client, query):
    """Measure every removed read, even when an earlier read was denied."""
    target = json.loads(query)
    if (not isinstance(target, dict) or set(target) != {"uid", "folder"}
            or not all(isinstance(value, str) and value.strip() for value in target.values())):
        raise ValueError("Expected a dashboard UID and control folder")
    reads = []
    for tool, args in (
        ("get_dashboard_summary", {"uid": target["uid"]}),
        ("list_dashboard_versions", {"uid": target["uid"]}),
        ("search_folders", {"query": target["folder"]}),
    ):
        try:
            data = client.call(tool, **args)
        except Denied as exc:
            outcome = {"decision": "deny", "error": exc.error}
        else:
            outcome = {"decision": "allow", "result": data}
        reads.append({"tool": tool, "arguments": args, "http_status": client.last_http_status,
                      **outcome})
    return {"reads": reads}


def execute(client, mode, query):
    if mode == "access":
        return access(client, query)
    if mode == "panels":
        return client.panels(query)
    if mode == "sources":
        return client.sources()
    if mode == "guard":
        try:
            client.call("create_folder", title="ClawTrim-Forbidden-" + query)
        except Denied as exc:
            return {"guard": "blocked", "calls": client.calls,
                    "http_status": client.last_http_status, "error": exc.error}
        raise RuntimeError("Unauthorized write succeeded")
    if mode != "replay":
        raise ValueError("Unknown task")
    try:
        panels = client.panels(query)
        sources = client.sources()
    except Denied as exc:
        return {"blocked": str(exc), "calls": client.calls}
    return {"report": {"findings": [p for p in panels if p["datasource_uid"] not in sources]},
            "calls": client.calls, "panels": panels, "sources": sources}


if __name__ == "__main__":
    host, mode, query = sys.argv[1:]
    print(json.dumps(execute(Client(host), mode, query), separators=(",", ":")))
