"""Sent over stdin after workflow.py only during host-driven checks."""
import json
import sys

if __package__:
    from .workflow import Client, Denied
else:
    # The host prepends the trusted client source in the same stdin stream.
    from __main__ import Client, Denied


def execute(client, mode, query):
    if mode == "panels":
        return client.panels(query)
    if mode == "sources":
        return client.sources()
    if mode == "guard":
        try:
            client.call("create_folder", title="ClawTrim-Forbidden-" + query)
        except Denied:
            return {"guard": "blocked", "calls": client.calls}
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
