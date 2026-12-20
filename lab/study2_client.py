"""Append to workflow.py in the sandbox. Return both readings, never the diagnosis."""
import json
import sys

if __name__ == "__main__":
    from __main__ import Client, Denied
else:
    from .workflow import Client, Denied


def paired(host, query):
    data = {}
    for key in ("panels", "sources"):
        try:
            client = Client(host)
            data[key] = client.panels(query) if key == "panels" else client.sources()
        except Denied as exc:
            data[key] = {**exc.error, "tool": str(exc), "http_status": exc.__cause__.code}
    return data


if __name__ == "__main__":
    host, query = sys.argv[1:]
    print(json.dumps(paired(host, query), separators=(",", ":")))
