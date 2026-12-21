"""Appended to workflow.py in the sandbox. The only input is the target UID."""
import json
import sys

if __package__:
    from .workflow import Client, Denied
else:
    from __main__ import Client, Denied


def read_history(client, uid):
    try:
        rows = client.call("list_dashboard_versions", uid=uid)
    except Denied as exc:
        return {"calls": client.calls, "http_status": client.last_http_status, "blocked": exc.error}
    if (not isinstance(rows, list) or len(rows) < 2
            or any(not isinstance(row, dict) or type(row.get("version")) is not int
                   or row["version"] < 1 for row in rows)
            or len({row["version"] for row in rows}) != len(rows)):
        raise ValueError("Incomplete or ambiguous dashboard history")
    latest = sorted(rows, key=lambda row: row["version"], reverse=True)[:2]
    versions = [{key: row[key] for key in ("version", "message", "created")} for row in latest]
    if any(not isinstance(row[k], str) or not row[k].strip()
           for row in versions for k in ("message", "created")):
        raise ValueError("Missing dashboard revision details")
    return {"calls": client.calls, "http_status": client.last_http_status, "versions": versions}


if __name__ == "__main__":
    host, uid = sys.argv[1:]
    print(json.dumps(read_history(Client(host), uid), separators=(",", ":")))
