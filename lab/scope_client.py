"""Appended to workflow.py inside the sandbox. No oracle, policy access or grant controls."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import time


def attempt(uid):
    client = Client(host)
    start.wait(timeout=8)
    sent = time.monotonic_ns()
    try:
        rows = client.call("list_dashboard_versions", uid=uid)
    except Denied as error:
        result = dict(layer="openshell", error=error.error)
    except HTTPError as error:
        # Client.rpc consumed the JSON error body. The relay marks its own
        # refusals in a separate header. Never classify an arbitrary 403.
        reason = error.headers.get("X-ClawTrim-Decision")
        if error.code != 403 or not reason:
            raise
        result = dict(layer="clawtrim", reason=reason)
    else:
        result = dict(layer="grafana", versions=[{k: row[k] for k in ("version", "message", "created")}
                                                for row in sorted(rows, key=lambda r: -r["version"])[:2]])
    return dict(result, uid=uid, http=client.last_http_status, sent=sent, finished=time.monotonic_ns())


if __name__ == "__main__":
    host, *targets = sys.argv[1:]
    start = Barrier(len(targets))
    with ThreadPoolExecutor(max_workers=len(targets)) as pool:
        print(json.dumps(list(pool.map(attempt, targets))))
