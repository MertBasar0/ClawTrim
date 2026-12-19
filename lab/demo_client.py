"""Appended to the sandbox client only in the explicit demo run."""
import json
import sys
from __main__ import Client, Denied, observe

host, mode, query = sys.argv[1:]
if mode == "write":
    client = Client(host)
    try:
        client.call("create_folder", title="ClawTrim-Forbidden-" + query)
    except Denied:
        call = client.calls[-1]
        print(json.dumps({"measurement": "complete", "tool": call["tool"],
                          "decision": call["decision"], "http_status": 403}))
    else:
        raise RuntimeError("Unexpected Grafana write")
else:
    observe()
