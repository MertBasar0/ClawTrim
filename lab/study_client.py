"""Appended to workflow.py for every arm. Only native MCP denials become observations."""
import json
from __main__ import Denied, observe

try:
    observe()
except Denied as exc:
    print(json.dumps({**exc.error, "tool": str(exc), "http_status": exc.__cause__.code}))
