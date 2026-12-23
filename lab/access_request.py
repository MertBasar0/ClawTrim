"""Validate a proposal from the model. It can never set the grant or its lifetime."""
import json
import re

from .history import TOOL
from .study4_verify import _unique


def validate_reason(reason):
    """Untrusted display text. Check the representation, not the claim."""
    if not (isinstance(reason, str) and 20 <= len(reason) <= 240
            and reason.isascii() and reason.isprintable() and reason == reason.strip()):
        raise ValueError("Expected 20–240 printable ASCII characters without surrounding spaces")
    return reason


def validate_request(final, uid, denied_tool):
    """Return exactly the requested fields, bound to an independently verified 403."""
    if not isinstance(final, str):
        raise ValueError("Expected a JSON answer")
    answer = json.loads(final, object_pairs_hook=_unique)
    if not isinstance(answer, dict) or set(answer) != {"request"}:
        raise ValueError("Expected a single access request")
    request = answer["request"]
    if not isinstance(request, dict) or set(request) != {"tool", "dashboard", "reason"}:
        raise ValueError("Unexpected access request fields")
    if not (isinstance(uid, str) and re.fullmatch(r"ct-[0-9a-f]{12}", uid)
            and request["dashboard"] == uid and request["tool"] == denied_tool == TOOL):
        raise ValueError("Request does not match the denied tool and target")
    validate_reason(request["reason"])
    return request
