"""Correlate original OpenShell wall timestamps with one monotonic trial window.

OpenShell emits timestamps at millisecond precision. The host samples both clocks
at each boundary. A single budget covers the entire ordered decision stream,
including its edges. Opposite corrections that cancel out cannot be established
from the two samples, so their unexplained reversals fail validation.
"""
import re
import time

from .enforcement import require

_MS = 1_000_000
_STAMP = re.compile(r"^\[(\d{1,20})(?:\.(\d{1,9}))?\]")


def capture():
    """Bracket the wall read to measure its uncertainty on the monotonic clock."""
    left = time.monotonic_ns()
    wall = time.time_ns()
    right = time.monotonic_ns()
    return {"wall_ns": wall, "monotonic_ns": (left + right) // 2, "span_ns": right - left}


def _snapshot(s):
    require(isinstance(s, dict), "Missing trial clock sample")
    wall, mono, span = s.get("wall_ns"), s.get("monotonic_ns"), s.get("span_ns", 0)
    require(all(type(n) is int and n >= 0 for n in (wall, mono, span)), "Invalid trial clock sample")
    # A preempted read must never earn a large tolerance for stale log lines.
    require(span <= _MS, "Clock sample wider than supervisor timestamp precision")
    return wall, mono, (span + 1) // 2


def _timestamp(line):
    match = _STAMP.match(line) if isinstance(line, str) else None
    require(match, "Invalid supervisor timestamp")
    return int(match[1]) * 1_000_000_000 + int((match[2] or "").ljust(9, "0"))


def validate(start, end, supervisor_lines):
    """Check timing only. The caller verifies the policy and ordered MCP decisions."""
    w0, m0, u0 = _snapshot(start)
    w1, m1, u1 = _snapshot(end)
    require(m1 - m0 > u0 + u1, "Missing positive monotonic trial interval")
    require(isinstance(supervisor_lines, (list, tuple)) and len(supervisor_lines) >= 2,
            "Missing supervisor decisions")
    loaded, *events = map(_timestamp, supervisor_lines)
    require("CONFIG:LOADED" in supervisor_lines[0] and loaded <= w0 + _MS + u0,
            "Policy load not corroborated before trial")

    drift = (w1 - w0) - (m1 - m0)
    jitter = _MS + u0 + u1
    budget = max(0, -drift) + jitter
    # Index 0 is trial start, indices 1..N are raw decisions, N+1 is trial end.
    points = [w0, *events, w1]
    steps = [{"index": i, "drop_ns": a - b}
             for i, (a, b) in enumerate(zip(points, points[1:]), 1) if b < a]
    backward = sum(step["drop_ns"] for step in steps)
    require(backward <= budget, "Supervisor times exceed measured backward clock correction")
    return {
        "anomaly": bool(steps) or abs(drift) > jitter or loaded > w0,
        "monotonic_elapsed_ns": m1 - m0, "wall_elapsed_ns": w1 - w0,
        "wall_minus_monotonic_ns": drift, "jitter_ns": jitter,
        "backward_budget_ns": budget, "backward_ns": backward, "backward_steps": steps,
    }
