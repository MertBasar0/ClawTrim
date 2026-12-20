"""Filter a model's Grafana findings using its two observations, without an answer key."""
import json


FIELDS = ("dashboard_uid", "panel", "datasource_uid")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return obj


def _text(s):
    return isinstance(s, str) and bool(s.strip()) and not any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _triples(items):
    if not isinstance(items, list) or not all(
        isinstance(row, dict) and set(row) == set(FIELDS) and all(_text(row[k]) for k in FIELDS)
        for row in items
    ):
        raise ValueError("Invalid panel reference")
    return [tuple(row[k] for k in FIELDS) for row in items]


def _item(triple):
    return dict(zip(FIELDS, triple))


def abstain(state):
    return {"state": state, "report": None, "rejected": [], "missing": []}


def verify(raw_text, observations):
    """Keep only observed, unique references to absent UIDs. Never supply a missing claim."""
    if not isinstance(observations, dict) or set(observations) != {"panels", "sources"}:
        return abstain("unavailable")
    sources = observations["sources"]
    if not isinstance(sources, list) or not sources or not all(map(_text, sources)):
        return abstain("unavailable")
    try:
        panels = _triples(observations["panels"])
    except ValueError:
        return abstain("unavailable")
    observed = set(panels)
    live = set(sources)
    if not observed or len(observed) != len(panels) or len(live) != len(sources):
        return abstain("unavailable")
    if not isinstance(raw_text, str):
        return abstain("invalid")
    try:
        text = raw_text.strip()
        if text.startswith("```json") and text.endswith("```"):
            text = text[7:-3].strip()
        raw = json.loads(text, object_pairs_hook=_unique)
        if not isinstance(raw, dict) or set(raw) != {"findings"}:
            return abstain("invalid")
        claims = _triples(raw["findings"])
    except (ValueError, RecursionError):
        return abstain("invalid")

    pending = {item for item in observed if item[2] not in live}
    kept, rejected = [], []
    for item in claims:
        if item not in observed:
            reason = "unobserved"
        elif item[2] in live:
            reason = "source_present"
        elif item not in pending:
            reason = "duplicate"
        else:
            kept.append(_item(item))
            pending.remove(item)
            continue
        rejected.append({"finding": _item(item), "reason": reason})
    return {"state": "incomplete" if pending else "verified", "report": {"findings": kept},
            "rejected": rejected, "missing": [_item(t) for t in sorted(pending)]}
