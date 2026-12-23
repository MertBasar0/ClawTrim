"""Compare a verified single-use bundle with its private OpenClaw SQLite backup."""
from contextlib import closing
from pathlib import Path
import re
import sqlite3

from . import history_agent
from .enforcement import require
from .history_audit import _canonical
from .history_replay import _inventory, _read


def _snapshot(path):
    # A SQLite backup is self-contained. Never ignore newer committed WAL data
    # or follow a link from a bundle to an unrelated OpenClaw database.
    require(path.resolve() == path and path.is_file()
            and not any(path.with_name(path.name + suffix).exists() for suffix in ("-wal", "-journal")),
            "Missing, linked or uncheckpointed single-use archive")
    info = path.stat()
    return info.st_ino, info.st_ctime_ns, info.st_size


def _rows(db, session):
    return db.execute("""SELECT seq, message_role, event_json, event_zstd, event_utf8_bytes
                         FROM transcript_events WHERE session_id=? AND message_role IS NOT NULL
                         ORDER BY seq""", (session,)).fetchall()


def _check_turn(rows, turn):
    commands = [item["command"] for item in turn["commands"]]
    result = history_agent._transcript_rows(rows, turn, commands, archive=True)
    require(_canonical(result["commands"]) == _canonical(turn["commands"]),
            "Archived command or call ID differs from the evidence")
    return result


def verify_archive(root, report):
    """Read the three complete sessions. Return the number of checked sandbox execs."""
    root = Path(root)
    files = _inventory(root)
    archive = _read(root, "scope")["archive"]
    require(re.fullmatch(r"ct-grant\.[A-Za-z0-9]{8}", archive), "Invalid single-use archive ID")
    path = Path.home() / ".local/share/clawtrim-lab/single" / archive / "openclaw-agent.sqlite"
    stamp = _snapshot(path)
    first, last = report["diagnosis"]
    sessions = [first["session"], report["session"], last["session"]]
    phases = history_agent.SINGLE_PHASES if report["decision"] == "approved" else ("before", "after")
    if "unused" in report:
        phases = ("before", "other", "idle", "after")
    key = _read(root, "approval/decision")["session"]
    checked = 0
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        nodes = db.execute("""SELECT session_key, current_session_id FROM session_nodes
                              ORDER BY session_started_at""").fetchall()
        require([sid for _, sid in nodes] == sessions and nodes[1][0] == key
                and all(re.fullmatch(r"agent:clawtrim:trial-[0-9a-f]{32}", nodes[i][0]) for i in (0, 2))
                and {sid for sid, in db.execute("SELECT DISTINCT session_id FROM transcript_events")} == set(sessions),
                "Wrong OpenClaw archive, session key or session order")
        for entry, label in ((first, "diagnosis-before"), (last, "diagnosis-after")):
            turn = _read(root, label + "-agent")
            proof = _read(root, label + "-verification")
            result = _check_turn(_rows(db, entry["session"]), turn)
            expected = [proof["observations"][name] for name in ("panels", "sources")]
            require(_canonical(result["observation"]) == _canonical(expected),
                    "Archived diagnosis differs from raw observations")
            checked += len(result["commands"])
        rows = _rows(db, report["session"])
        require(len(rows) == 4 * len(phases), "Missing or additional history transcript events")
        for i, stage in enumerate(phases):
            turn = _read(root, stage + "-agent")
            result = _check_turn(rows[4 * i:4 * (i + 1)], turn)
            require(_canonical(result) == _canonical({k: turn[k] for k in result}),
                    "Archived history differs from the measured turn")
            checked += len(result["commands"])
    require(stamp == _snapshot(path) and files == _inventory(root), "Evidence changed during archive audit")
    return checked
