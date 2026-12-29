"""Say so when an agent has chats here that Beehaus does not find.

Agents change the form of their files now and then. Without these sentences nobody would notice.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .sources import chat_source_specs, count_chats
from .writer import load_remembered_skips

ISSUES_URL = "https://github.com/iterbase-eu/beehaus/issues"
MIN_UNREADABLE = 3
NEWEST = 10
MIN_WITHOUT_TEXT = 5
MIN_BYTES = 4096  # smaller files without text are chats that somebody opened and never used
_ENDING_RE = re.compile(r"\.[a-z0-9]+(?:\.[a-z0-9]+)?$")


def unsearched_chats(registry: dict[str, Any]) -> list[str]:
    """Return a sentence for each agent that has chats here, if nobody was asked about it yet."""
    known = {source["id"] for source in registry["sources"]} | set(registry.get("declined_chats") or ())
    missing = [spec for spec in chat_source_specs() if spec["source"]["id"] not in known]
    return [
        f"{spec['agent']} has {_chats(count)} here that Beehaus does not search. Run 'beehaus setup' to add them."
        for spec in missing
        if (count := count_chats(spec["source"], registry.get("_forgotten")))
    ]


def unreadable_chats(db: sqlite3.Connection, registry: dict[str, Any]) -> list[str]:
    """Return a sentence for each agent whose chats Beehaus could not read at the last refresh."""
    agents = {spec["source"]["id"]: spec["agent"] for spec in chat_source_specs()}
    return [
        sentence
        for source in registry["sources"]
        if source["id"] in agents
        for sentence in _unreadable(db, source, agents[source["id"]])
    ]


def _chats(count: int) -> str:
    return f"{count:,} chat" if count == 1 else f"{count:,} chats"


def _unreadable(db: sqlite3.Connection, source: dict[str, Any], agent: str) -> list[str]:
    notices = []
    unreadable = _left_out(db, source, "unknown-chat-form", "damaged-chat")
    if len(unreadable) >= MIN_UNREADABLE:
        endings = sorted({match.group() for path in unreadable if (match := _ENDING_RE.search(path.lower()))})
        shown = f" ({', '.join(endings[:3])})" if endings else ""
        notices.append(
            f"{agent} has {_chats(len(unreadable))} that this version of Beehaus cannot read{shown}. "
            "An update may help."
        )
    empty, newest = _newest_without_text(db, source)
    if empty >= MIN_WITHOUT_TEXT and empty >= newest - 1:
        notices.append(
            f"Beehaus found no text in {empty} of the {newest} newest {agent} chats. "
            f"Their form may have changed. Please report it: {ISSUES_URL}"
        )
    return notices


def _left_out(db: sqlite3.Connection, source: dict[str, Any], *reasons: str) -> list[str]:
    folder = source["root"].rstrip("/") + "/"
    rows = db.execute("SELECT reason, path FROM exclusions")
    return [path for reason, path in rows if reason in reasons and path.startswith(folder)]


def _newest_without_text(db: sqlite3.Connection, source: dict[str, Any]) -> tuple[int, int]:
    """Return how many of the newest chats have no text, and how many were looked at.

    Only the newest count. If an agent changes its files, all the old chats can still be read.
    """
    folder = source["root"].rstrip("/") + "/"
    with_text = db.execute(
        "SELECT mtime_ns FROM documents WHERE source_id=? ORDER BY mtime_ns DESC LIMIT ?", (source["id"], NEWEST)
    )
    chats = [(modified, True) for (modified,) in with_text]
    skips = load_remembered_skips(dict(db.execute("SELECT key, value FROM meta")))
    for path, entry in skips.items():
        modified, size = entry["sig"][:2]
        if entry["reason"] == "empty-transcript" and size >= MIN_BYTES and path.startswith(folder):
            chats.append((modified, False))
    newest = sorted(chats, reverse=True)[:NEWEST]
    return sum(not has_text for _, has_text in newest), len(newest)
