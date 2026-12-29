"""Say so when an agent has chats here that Beehaus does not find.

Agents change the form of their files now and then. Without these sentences nobody would notice.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .sources import chat_source_specs, count_chats

ISSUES_URL = "https://github.com/iterbase-eu/beehaus/issues"
MIN_UNKNOWN = 3
MIN_WITHOUT_TEXT = 5
_ENDING_RE = re.compile(r"\.[a-z0-9]+(?:\.[a-z0-9]+)?$")


def unsearched_chats(registry: dict[str, Any]) -> list[str]:
    """Return a sentence for each agent that has chats here but is not in the settings."""
    in_settings = {source["id"] for source in registry["sources"]}
    missing = [spec for spec in chat_source_specs() if spec["source"]["id"] not in in_settings]
    return [
        f"{spec['agent']} has {_chats(count)} here that Beehaus does not search. Run 'beehaus setup' to add them."
        for spec in missing
        if (count := count_chats(spec["source"]))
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
    unknown = _left_out(db, source, "unknown-chat-form")
    if len(unknown) >= MIN_UNKNOWN:
        endings = sorted({match.group() for path in unknown if (match := _ENDING_RE.search(path.lower()))})
        shown = f" ({', '.join(endings[:3])})" if endings else ""
        notices.append(
            f"{agent} has {_chats(len(unknown))} in a form that this version of Beehaus cannot read{shown}. "
            "An update may help."
        )
    empty = len(_left_out(db, source, "empty-transcript"))
    read = db.execute("SELECT count(*) FROM documents WHERE source_id=?", (source["id"],)).fetchone()[0]
    if empty >= MIN_WITHOUT_TEXT and empty > read:
        notices.append(
            f"{empty:,} of {empty + read:,} {agent} chats had no text that Beehaus could read. "
            f"Their form may have changed. Please report it: {ISSUES_URL}"
        )
    return notices


def _left_out(db: sqlite3.Connection, source: dict[str, Any], reason: str) -> list[str]:
    folder = source["root"].rstrip("/") + "/"
    return [
        path
        for (path,) in db.execute("SELECT path FROM exclusions WHERE reason=?", (reason,))
        if path.startswith(folder)
    ]
