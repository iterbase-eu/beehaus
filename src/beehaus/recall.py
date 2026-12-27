"""Claude Code UserPromptSubmit recall hook: at most 3 leads, <=2s deadline, never fails prompt."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, TextIO

from .config import config_dir, data_dir, ensure_private_dir, load_config
from .guards import new_untrusted_tag_id, wrap_untrusted
from .policy import with_forgotten
from .redact import redact_text
from .search import _search_db
from .writer import connect

DEADLINE_SECONDS = 2.0
MAX_LEADS = 3
MIN_PROMPT_CHARS = 40
STATE_MAX_AGE_SECONDS = 7 * 86400

_STOPWORDS = frozenset(
    """this that with from have will your what when where which then than they them
    their there about just like need want make sure without should could would also very
    into over under after because between against does doesn only more most some
    such other same each many much been being were says said image http https www com
    file files line lines code the and for are you can how something anything everything
    please thanks right wrong good look looks looking check checking really actually
    allowed read rest working results apply applied session sessions layer restart
    produce producing desired explain detail details plain english understand stuff
    implement create section others think sense there here still already again""".split()
)


def extract_query_tokens(prompt: str) -> list[str]:
    if not isinstance(prompt, str) or len(prompt) < MIN_PROMPT_CHARS or prompt.lstrip().startswith("/"):
        return []
    text = prompt if len(prompt) <= 3000 else prompt[:2000] + " " + prompt[-1000:]
    words = re.findall(r"[A-Za-z][A-Za-z0-9_./-]{3,}", text)
    scores: dict[str, list[int]] = {}
    for w in words:
        lw = w.lower().strip("./-")
        if len(lw) < 4 or lw in _STOPWORDS:
            continue
        score = 1
        if re.search(r"[._/-]|\d", w):
            score += 2
        if re.search(r"[a-z][A-Z]", w):
            score += 2
        if len(lw) >= 8:
            score += 1
        cur = scores.get(lw, [0, 0])
        scores[lw] = [max(cur[0], score), cur[1] + 1]
    if not scores:
        return []
    high = [t for t, v in scores.items() if v[0] >= 3]
    if not high and len(scores) < 3:
        return []
    top = sorted(scores.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))[:8]
    return [t for t, _ in top]


def recall_state_dir(db_dir: Path) -> Path:
    ensure_private_dir(db_dir)
    sdir = db_dir / "recall_state"
    if not sdir.exists():
        try:
            os.mkdir(sdir, 0o700)
        except FileExistsError:
            pass
    os.chmod(sdir, 0o700)
    return sdir


def _session_state_path(db_dir: Path, session_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", session_id or "nosession")[:80]
    return recall_state_dir(db_dir) / f"{safe}.state"


def prune_old_state(
    state_dir: Path,
    *,
    now: float | None = None,
    max_age_seconds: float = STATE_MAX_AGE_SECONDS,
) -> int:
    if not state_dir.is_dir():
        return 0
    cutoff = (time.time() if now is None else now) - max_age_seconds
    removed = 0
    try:
        entries = list(state_dir.iterdir())
    except OSError:
        return 0
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.stat().st_mtime < cutoff:
                entry.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def _append_seen_paths(state_file: Path, paths: list[str]) -> None:
    fd = os.open(state_file, os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(paths) + "\n")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass


def run_recall(
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    cfg_dir: Path | None = None,
    db_dir: Path | None = None,
    deadline_seconds: float = DEADLINE_SECONDS,
) -> int:
    started = time.monotonic()
    deadline = started + max(0.05, float(deadline_seconds))
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    try:
        raw_input = in_stream.read()
        if not raw_input or not raw_input.strip():
            return 0
        event = json.loads(raw_input)
        if not isinstance(event, dict):
            return 0
        prompt = event.get("prompt", "") or ""
        tokens = extract_query_tokens(prompt)
        if not tokens:
            return 0
        if time.monotonic() >= deadline:
            return 0

        cfg = load_config(cfg_dir or config_dir())
        if cfg is None:
            return 0
        target_db_dir = db_dir or data_dir()
        existing_state_dir = target_db_dir / "recall_state"
        if existing_state_dir.is_dir():
            prune_old_state(existing_state_dir)
        db_file = target_db_dir / "index.db"
        if not db_file.exists():
            return 0

        # Query with strict progress handler so SQLite can never exceed the 2-second budget
        query = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in tokens)
        reg = with_forgotten(cfg, target_db_dir)
        db = connect(db_file, write=False, timeout=0.25)
        try:
            db.set_progress_handler(lambda: 1 if time.monotonic() >= deadline else 0, 1000)
            result = _search_db(
                db,
                {"query": query, "syntax": "boolean", "ranking": "hybrid", "limit": 5},
                reg,
            )
        finally:
            db.close()

        if time.monotonic() >= deadline:
            return 0

        hits = result.get("results", [])
        if not hits:
            return 0

        state_file = _session_state_path(target_db_dir, str(event.get("session_id") or "nosession"))
        prune_old_state(state_file.parent)

        seen: set[str] = set()
        if state_file.exists() and not state_file.is_symlink():
            try:
                seen = set(state_file.read_text(encoding="utf-8").splitlines())
            except OSError:
                seen = set()

        fresh = [h for h in hits if h.get("path") and h["path"] not in seen][:MAX_LEADS]
        if not fresh:
            return 0

        try:
            _append_seen_paths(state_file, [h["path"] for h in fresh])
        except OSError:
            pass

        tag_id = new_untrusted_tag_id()
        lines = ["Beehaus recall: possibly relevant past items:"]
        for h in fresh:
            raw_title = redact_text(str(h.get("title") or Path(h["path"]).name))
            raw_title = re.sub(r"[\r\n\u2028\u2029\x85]+", " ", raw_title).strip()
            raw_path = re.sub(r"[\r\n\u2028\u2029\x85]+", " ", str(h["path"]))
            line_no = int(h.get("start_line") or 1)
            safe_lead = wrap_untrusted(f"{raw_title} ({raw_path}:{line_no})", tag_id=tag_id) or ""
            lines.append(f"- {safe_lead}")
        lines.append("These are leads. Use Beehaus search or read for full context.")
        payload = {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": "\n".join(lines),
            }
        }
        out_stream.write(json.dumps(payload) + "\n")
        out_stream.flush()
    except BaseException:
        # Never fail the user's prompt under any circumstances.
        return 0
    return 0
