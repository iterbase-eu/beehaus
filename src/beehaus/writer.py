"""Transactional incremental SQLite FTS5 indexing with exclusive write lock and secret redaction."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
import datetime
import errno
import fcntl
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote_from_bytes
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable

import beehaus as _beehaus
from .config import ensure_private_dir, has_symlink_component, has_unsafe_path_chars, require_fts5
from .extract import (
    BASE_FILE_TIMEOUT_SECONDS,
    BinaryFileError,
    FirstBytes,
    LeftOutChat,
    ProcessingTimeout,
    READ_DOCUMENT_MAX_BYTES,
    extract,
    extract_from_binary_stream,
    file_time_limit,
    file_timeout_for,
    reset_extract_caches,
)
from .policy import (
    compile_forgotten,
    compile_registry,
    is_forgotten,
    load_forgotten,
    policy,
    preferred_form,
    with_forgotten,
)
from .redact import redact_text
from .sources import is_valid_utf8_str, safe_utf8_str, walk_source
from .zstd import ZstdError

REFRESH_FILE_TIMEOUT_SECONDS = BASE_FILE_TIMEOUT_SECONDS
REMEMBERED_RETRY_SECONDS = 24.0 * 3600.0
SLOW_SECONDS = 1.0  # a file that took longer waits SLOW_WAIT times as long before it is read again
SLOW_WAIT = 20.0

SKIPPED_EXCLUSION_REASONS = frozenset({
    "invalid-filename",
    "unreadable",
    "special-file",
    "walk-error",
    "file-timeout",
    "file-memory",
    "file-error",
    "binary-nul",
    "file-too-large",
    "damaged-chat",
    "unknown-chat-form",
})
UNREADABLE_REASONS = {BinaryFileError: "binary-nul", ZstdError: "damaged-chat", LeftOutChat: "left-out-chat"}
# Reading these files again gives the same result until they change, so a refresh leaves them alone.
SETTLED_REASONS = frozenset({"empty-transcript", *UNREADABLE_REASONS.values()})

CHUNK_CHARS = 3500
CHUNK_OVERLAP = 400
CHUNK_SPLIT_WINDOW = 900
FTS_DDL = (
    "CREATE VIRTUAL TABLE chunks_fts USING fts5("
    "body, content='chunks', content_rowid='id', tokenize='unicode61 remove_diacritics 2')"
)
DOCS_FTS_DDL = (
    "CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5("
    "path_text, title, headings, tokenize='unicode61 remove_diacritics 2')"
)

_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_PATH_SPLIT_RE = re.compile(r"[/\\._-]+")


class WriterBusyError(RuntimeError):
    """Raised when another Beehaus writer already holds the index lock."""


def timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def path_to_text(path: str | Path | None) -> str:
    return _PATH_SPLIT_RE.sub(" ", str(path or "")).strip()


def _join_headings(headings: Any) -> str:
    seen: set[str] = set()
    out: list[str] = []
    for heading in headings:
        if heading and heading not in seen:
            seen.add(heading)
            out.append(heading)
    return "\n".join(out)


def sqlite_readonly_uri(path: str | Path) -> str:
    """Build a properly percent-encoded SQLite read-only file: URI for any filesystem path."""
    abs_path = os.path.normpath(os.path.abspath(str(path)))
    if abs_path.startswith("//"):
        abs_path = "/" + abs_path.lstrip("/")
    encoded = quote_from_bytes(os.fsencode(abs_path), safe=b"/")
    return f"file:{encoded}?mode=ro"


def connect(path: str | Path, write: bool = False, *, timeout: float = 5.0) -> sqlite3.Connection:
    if write:
        target = Path(path)
        if not target.exists() and not target.is_symlink():
            try:
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                os.fchmod(fd, 0o600)
                os.close(fd)
            except OSError:
                pass
        conn = sqlite3.connect(str(path), timeout=timeout)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        try:
            conn.execute("PRAGMA secure_delete = ON")
        except sqlite3.Error:
            pass
        return conn
    return sqlite3.connect(sqlite_readonly_uri(path), uri=True, timeout=timeout)


def create_schema(db: sqlite3.Connection) -> None:
    db.executescript(
        f"""
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE documents(
            id INTEGER PRIMARY KEY,
            path TEXT UNIQUE,
            source_id TEXT,
            kind TEXT,
            title TEXT,
            mtime_ns INTEGER,
            sha256 TEXT,
            visibility TEXT,
            size_bytes INTEGER,
            dev INTEGER,
            ino INTEGER,
            extracted_sha256 TEXT,
            policy_version INTEGER
        );
        CREATE TABLE chunks(
            id INTEGER PRIMARY KEY,
            document_id INTEGER,
            ordinal INTEGER,
            body TEXT,
            start_line INTEGER,
            end_line INTEGER,
            section_heading TEXT,
            said_ns INTEGER
        );
        {FTS_DDL};
        {DOCS_FTS_DDL};
        CREATE TABLE exclusions(reason TEXT, path TEXT);
        CREATE TABLE source_status(
            source_id TEXT PRIMARY KEY,
            status TEXT,
            checked_at TEXT,
            observed_files INTEGER,
            error_count INTEGER
        );
        CREATE INDEX documents_path ON documents(path);
        CREATE INDEX documents_source ON documents(source_id, kind);
        CREATE INDEX documents_sha256 ON documents(sha256);
        CREATE INDEX documents_mtime ON documents(mtime_ns DESC);
        CREATE INDEX chunks_document ON chunks(document_id, ordinal);
        """
    )


def is_external_fts(db: sqlite3.Connection) -> bool:
    row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='chunks_fts'").fetchone()
    return bool(row and row[0] and "content='chunks'" in row[0])


def delete_fts_rows(db: sqlite3.Connection, rows: list[tuple[int, str]]) -> None:
    if not rows:
        return
    if is_external_fts(db):
        db.executemany("INSERT INTO chunks_fts(chunks_fts, rowid, body) VALUES('delete', ?, ?)", rows)
    else:
        db.executemany("DELETE FROM chunks_fts WHERE rowid=?", [(row[0],) for row in rows])


def delete_doc_fts(db: sqlite3.Connection, document_id: int) -> None:
    db.execute("DELETE FROM docs_fts WHERE rowid=?", (document_id,))


def upsert_doc_fts(
    db: sqlite3.Connection,
    document_id: int,
    path: str,
    title: str,
    headings_text: str | None = None,
) -> None:
    if headings_text is None:
        rows = db.execute(
            "SELECT section_heading FROM chunks WHERE document_id=? AND section_heading IS NOT NULL "
            "AND section_heading != '' ORDER BY ordinal",
            (document_id,),
        ).fetchall()
        headings_text = _join_headings(row[0] for row in rows)
    db.execute("DELETE FROM docs_fts WHERE rowid=?", (document_id,))
    db.execute(
        "INSERT INTO docs_fts(rowid, path_text, title, headings) VALUES(?,?,?,?)",
        (document_id, path_to_text(path), title or "", headings_text),
    )


def chunk_text(
    text: str,
    max_chars: int = CHUNK_CHARS,
    overlap_chars: int = CHUNK_OVERLAP,
    track_headings: bool = True,
) -> list[tuple[str, int, int, str]]:
    """Slice extracted text into fence-safe, heading-aware overlapping chunks."""
    if not text:
        return []
    lines = text.splitlines(keepends=True)
    line_starts: list[int] = []
    line_ends: list[int] = []
    in_fence_before: list[bool] = []
    in_fence_after: list[bool] = []
    is_heading: list[bool] = []
    is_blank: list[bool] = []
    heading_at_line: list[str] = []

    pos = 0
    fence_char: str | None = None
    fence_len = 0
    stack: list[tuple[int, str]] = []
    for line in lines:
        lstart = pos
        lend = pos + len(line)
        pos = lend
        raw = line.rstrip("\r\n")
        before = fence_char is not None
        heading_here = False

        fm = _FENCE_RE.match(raw)
        if fm:
            marker, rest = fm.group(1), fm.group(2)
            ch, flen = marker[0], len(marker)
            if fence_char is None:
                if not (ch == "`" and "`" in rest):
                    fence_char, fence_len = ch, flen
            elif ch == fence_char and flen >= fence_len and not rest.strip():
                fence_char, fence_len = None, 0
        elif track_headings and not before:
            hm = _HEADING_RE.match(raw)
            if hm:
                level = len(hm.group(1))
                label = "#" * level + " " + hm.group(2).strip()
                while stack and stack[-1][0] >= level:
                    stack.pop()
                stack.append((level, label))
                heading_here = True

        after = fence_char is not None
        line_starts.append(lstart)
        line_ends.append(lend)
        in_fence_before.append(before)
        in_fence_after.append(after)
        is_heading.append(heading_here)
        is_blank.append(raw == "" and line.endswith("\n"))
        heading_at_line.append(" > ".join(h for _, h in stack))

    n = len(text)
    if n <= max_chars:
        last_idx = n - 2 if text.endswith("\n") and n > 1 else n - 1
        end_line = 1 + text.count("\n", 0, last_idx)
        heading = heading_at_line[min(len(heading_at_line) - 1, end_line - 1)] if heading_at_line else ""
        return [(text, 1, end_line, heading)]

    out: list[tuple[str, int, int, str]] = []
    start = 0
    nl_pos = 0
    nl_count = 0
    while start < n:
        end = min(n, start + max_chars)
        if end < n:
            window_lo = max(start + 1, end - CHUNK_SPLIT_WINDOW)
            chosen: int | None = None
            if track_headings:
                lo_s = bisect_left(line_starts, window_lo)
                hi_s = bisect_right(line_starts, end)
                for idx in range(hi_s - 1, lo_s - 1, -1):
                    if is_heading[idx] and not in_fence_before[idx]:
                        chosen = line_starts[idx]
                        break
            if chosen is None:
                lo_e = bisect_left(line_ends, window_lo)
                hi_e = bisect_right(line_ends, end)
                for idx in range(hi_e - 1, lo_e - 1, -1):
                    if idx > 0 and is_blank[idx] and not in_fence_before[idx] and not in_fence_after[idx]:
                        chosen = line_ends[idx]
                        break
                if chosen is None:
                    for idx in range(hi_e - 1, lo_e - 1, -1):
                        if lines[idx].endswith("\n") and not in_fence_after[idx]:
                            chosen = line_ends[idx]
                            break
            if chosen is None:
                nl = text.rfind("\n", max(start, window_lo - 1), end)
                if nl != -1 and nl + 1 > start:
                    chosen = nl + 1
            if chosen is not None:
                end = chosen
        body = text[start:end]
        if start > nl_pos:
            nl_count += text.count("\n", nl_pos, start)
            nl_pos = start
        start_line = 1 + nl_count
        last_idx = end - 2 if body.endswith("\n") and end - 1 > start else end - 1
        end_line = start_line + text.count("\n", start, last_idx)
        heading = heading_at_line[min(len(heading_at_line) - 1, end_line - 1)] if heading_at_line else ""
        out.append((body, start_line, end_line, heading))
        if end >= n:
            break
        start = end - _repeated(body, overlap_chars)
    return out


def _repeated(body: str, overlap_chars: int = CHUNK_OVERLAP) -> int:
    """Return how many characters at the end of a passage are also the beginning of the next one."""
    start = max(1, len(body) - overlap_chars)
    newline = body.find("\n", start, max(start, len(body) - 80))
    return len(body) - (start if newline == -1 else newline + 1)


def lines_from_passages(
    db: sqlite3.Connection, document_id: int, offset: int, limit: int
) -> tuple[list[str], int] | None:
    """Return limit lines of an indexed text from line offset on, and how many lines the whole text has.

    Only the passages with these lines are loaded. None means that the passages do not fit together.
    Hold a transaction if somebody may write to the index meanwhile.
    """
    last = db.execute(
        "SELECT start_line, body FROM chunks WHERE document_id=? ORDER BY ordinal DESC LIMIT 1", (document_id,)
    ).fetchone()
    # The last passage that starts before a line has the beginning of that line.
    rows = db.execute(
        "SELECT start_line, body FROM chunks WHERE document_id=? AND start_line<? AND ordinal>="
        "(SELECT coalesce(max(ordinal), 0) FROM chunks WHERE document_id=? AND start_line<?) ORDER BY ordinal",
        (document_id, offset + limit, document_id, offset),
    ).fetchall()
    if not rows:
        return None
    text = [rows[0][1]]
    for (_, before), (_, body) in zip(rows, rows[1:]):
        repeated = _repeated(before)
        if not body.startswith(before[len(before) - repeated :]):
            return None
        text.append(body[repeated:])
    first = offset - rows[0][0]
    return "".join(text).split("\n")[first : first + limit], last[0] + last[1].count("\n")


def newest_time(times: list[tuple[int, int]], start_line: int, end_line: int) -> int:
    """The newest time in these lines of a chat, so that "since" never misses a word. 0 means that nobody knows."""
    first = max(bisect_right(times, (start_line, 2**63)) - 1, 0)
    return max((when for _, when in times[first : bisect_right(times, (end_line, 2**63))]), default=0)


def migrate(db: sqlite3.Connection) -> None:
    names = {row[1] for row in db.execute("PRAGMA table_info(documents)")}
    for name, declaration in (
        ("size_bytes", "INTEGER"),
        ("dev", "INTEGER"),
        ("ino", "INTEGER"),
        ("extracted_sha256", "TEXT"),
        ("policy_version", "INTEGER"),
    ):
        if name not in names:
            db.execute("ALTER TABLE documents ADD COLUMN " + name + " " + declaration)
    chunk_cols = {row[1] for row in db.execute("PRAGMA table_info(chunks)")}
    for name, declaration in (
        ("start_line", "INTEGER"),
        ("end_line", "INTEGER"),
        ("section_heading", "TEXT"),
        ("said_ns", "INTEGER"),
    ):
        if name not in chunk_cols:
            db.execute("ALTER TABLE chunks ADD COLUMN " + name + " " + declaration)
    fts_row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='chunks_fts'").fetchone()
    fts_sql = fts_row[0] if fts_row and fts_row[0] else ""
    if fts_sql and ("content='chunks'" not in fts_sql or "remove_diacritics 2" not in fts_sql):
        db.execute("DROP TABLE chunks_fts")
        db.execute(FTS_DDL)
        db.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('rebuild')")
    docs_fts_row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='docs_fts'").fetchone()
    docs_fts_sql = docs_fts_row[0] if docs_fts_row and docs_fts_row[0] else ""
    if not docs_fts_sql or "remove_diacritics 2" not in docs_fts_sql:
        if docs_fts_sql:
            db.execute("DROP TABLE docs_fts")
        db.execute(DOCS_FTS_DDL)
        docs_rows = db.execute("SELECT id, path, title FROM documents").fetchall()
        if docs_rows:
            by_doc: dict[int, list[str]] = {}
            for doc_id, heading in db.execute(
                "SELECT document_id, section_heading FROM chunks "
                "WHERE section_heading IS NOT NULL AND section_heading != '' "
                "ORDER BY document_id, ordinal"
            ):
                by_doc.setdefault(doc_id, []).append(heading)
            db.executemany(
                "INSERT INTO docs_fts(rowid, path_text, title, headings) VALUES(?,?,?,?)",
                [
                    (doc_id, path_to_text(path), title or "", _join_headings(by_doc.get(doc_id, ())))
                    for doc_id, path, title in docs_rows
                ],
            )
    db.execute("CREATE INDEX IF NOT EXISTS chunks_document ON chunks(document_id, ordinal)")
    db.execute("CREATE INDEX IF NOT EXISTS documents_sha256 ON documents(sha256)")
    db.execute("CREATE INDEX IF NOT EXISTS documents_mtime ON documents(mtime_ns DESC)")
    db.execute(
        "CREATE TABLE IF NOT EXISTS source_status("
        "source_id TEXT PRIMARY KEY, status TEXT, checked_at TEXT, observed_files INTEGER, error_count INTEGER)"
    )


def use_wal(db: sqlite3.Connection) -> None:
    try:
        mode = db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    except sqlite3.OperationalError as error:
        mode = str(error)
    if mode != "wal":
        print(f"beehaus: journal_mode stays {mode}; searches may wait on this run", file=sys.stderr)
    db.execute("PRAGMA journal_size_limit=67108864")


def remove_chunks(db: sqlite3.Connection, document_id: int) -> None:
    rows = db.execute("SELECT id, body FROM chunks WHERE document_id=?", (document_id,)).fetchall()
    delete_fts_rows(db, rows)
    db.execute("DELETE FROM chunks WHERE document_id=?", (document_id,))


def _hash_binary_stream(stream: Any) -> str:
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def raw_hash(path: str | Path) -> str:
    with Path(path).open("rb") as stream:
        return _hash_binary_stream(stream)


def open_file_nofollow_under_root(path: Path, source_root: str | None = None) -> int:
    """Open a file once without following symlinks in the leaf or any intermediate directory below source_root."""
    leaf_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    if not source_root or not hasattr(os, "O_DIRECTORY"):
        return os.open(path, leaf_flags)
    norm_root = os.path.normpath(os.path.abspath(source_root))
    norm_path = os.path.normpath(os.path.abspath(str(path)))
    prefix = "/" if norm_root == "/" else norm_root.rstrip("/") + "/"
    if not norm_path.startswith(prefix):
        return os.open(path, leaf_flags)
    rel_parts = [part for part in norm_path[len(prefix) :].split("/") if part]
    if not rel_parts:
        return os.open(path, leaf_flags)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    cur_fd = os.open(norm_root, dir_flags)
    try:
        for seg in rel_parts[:-1]:
            nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        return os.open(rel_parts[-1], leaf_flags, dir_fd=cur_fd)
    finally:
        os.close(cur_fd)


def _cleanup_stale_shadow_files(directory: Path, *, keep: str | None = None) -> None:
    """Delete stale index.next.* shadow files while the caller holds writer.lock."""
    keep_name = Path(keep).name if keep else None
    try:
        entries = list(directory.iterdir())
    except OSError:
        return
    for entry in entries:
        name = entry.name
        if not name.startswith("index.next."):
            continue
        if keep_name and (name == keep_name or name.startswith(keep_name + "-")):
            continue
        if not entry.is_symlink() and entry.is_file():
            try:
                entry.unlink()
            except OSError:
                pass


def _checkpoint_wal_truncate(
    db: sqlite3.Connection,
    *,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Run PRAGMA wal_checkpoint(TRUNCATE), retrying up to timeout_seconds until complete."""
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))
    last_busy, last_log, last_ckpt = 1, 0, 0
    last_err: str | None = None
    prev_busy_ms: int | None = None
    try:
        row_bt = db.execute("PRAGMA busy_timeout").fetchone()
        if row_bt is not None:
            prev_busy_ms = int(row_bt[0])
        db.execute("PRAGMA busy_timeout = 50")
    except sqlite3.Error:
        prev_busy_ms = None
    try:
        while True:
            try:
                row = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                if row is None:
                    return {"checkpoint_complete": True, "busy": 0, "log": 0, "checkpointed": 0, "warning": None}
                busy, log, ckpt = int(row[0]), int(row[1]), int(row[2])
                last_busy, last_log, last_ckpt, last_err = busy, log, ckpt, None
                if busy == 0 and (log <= 0 or ckpt >= log):
                    return {
                        "checkpoint_complete": True,
                        "busy": busy,
                        "log": log,
                        "checkpointed": ckpt,
                        "warning": None,
                    }
            except sqlite3.Error as err:
                last_err = str(err)
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
    finally:
        if prev_busy_ms is not None:
            try:
                db.execute(f"PRAGMA busy_timeout = {prev_busy_ms}")
            except sqlite3.Error:
                pass
    detail = f" ({last_err})" if last_err else f" (busy={last_busy}, log={last_log}, checkpointed={last_ckpt})"
    warning = (
        f"WAL checkpoint did not complete within {timeout_seconds:g}s{detail}; "
        "old text may still remain on disk in the WAL file until the next refresh."
    )
    return {
        "checkpoint_complete": False,
        "busy": last_busy,
        "log": last_log,
        "checkpointed": last_ckpt,
        "warning": warning,
    }


def _secure_purge_fts_and_vacuum(
    db: sqlite3.Connection,
    *,
    checkpoint_timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Rebuild/optimize FTS indexes and vacuum/truncate WAL so deleted bytes leave disk."""
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "chunks_fts" in tables:
        if is_external_fts(db):
            db.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('rebuild')")
        else:
            db.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('optimize')")
    if "docs_fts" in tables:
        db.execute("INSERT INTO docs_fts(docs_fts) VALUES('optimize')")
    db.commit()
    db.execute("PRAGMA secure_delete = ON")
    db.execute("VACUUM")
    return _checkpoint_wal_truncate(db, timeout_seconds=checkpoint_timeout_seconds)


def _strip_forgotten_timeout_meta(
    db: sqlite3.Connection,
    forgotten_set: frozenset[str],
    matcher: Any,
) -> None:
    """Remove forgotten paths from the remembered timeout_files metadata entry."""
    row_tf = db.execute("SELECT value FROM meta WHERE key='timeout_files'").fetchone()
    if not row_tf or not row_tf[0]:
        return
    try:
        tf_map = json.loads(row_tf[0])
    except ValueError:
        return
    if not isinstance(tf_map, dict):
        return
    cleaned_tf = {
        k: v
        for k, v in tf_map.items()
        if not is_forgotten(k, forgotten_set, already_real=True, matcher=matcher)
    }
    if len(cleaned_tf) != len(tf_map):
        db.execute(
            "INSERT OR REPLACE INTO meta VALUES ('timeout_files', ?)",
            (json.dumps(cleaned_tf),),
        )


def _strip_forgotten_from_db(
    db: sqlite3.Connection,
    forgotten_set: frozenset[str],
    *,
    target_path: str | None = None,
) -> tuple[int, int, int]:
    """Delete rows matching forgotten_set and return (removed_docs, removed_excl, target_docs)."""
    if not forgotten_set:
        return 0, 0, 0
    matcher = compile_forgotten(forgotten_set)
    target_matcher = compile_forgotten(frozenset({target_path})) if target_path else None
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    removed_docs = 0
    target_docs = 0
    removed_excl = 0
    if "documents" in tables:
        matched_docs: list[int] = []
        for doc_id, doc_path in db.execute("SELECT id, path FROM documents"):
            matched = is_forgotten(
                doc_path,
                forgotten_set,
                already_real=True,
                matcher=matcher,
                is_dir=False,
            )
            if matched:
                matched_docs.append(doc_id)
                if target_matcher is not None and target_matcher.matches(
                    doc_path, already_real=True, is_dir=False
                ):
                    target_docs += 1
        for doc_id in matched_docs:
            if "chunks" in tables:
                remove_chunks(db, doc_id)
            if "docs_fts" in tables:
                delete_doc_fts(db, doc_id)
            db.execute("DELETE FROM documents WHERE id=?", (doc_id,))
        removed_docs = len(matched_docs)
    if "exclusions" in tables:
        matched_excl = [
            row[0]
            for row in db.execute("SELECT rowid, path FROM exclusions")
            if is_forgotten(row[1], forgotten_set, already_real=True, matcher=matcher)
        ]
        if matched_excl:
            db.executemany(
                "DELETE FROM exclusions WHERE rowid=?",
                [(rid,) for rid in matched_excl],
            )
        removed_excl = len(matched_excl)
    if "meta" in tables:
        _strip_forgotten_timeout_meta(db, forgotten_set, matcher)
    if target_matcher is None:
        target_docs = removed_docs
    return removed_docs, removed_excl, target_docs


def signature(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_mtime_ns, info.st_size, info.st_dev, info.st_ino


def _is_other_file(now: os.stat_result, before: os.stat_result, may_grow: bool) -> bool:
    """Return True if a file changed while it was read. An agent may add lines to a chat meanwhile."""
    if may_grow:
        return (now.st_dev, now.st_ino) != (before.st_dev, before.st_ino) or now.st_size < before.st_size
    return signature(now) != signature(before)


def _write_progress(directory: Path, done: int) -> None:
    directory = ensure_private_dir(directory)
    progress_path = directory / "refresh.progress.json"
    fd, tmp = tempfile.mkstemp(prefix=".progress.", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"pid": os.getpid(), "done": done, "updated_at": time.time()}, handle)
            handle.write("\n")
        os.replace(tmp, progress_path)
    except OSError:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _clear_progress(directory: Path) -> None:
    progress_path = directory / "refresh.progress.json"
    try:
        progress_path.unlink()
    except OSError:
        pass


def read_progress(directory: str | Path) -> int:
    progress_path = Path(directory) / "refresh.progress.json"
    try:
        data = json.loads(progress_path.read_text(encoding="utf-8"))
        done = data.get("done", 0)
        return int(done) if isinstance(done, int) and done >= 0 else 0
    except (OSError, ValueError):
        return 0


def load_remembered_skips(previous: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Load remembered slow and NUL-binary file records from meta['timeout_files']."""
    raw = previous.get("timeout_files")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k, v in parsed.items():
        if not isinstance(k, str):
            continue
        if isinstance(v, dict) and isinstance(v.get("sig"), list) and len(v["sig"]) == 4:
            try:
                out[k] = {
                    "sig": [int(x) for x in v["sig"]],
                    "reason": str(v.get("reason") or "file-timeout"),
                    "timeout": float(v.get("timeout", 0.0)),
                    "recorded_at": float(v.get("recorded_at", 0.0)),
                    "version": str(v.get("version") or ""),
                }
            except (TypeError, ValueError):
                continue
        elif isinstance(v, list) and len(v) == 5:
            try:
                out[k] = {
                    "sig": [int(v[0]), int(v[1]), int(v[2]), int(v[3])],
                    "reason": "file-timeout",
                    "timeout": float(v[4]),
                    "recorded_at": 0.0,
                    "version": "",
                }
            except (TypeError, ValueError):
                continue
    return out


def _should_skip_remembered(
    entry: dict[str, Any] | None,
    current_sig: tuple[int, int, int, int],
    current_timeout: float,
    *,
    now_epoch: float,
    retry_remembered: bool,
) -> bool:
    """Return True if this refresh should leave out a remembered file: slow, unreadable or without text."""
    if entry is None or (retry_remembered and entry.get("reason") != "empty-transcript"):
        return False
    if tuple(entry["sig"]) != current_sig:
        return entry.get("reason") in ("file-timeout", "file-memory") and _still_waits(entry, now_epoch)
    if entry.get("version") != _beehaus.__version__:
        return False
    age = now_epoch - float(entry.get("recorded_at", 0.0))
    if age < 0 or age >= REMEMBERED_RETRY_SECONDS:
        return False
    if entry.get("reason") in ("file-timeout", "file-memory"):
        return current_timeout <= float(entry.get("timeout", 0.0)) + 1e-6
    return entry.get("reason") in SETTLED_REASONS


def _still_waits(entry: dict[str, Any], now_epoch: float) -> bool:
    """Return True if a file took so long that it is not read again yet, although it changed."""
    seconds, age = entry["timeout"], now_epoch - entry["recorded_at"]
    return entry["version"] == _beehaus.__version__ and seconds > SLOW_SECONDS and 0 <= age < seconds * SLOW_WAIT


def _make_remembered_entry(
    sig: tuple[int, int, int, int],
    reason: str,
    timeout: float,
    now_epoch: float,
) -> dict[str, Any]:
    """Build a serializable remembered-skip metadata entry."""
    return {
        "sig": list(sig),
        "reason": reason,
        "timeout": float(timeout),
        "recorded_at": float(now_epoch),
        "version": _beehaus.__version__,
    }


def _is_in_index(db: sqlite3.Connection, key: str | None, seen: set[str]) -> bool:
    """Return True if this refresh has seen the file and there is a chat in it."""
    return key in seen and db.execute("SELECT 1 FROM documents WHERE path=?", (key,)).fetchone() is not None


def update_database(
    db: sqlite3.Connection,
    registry: dict[str, Any],
    *,
    extract_fn: Callable[[Path, str], tuple[str, str]] = extract,
    walk_fn: Callable[[dict[str, Any], dict[str, Any]], tuple[list[Path], list[tuple[str, str]]]] = walk_source,
    policy_fn: Callable[[str | Path, dict[str, Any]], dict[str, Any]] = policy,
    progress_cb: Callable[[int], None] | None = None,
    file_timeout_seconds: float | None = None,
    retry_remembered: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    now = timestamp()
    now_epoch = time.time() if now_ts is None else float(now_ts)
    previous = dict(db.execute("SELECT key, value FROM meta"))
    prev_remembered = load_remembered_skips(previous)
    new_remembered: dict[str, dict[str, Any]] = {}
    stats = {
        "added": 0,
        "changed": 0,
        "removed": 0,
        "forgotten_removed": 0,
        "replacements": 0,
        "metadata_updates": 0,
        "unchanged": 0,
    }
    empty = db.execute("SELECT id, body FROM chunks WHERE body=''").fetchall()
    delete_fts_rows(db, empty)
    db.execute("DELETE FROM chunks WHERE body=''")
    stats["empty_chunks_removed"] = len(empty)

    existing = {
        row[1]: row
        for row in db.execute(
            "SELECT d.id, d.path, d.source_id, d.kind, d.mtime_ns, d.size_bytes, d.dev, d.ino, d.sha256, "
            "d.extracted_sha256, d.visibility, d.policy_version, "
            "(SELECT c.said_ns FROM chunks c WHERE d.kind NOT IN ('doc', 'concept') AND c.document_id=d.id AND c.ordinal=0) "
            "FROM documents d"
        )
    }
    seen: set[str] = set()
    exclusions: list[tuple[str, str]] = []
    failures: dict[str, list[str]] = {}
    reset_extract_caches()
    processed_total = 0
    use_default_policy = policy_fn is policy
    compiled = compile_registry(registry) if use_default_policy else None
    fmatcher = compile_forgotten(registry.get("_forgotten")) if use_default_policy else None
    trusted_walk = use_default_policy and walk_fn is walk_source

    for source in registry["sources"]:
        stored_root = safe_utf8_str(os.path.normpath(os.path.abspath(str(source["root"]))))
        if walk_fn is walk_source:
            paths, excluded = walk_source(source, registry, compiled=compiled, forgotten_matcher=fmatcher)
        else:
            paths, excluded = walk_fn(source, registry)
        exclusions.extend(excluded)
        bad = [
            path
            for reason, path in excluded
            if reason in {"missing-root", "root-moved", "invalid-root", "walk-error", "unreadable"}
        ]
        observed = 0
        if source.get("transcript"):
            paths = sorted(paths, key=lambda item: preferred_form(str(item)) is not None)
        for path in paths:
            path = Path(path)
            key = str(path) if trusted_walk else str(path.absolute())
            if not is_valid_utf8_str(key) or has_unsafe_path_chars(key):
                exclusions.append(("invalid-filename", safe_utf8_str(key)))
                continue
            if not trusted_walk:
                verdict = policy_fn(key, registry)
                if not verdict["ok"] or verdict.get("source_id") != source["id"]:
                    continue
            if source.get("transcript") and _is_in_index(db, preferred_form(key), seen):
                continue  # the agent goes on in the other file, and that one has the whole chat
            seen.add(key)
            observed += 1
            old = existing.get(key)
            current_sig: tuple[int, int, int, int] | None = None
            current_timeout: float = (
                float(file_timeout_seconds)
                if file_timeout_seconds is not None
                else REFRESH_FILE_TIMEOUT_SECONDS
            )

            def _process_one_file() -> None:
                nonlocal processed_total, current_sig, current_timeout
                linfo = os.lstat(path)
                if stat.S_ISLNK(linfo.st_mode):
                    exclusions.append(("symlink", safe_utf8_str(key)))
                    if old:
                        remove_chunks(db, old[0])
                        delete_doc_fts(db, old[0])
                        db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                        stats["removed"] += 1
                    return
                if not stat.S_ISREG(linfo.st_mode):
                    exclusions.append(("special-file", safe_utf8_str(key)))
                    if old:
                        remove_chunks(db, old[0])
                        delete_doc_fts(db, old[0])
                        db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                        stats["removed"] += 1
                    return
                if trusted_walk and fmatcher is not None and fmatcher.matches(key, already_real=True, stat_result=linfo):
                    exclusions.append(("operator-forgotten", safe_utf8_str(key)))
                    if old:
                        remove_chunks(db, old[0])
                        delete_doc_fts(db, old[0])
                        db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                        stats["removed"] += 1
                        stats["forgotten_removed"] += 1
                    return
                current_sig = signature(linfo)
                is_transcript = bool(source.get("transcript"))
                if not is_transcript and linfo.st_size > READ_DOCUMENT_MAX_BYTES:
                    exclusions.append(("file-too-large", safe_utf8_str(key)))
                    if old:
                        remove_chunks(db, old[0])
                        delete_doc_fts(db, old[0])
                        db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                        stats["removed"] += 1
                    return
                current_timeout = (
                    float(file_timeout_seconds)
                    if file_timeout_seconds is not None
                    else file_timeout_for(path, linfo.st_size)
                )
                cached_skip = prev_remembered.get(key)
                if _should_skip_remembered(
                    cached_skip,
                    current_sig,
                    current_timeout,
                    now_epoch=now_epoch,
                    retry_remembered=retry_remembered,
                ):
                    assert cached_skip is not None
                    new_remembered[key] = cached_skip
                    exclusions.append((cached_skip["reason"], safe_utf8_str(key)))
                    return
                waits = False
                if cached_skip and cached_skip["reason"] == "slow-chat" and _still_waits(cached_skip, now_epoch):
                    new_remembered[key] = cached_skip
                    waits = not retry_remembered
                resolved: Path | None = None
                if not trusted_walk:
                    resolved = path.resolve(strict=True)
                    resolved_policy = policy_fn(resolved, registry)
                    if not resolved_policy["ok"] or resolved_policy.get("source_id") != source["id"]:
                        exclusions.append(("resolved-path-excluded", safe_utf8_str(key)))
                        if old:
                            remove_chunks(db, old[0])
                            delete_doc_fts(db, old[0])
                            db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                            stats["removed"] += 1
                        return
                same_signature = old is not None and tuple(old[4:8]) == current_sig
                same_identity = old is not None and old[2] == source["id"] and old[3] == source["kind"]
                same_policy = old is not None and old[11] == registry["policy_version"]
                # A chat without dates was written by an older version, and that one may have cut it off.
                has_dates = not is_transcript or (old is not None and old[12] is not None)
                visibility = source.get("visibility", "private")
                if (same_signature or waits) and same_identity and same_policy and old[9] is not None and has_dates:
                    if old[10] != visibility:
                        db.execute("UPDATE documents SET visibility=? WHERE id=?", (visibility, old[0]))
                        stats["metadata_updates"] += 1
                    else:
                        stats["unchanged"] += 1
                    processed_total += 1
                    if progress_cb and processed_total % 25 == 0:
                        progress_cb(processed_total)
                    return

                # Open ONCE without following links, verify type and place after open,
                # then hash and extract from that exact same file descriptor.
                try:
                    fd = open_file_nofollow_under_root(path, stored_root if trusted_walk else None)
                except OSError as err:
                    if err.errno in (errno.ELOOP, errno.ENOTDIR):
                        exclusions.append(("symlink", safe_utf8_str(key)))
                        if old:
                            remove_chunks(db, old[0])
                            delete_doc_fts(db, old[0])
                            db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                            stats["removed"] += 1
                        return
                    raise

                with os.fdopen(fd, "rb", buffering=0) as file:
                    info = os.fstat(file.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        exclusions.append(("special-file", safe_utf8_str(key)))
                        if old:
                            remove_chunks(db, old[0])
                            delete_doc_fts(db, old[0])
                            db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                            stats["removed"] += 1
                        return
                    # Verify place after opening: no symlink components and inode matches path
                    if trusted_walk and has_symlink_component(key):
                        exclusions.append(("symlink", safe_utf8_str(key)))
                        if old:
                            remove_chunks(db, old[0])
                            delete_doc_fts(db, old[0])
                            db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                            stats["removed"] += 1
                        return
                    cur_lstat = os.lstat(path)
                    if stat.S_ISLNK(cur_lstat.st_mode) or (cur_lstat.st_dev, cur_lstat.st_ino) != (info.st_dev, info.st_ino):
                        raise OSError("source changed while opening")
                    if resolved is not None and path.resolve(strict=True) != resolved:
                        raise OSError("source changed while opening")

                    current_sig = signature(info)
                    current_timeout = (
                        float(file_timeout_seconds)
                        if file_timeout_seconds is not None
                        else file_timeout_for(path, info.st_size)
                    )
                    t_file_start = time.monotonic()
                    times: list[tuple[int, int]] = []
                    with file_time_limit(current_timeout):
                        first_bytes = FirstBytes(file, info.st_size)
                        stream = io.BufferedReader(first_bytes, 1024 * 1024)
                        if extract_fn is extract:
                            raw_title, raw_text = extract_from_binary_stream(stream, path, source["kind"], times)
                        else:
                            raw_title, raw_text = extract_fn(path, source["kind"])
                        while stream.read(1024 * 1024):
                            pass  # the hash is for all bytes, also if the text was complete before
                        digest = first_bytes.sha256.hexdigest()
                        title = safe_utf8_str(redact_text(safe_utf8_str(raw_title)))
                        text = safe_utf8_str(redact_text(safe_utf8_str(raw_text)))
                    may_grow = is_transcript and key.lower().endswith(".jsonl")
                    if _is_other_file(os.fstat(file.fileno()), info, may_grow):
                        raise OSError("source changed while extracting")

                if source.get("transcript") and not text.strip():
                    exclusions.append(("empty-transcript", safe_utf8_str(key)))
                    new_remembered[key] = _make_remembered_entry(
                        current_sig, "empty-transcript", current_timeout, now_epoch
                    )
                    if old:
                        remove_chunks(db, old[0])
                        delete_doc_fts(db, old[0])
                        db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                        stats["removed"] += 1
                    return
                extracted = hashlib.sha256(text.encode("utf8")).hexdigest()
                post_lstat = os.lstat(path)
                if stat.S_ISLNK(post_lstat.st_mode) or _is_other_file(post_lstat, info, may_grow):
                    raise OSError("source changed while extracting")
                if resolved is not None and path.resolve(strict=True) != resolved:
                    raise OSError("source changed while extracting")
                values = (
                    source["id"],
                    source["kind"],
                    title,
                    info.st_mtime_ns,
                    digest,
                    visibility,
                    info.st_size,
                    info.st_dev,
                    info.st_ino,
                    extracted,
                    registry["policy_version"],
                )
                if old:
                    document_id = old[0]
                    db.execute(
                        "UPDATE documents SET source_id=?, kind=?, title=?, mtime_ns=?, sha256=?, "
                        "visibility=?, size_bytes=?, dev=?, ino=?, extracted_sha256=?, policy_version=? "
                        "WHERE id=?",
                        (*values, document_id),
                    )
                    stats["changed" if digest != old[8] or not same_identity else "metadata_updates"] += 1
                else:
                    document_id = db.execute(
                        "INSERT INTO documents(source_id, kind, title, mtime_ns, sha256, visibility, "
                        "size_bytes, dev, ino, extracted_sha256, policy_version, path) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (*values, key),
                    ).lastrowid
                    stats["added"] += 1
                if not old or extracted != old[9] or not same_identity or not same_policy or not has_dates:
                    remove_chunks(db, document_id)
                    is_markdown = source["kind"] in ("doc", "concept") and key.lower().endswith(
                        (".md", ".mdx", ".markdown")
                    )
                    remaining_timeout = max(0.05, current_timeout - (time.monotonic() - t_file_start))
                    with file_time_limit(remaining_timeout):
                        chunks = chunk_text(text, track_headings=is_markdown)
                        safe_headings: list[str] = []
                        prepared_chunks: list[tuple[str, int, int, str]] = []
                        for body, start_line, end_line, section_heading in chunks:
                            safe_body = safe_utf8_str(body)
                            safe_heading = (
                                safe_utf8_str(redact_text(safe_utf8_str(section_heading)))
                                if section_heading
                                else ""
                            )
                            safe_headings.append(safe_heading)
                            prepared_chunks.append((safe_body, start_line, end_line, safe_heading))
                    for ordinal, (safe_body, start_line, end_line, safe_heading) in enumerate(prepared_chunks):
                        said_ns = newest_time(times, start_line, end_line) if is_transcript else None
                        chunk_id = db.execute(
                            "INSERT INTO chunks(document_id, ordinal, body, start_line, end_line, section_heading, said_ns) "
                            "VALUES(?,?,?,?,?,?,?)",
                            (document_id, ordinal, safe_body, start_line, end_line, safe_heading, said_ns),
                        ).lastrowid
                        db.execute("INSERT INTO chunks_fts(rowid, body) VALUES(?,?)", (chunk_id, safe_body))
                    upsert_doc_fts(db, document_id, key, title, _join_headings(safe_headings))
                    stats["replacements"] += 1
                else:
                    upsert_doc_fts(db, document_id, key, title)
                seconds = time.monotonic() - t_file_start
                new_remembered.pop(key, None)
                if is_transcript and seconds > SLOW_SECONDS:
                    new_remembered[key] = _make_remembered_entry(current_sig, "slow-chat", seconds, now_epoch)
                processed_total += 1
                if progress_cb and processed_total % 25 == 0:
                    progress_cb(processed_total)

            db.execute("SAVEPOINT bh_file")
            try:
                _process_one_file()
                db.execute("RELEASE SAVEPOINT bh_file")
            except tuple(UNREADABLE_REASONS) as exc:
                unreadable = UNREADABLE_REASONS[type(exc)]
                try:
                    db.execute("ROLLBACK TO SAVEPOINT bh_file")
                    db.execute("RELEASE SAVEPOINT bh_file")
                except sqlite3.Error:
                    pass
                if current_sig is not None:
                    new_remembered[key] = _make_remembered_entry(
                        current_sig, unreadable, current_timeout, now_epoch
                    )
                exclusions.append((unreadable, safe_utf8_str(key)))
                if old:
                    remove_chunks(db, old[0])
                    delete_doc_fts(db, old[0])
                    db.execute("DELETE FROM documents WHERE id=?", (old[0],))
                    stats["removed"] += 1
            except (ProcessingTimeout, MemoryError) as exc:
                try:
                    db.execute("ROLLBACK TO SAVEPOINT bh_file")
                    db.execute("RELEASE SAVEPOINT bh_file")
                except sqlite3.Error:
                    pass
                reason = "file-memory" if isinstance(exc, MemoryError) else "file-timeout"
                if current_sig is not None:
                    new_remembered[key] = _make_remembered_entry(
                        current_sig, reason, current_timeout, now_epoch
                    )
                else:
                    bad.append(key)
                exclusions.append((reason, safe_utf8_str(key)))
            except Exception as exc:
                try:
                    db.execute("ROLLBACK TO SAVEPOINT bh_file")
                    db.execute("RELEASE SAVEPOINT bh_file")
                except sqlite3.Error:
                    pass
                err_reason = "unreadable" if isinstance(exc, OSError) else "file-error"
                exclusions.append((err_reason, safe_utf8_str(key)))
                bad.append(key)
        failures[source["id"]] = bad
        stored_root = safe_utf8_str(os.path.normpath(os.path.abspath(str(source["root"]))))
        if ("root-moved", stored_root) in excluded:
            status = "moved"
        elif ("invalid-root", stored_root) in excluded:
            status = "invalid"
        elif bad and source.get("optional") and ("missing-root", stored_root) in excluded:
            status = "missing_optional"
        elif bad:
            status = "incomplete"
        else:
            status = "complete"
        db.execute(
            "INSERT OR REPLACE INTO source_status VALUES(?,?,?,?,?)",
            (source["id"], status, now, observed, len(bad)),
        )

    for key, row in existing.items():
        if key in seen:
            continue
        verdict = (
            policy(key, registry, compiled=compiled, forgotten_matcher=fmatcher)
            if use_default_policy
            else policy_fn(key, registry)
        )
        excluded_now = not verdict["ok"] or verdict.get("source_id") != row[2]
        incomplete = failures.get(row[2], [])
        protected = any(key == prefix or key.startswith(prefix.rstrip("/") + "/") for prefix in incomplete)
        if not protected or excluded_now:
            remove_chunks(db, row[0])
            delete_doc_fts(db, row[0])
            db.execute("DELETE FROM documents WHERE id=?", (row[0],))
            stats["removed"] += 1
            if verdict.get("reason") == "operator-forgotten":
                stats["forgotten_removed"] += 1

    safe_exclusions = [(reason, safe_utf8_str(p)) for reason, p in exclusions]
    skipped = sum(1 for reason, _ in safe_exclusions if reason in SKIPPED_EXCLUSION_REASONS)
    stats["skipped"] = skipped
    db.execute("DELETE FROM exclusions")
    db.executemany("INSERT INTO exclusions VALUES (?,?)", safe_exclusions)
    sources_by_id = {source["id"]: source for source in registry["sources"]}
    complete = not any(
        bad
        for source_id, bad in failures.items()
        if not sources_by_id.get(source_id, {}).get("optional")
    )
    mutated = any(
        stats[name] for name in ("added", "changed", "removed", "metadata_updates", "empty_chunks_removed")
    )
    policy_changed = previous.get("policy_version") != str(registry["policy_version"])
    prev_seq = int(previous.get("write_seq", "0") or 0)
    write_seq = prev_seq + (1 if mutated or policy_changed or not previous.get("generation_id") else 0)
    generation = (
        uuid.uuid4().hex
        if (not previous.get("generation_id") or policy_changed)
        else previous["generation_id"]
    )
    metadata = {
        "schema_version": "1",
        "policy_version": str(registry["policy_version"]),
        "generation_id": generation,
        "write_seq": str(write_seq),
        "last_run_at": now,
        "last_run_status": "success" if complete else "incomplete",
        "last_run_counts": json.dumps(stats),
        "incomplete_sources": json.dumps([source for source, bad in failures.items() if bad]),
        "skipped_files": str(skipped),
        "timeout_files": json.dumps(new_remembered),
    }
    if complete:
        metadata.update(completed_at=now, last_success_at=now)
    db.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", metadata.items())
    if progress_cb:
        progress_cb(processed_total)
    return {
        "indexed": db.execute("SELECT count(*) FROM documents").fetchone()[0],
        "complete": complete,
        "generation_id": generation,
        "write_seq": write_seq,
        **stats,
    }


def reindex(
    db_dir: str | Path,
    registry: dict[str, Any],
    *,
    full: bool = False,
    connect_fn: Callable[..., sqlite3.Connection] = connect,
    extract_fn: Callable[[Path, str], tuple[str, str]] = extract,
    walk_fn: Callable[[dict[str, Any], dict[str, Any]], tuple[list[Path], list[tuple[str, str]]]] = walk_source,
    policy_fn: Callable[[str | Path, dict[str, Any]], dict[str, Any]] = policy,
    file_timeout_seconds: float | None = None,
    retry_remembered: bool = False,
    secure_purge: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    require_fts5()
    directory = ensure_private_dir(Path(db_dir))
    target = directory / "index.db"
    lock_path = directory / "writer.lock"
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as err:
            raise WriterBusyError("WRITER_BUSY: another index writer is running") from err
        # Load forgotten list AFTER acquiring writer.lock
        reg = with_forgotten(registry, directory)
        _cleanup_stale_shadow_files(directory)
        if full and target.exists():
            raise RuntimeError("FULL_REBUILD_TARGET_EXISTS: use a separate shadow directory")
        shadow = full or not target.exists()
        temporary: str | None = None
        if shadow:
            tmp_fd, temporary = tempfile.mkstemp(prefix="index.next.", dir=directory)
            os.fchmod(tmp_fd, 0o600)
            os.close(tmp_fd)
        _write_progress(directory, 0)
        last_progress_at = time.monotonic()

        def _throttled_progress(done: int) -> None:
            nonlocal last_progress_at
            now_mono = time.monotonic()
            if now_mono - last_progress_at >= 0.25:
                _write_progress(directory, done)
                last_progress_at = now_mono

        db = connect_fn(temporary or target, write=True)
        try:
            db.execute("PRAGMA secure_delete = ON")
            if shadow:
                create_schema(db)
            else:
                use_wal(db)
            migrate(db)
            db.commit()
            db.execute("BEGIN IMMEDIATE")
            result = update_database(
                db,
                reg,
                extract_fn=extract_fn,
                walk_fn=walk_fn,
                policy_fn=policy_fn,
                progress_cb=_throttled_progress,
                file_timeout_seconds=file_timeout_seconds,
                retry_remembered=retry_remembered,
                now_ts=now_ts,
            )
            # Re-check forgotten.json before commit so concurrent `forget` is never revived
            latest_forgotten = load_forgotten(directory)
            if latest_forgotten != reg.get("_forgotten", frozenset()):
                extra_docs, _extra_excl, _extra_target = _strip_forgotten_from_db(
                    db, latest_forgotten
                )
                if extra_docs:
                    result["removed"] = int(result.get("removed", 0)) + extra_docs
                    result["forgotten_removed"] = int(result.get("forgotten_removed", 0)) + extra_docs
                    result["indexed"] = db.execute("SELECT count(*) FROM documents").fetchone()[0]
            if shadow and target.exists() and not result["complete"]:
                raise RuntimeError("FULL_REBUILD_INCOMPLETE: prior index preserved")
            if shadow and db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("SQLite integrity check failed")
            db.commit()
            # Clean disk bytes immediately for forget and remove, not ordinary deleted/edited files
            if result.get("forgotten_removed", 0) > 0 or secure_purge:
                ckpt = _secure_purge_fts_and_vacuum(db)
                result["checkpoint_complete"] = ckpt["checkpoint_complete"]
                if ckpt.get("warning"):
                    result["warning"] = ckpt["warning"]
            db.close()
            if shadow and temporary is not None:
                os.chmod(temporary, 0o600)
                os.replace(temporary, target)
                temporary = None
            else:
                try:
                    os.chmod(target, 0o600)
                except OSError:
                    pass
            _cleanup_stale_shadow_files(directory)
            _record_refresh_ok(directory)
            return result
        except BaseException as error:
            db.rollback()
            if not shadow:
                db.executemany(
                    "INSERT OR REPLACE INTO meta VALUES (?,?)",
                    [
                        ("last_run_at", timestamp()),
                        ("last_run_status", "failed"),
                        ("last_failure_type", type(error).__name__),
                    ],
                )
                db.commit()
            db.close()
            raise
        finally:
            _clear_progress(directory)
            if temporary:
                for suffix in ("", "-wal", "-shm", "-journal"):
                    cand = temporary + suffix
                    if os.path.exists(cand):
                        try:
                            os.unlink(cand)
                        except OSError:
                            pass


def _purge_index_locked(
    target: Path,
    forgotten_set: frozenset[str],
    *,
    checkpoint_timeout_seconds: float,
    target_path: str | None,
) -> dict[str, Any]:
    """Purge forgotten rows from index.db and truncate WAL while writer.lock is held."""
    db = connect(target, write=True)
    try:
        db.execute("PRAGMA secure_delete = ON")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "documents" not in tables:
            return {"purged": 0, "target_purged": 0, "checkpoint_complete": True, "warning": None}
        db.execute("BEGIN IMMEDIATE")
        removed_docs, removed_excl, target_docs = _strip_forgotten_from_db(
            db,
            forgotten_set,
            target_path=target_path,
        )
        if not removed_docs and not removed_excl:
            db.rollback()
            wal_path = Path(str(target) + "-wal")
            if wal_path.exists() and wal_path.stat().st_size > 0:
                ckpt = _checkpoint_wal_truncate(db, timeout_seconds=checkpoint_timeout_seconds)
                return {
                    "purged": 0,
                    "target_purged": 0,
                    "checkpoint_complete": ckpt["checkpoint_complete"],
                    "warning": ckpt.get("warning"),
                }
            return {"purged": 0, "target_purged": 0, "checkpoint_complete": True, "warning": None}
        if "meta" in tables:
            row_seq = db.execute("SELECT value FROM meta WHERE key='write_seq'").fetchone()
            prev_seq = int(row_seq[0]) if row_seq and str(row_seq[0]).isdigit() else 0
            db.execute("INSERT OR REPLACE INTO meta VALUES ('write_seq', ?)", (str(prev_seq + 1),))
        ckpt = _secure_purge_fts_and_vacuum(
            db,
            checkpoint_timeout_seconds=checkpoint_timeout_seconds,
        )
        return {
            "purged": removed_docs,
            "target_purged": target_docs,
            "checkpoint_complete": ckpt["checkpoint_complete"],
            "warning": ckpt.get("warning"),
        }
    finally:
        db.close()


def purge_forgotten_from_index_detailed(
    db_dir: str | Path,
    forgotten_paths: Iterable[str] | None = None,
    *,
    checkpoint_timeout_seconds: float = 5.0,
    target_path: str | None = None,
) -> dict[str, Any]:
    """Immediately purge forgotten documents from index.db with secure_delete and WAL truncation."""
    empty_res = {"purged": 0, "target_purged": 0, "checkpoint_complete": True, "warning": None}
    directory = Path(db_dir)
    if not directory.is_dir():
        return empty_res
    target = directory / "index.db"
    try:
        has_shadow = any(entry.name.startswith("index.next.") for entry in directory.iterdir())
    except OSError:
        has_shadow = False
    if not target.exists() and not has_shadow:
        return empty_res

    lock_path = directory / "writer.lock"
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "a") as lock:
        os.fchmod(lock.fileno(), 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        _cleanup_stale_shadow_files(directory)
        if not target.exists():
            return empty_res
        loaded = load_forgotten(directory)
        forgotten_set = loaded | frozenset(forgotten_paths) if forgotten_paths is not None else loaded
        if not forgotten_set:
            return empty_res
        return _purge_index_locked(
            target,
            forgotten_set,
            checkpoint_timeout_seconds=checkpoint_timeout_seconds,
            target_path=target_path,
        )


def purge_forgotten_from_index(
    db_dir: str | Path,
    forgotten_paths: Iterable[str] | None = None,
) -> int:
    return int(purge_forgotten_from_index_detailed(db_dir, forgotten_paths)["purged"])


REFRESH_STALE_SECONDS = 60.0
_SPAWN_GRACE_SECONDS = 5.0
_DETACHED_PROCS: list[tuple[subprocess.Popen[Any], Path, str]] = []


def _sanitize_error_detail(raw: str) -> str:
    """Clean and redact a refresh stderr fragment into a compact single-line phrase."""
    redacted = redact_text(raw)
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", redacted)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > 160:
        cleaned = cleaned[:157].rstrip() + "..."
    return cleaned


def _read_stderr_tail(directory: Path) -> str:
    """Return the last non-empty sanitized line from refresh.stderr.log, or empty string."""
    log_path = directory / "refresh.stderr.log"
    if not log_path.exists() or log_path.is_symlink():
        return ""
    try:
        fd = os.open(log_path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return ""
    try:
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(8192).decode("utf-8", errors="replace")
    except OSError:
        return ""
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if not lines:
        return ""
    return _sanitize_error_detail(lines[-1])


def _write_json_private(directory: Path, filename: str, payload: dict[str, Any]) -> None:
    """Atomically write a private 0600 JSON file inside directory."""
    tfd, tmp = tempfile.mkstemp(prefix=f".{filename}.", dir=directory)
    try:
        os.fchmod(tfd, 0o600)
        with os.fdopen(tfd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
            handle.write("\n")
        os.replace(tmp, directory / filename)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _record_refresh_ok(directory: Path) -> None:
    """Clear any prior background refresh error after a successful refresh."""
    for name in ("refresh.error.json", "refresh.stderr.log"):
        cand = directory / name
        if cand.exists() and not cand.is_symlink():
            try:
                cand.unlink()
            except OSError:
                pass
    spawn_meta = directory / "refresh.spawn.json"
    if spawn_meta.exists() and not spawn_meta.is_symlink():
        try:
            _write_json_private(
                directory,
                "refresh.spawn.json",
                {"status": "ok", "finished_at": time.time()},
            )
        except OSError:
            pass


def _record_refresh_failure(
    directory: Path,
    detail: str | None = None,
    *,
    exit_code: int | None = None,
) -> str:
    """Persist a single-sentence background refresh failure notice to refresh.error.json."""
    clean_detail = _sanitize_error_detail(detail) if detail else ""
    if clean_detail:
        sentence = f"Last background refresh failed: {clean_detail.rstrip('.')}."
    elif exit_code is not None:
        sentence = f"Last background refresh failed with exit code {exit_code}."
    else:
        sentence = "Last background refresh failed before updating the index."
    try:
        ensure_private_dir(directory)
        _write_json_private(
            directory,
            "refresh.error.json",
            {"failed_at": time.time(), "message": sentence},
        )
        _write_json_private(
            directory,
            "refresh.spawn.json",
            {"status": "failed", "finished_at": time.time()},
        )
    except OSError:
        pass
    return sentence


def _reap_detached() -> None:
    """Reap finished detached refresh processes and record any non-zero exits."""
    still_running: list[tuple[subprocess.Popen[Any], Path, str]] = []
    for proc, directory, token in _DETACHED_PROCS:
        rc = proc.poll()
        if rc is None:
            still_running.append((proc, directory, token))
            continue
        if rc != 0:
            detail = _read_stderr_tail(directory)
            _record_refresh_failure(directory, detail, exit_code=rc)
        else:
            spawn_meta = directory / "refresh.spawn.json"
            try:
                if spawn_meta.exists() and not spawn_meta.is_symlink():
                    data = json.loads(spawn_meta.read_text(encoding="utf-8"))
                    if (
                        isinstance(data, dict)
                        and data.get("token") == token
                        and data.get("status") == "running"
                        and not data.get("expect_receipt", True)
                    ):
                        _write_json_private(
                            directory,
                            "refresh.spawn.json",
                            {"status": "ok", "finished_at": time.time()},
                        )
            except (OSError, ValueError):
                pass
    _DETACHED_PROCS[:] = still_running


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    # On Linux, ignore zombie processes waiting to be reaped.
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        if stat_path.exists():
            content = stat_path.read_text(encoding="utf-8", errors="ignore")
            rparen = content.rfind(")")
            if rparen != -1 and len(content) > rparen + 2 and content[rparen + 2] == "Z":
                return False
    except OSError:
        pass
    return True


def _writer_lock_held(directory: Path) -> bool:
    """Return True if writer.lock in directory is currently held by another process."""
    lock_path = directory / "writer.lock"
    if not lock_path.exists():
        return False
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def is_refresh_running(db_dir: str | Path) -> bool:
    """Return True if an index refresh currently holds writer.lock or is starting up."""
    _reap_detached()
    directory = Path(db_dir)
    if _writer_lock_held(directory):
        return True
    spawn_meta = directory / "refresh.spawn.json"
    if spawn_meta.exists() and not spawn_meta.is_symlink():
        try:
            data = json.loads(spawn_meta.read_text(encoding="utf-8"))
            if data.get("status", "running") != "running":
                return False
            pid = int(data.get("pid", 0))
            started_at = float(data.get("started_at", 0.0))
            if (time.time() - started_at) < _SPAWN_GRACE_SECONDS and _pid_alive(pid):
                return True
        except (OSError, ValueError, TypeError):
            pass
    return False


def read_refresh_error(db_dir: str | Path) -> str | None:
    """Return a single-sentence notice if the last background refresh failed, else None."""
    _reap_detached()
    directory = Path(db_dir)
    if not directory.is_dir():
        return None
    spawn_meta = directory / "refresh.spawn.json"
    if spawn_meta.exists() and not spawn_meta.is_symlink():
        try:
            data = json.loads(spawn_meta.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict) and data.get("status") == "running":
            pid = int(data.get("pid", 0)) if str(data.get("pid", "")).isdigit() else 0
            if not _writer_lock_held(directory) and not _pid_alive(pid):
                detail = _read_stderr_tail(directory)
                if data.get("expect_receipt", True) or detail:
                    return _record_refresh_failure(directory, detail)
    err_path = directory / "refresh.error.json"
    if err_path.exists() and not err_path.is_symlink():
        try:
            err_data = json.loads(err_path.read_text(encoding="utf-8"))
            msg = err_data.get("message") if isinstance(err_data, dict) else None
            if isinstance(msg, str) and msg.strip():
                return msg.strip()
        except (OSError, ValueError):
            pass
    return None


def last_refresh_age_seconds(db_dir: str | Path) -> float | None:
    db_file = Path(db_dir) / "index.db"
    if not db_file.exists():
        return None
    last_ts: float | None = None
    try:
        db = connect(db_file)
        try:
            meta = dict(db.execute("SELECT key, value FROM meta"))
        finally:
            db.close()
        raw = meta.get("last_run_at") or meta.get("completed_at")
        if raw:
            dt = datetime.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=datetime.timezone.utc
            )
            last_ts = dt.timestamp()
    except (sqlite3.Error, ValueError, OSError):
        last_ts = None
    if last_ts is None:
        try:
            last_ts = db_file.stat().st_mtime
        except OSError:
            return None
    return max(0.0, time.time() - last_ts)


def _prepare_refresh_command_and_env(
    directory: Path,
    spawn_cmd: list[str] | None,
    env: dict[str, str] | None,
) -> tuple[list[str], dict[str, str]]:
    """Resolve the verified refresh command and sanitized environment for background spawn."""
    child_env = dict(os.environ) if env is None else dict(env)
    child_env["PYTHONSAFEPATH"] = "1"
    if spawn_cmd is not None:
        return list(spawn_cmd), child_env
    from .register import resolve_beehaus_command

    cmd = [*resolve_beehaus_command(), "refresh", "--quiet", "--background"]
    child_env.pop("PYTHONPATH", None)
    return cmd, child_env


def _is_spawn_recent_and_alive(directory: Path) -> tuple[bool, int | None]:
    """Return (active, pid) if refresh.spawn.json records a live process within grace."""
    spawn_meta = directory / "refresh.spawn.json"
    if not spawn_meta.exists() or spawn_meta.is_symlink():
        return False, None
    try:
        data = json.loads(spawn_meta.read_text(encoding="utf-8"))
        pid = int(data.get("pid", 0))
        started_at = float(data.get("started_at", 0.0))
        if (
            data.get("status", "running") == "running"
            and (time.time() - started_at) < _SPAWN_GRACE_SECONDS
            and _pid_alive(pid)
        ):
            return True, pid
    except (OSError, ValueError, TypeError):
        pass
    return False, None


def _spawn_detached_process(
    directory: Path,
    cmd: list[str],
    child_env: dict[str, str],
) -> subprocess.Popen[Any]:
    """Spawn a detached refresh child whose stderr goes to private refresh.stderr.log."""
    stderr_path = directory / "refresh.stderr.log"
    err_fd: int | None = None
    try:
        err_fd = os.open(
            stderr_path,
            os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        os.fchmod(err_fd, 0o600)
    except OSError:
        err_fd = None
    try:
        return subprocess.Popen(
            cmd,
            cwd=str(directory),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=err_fd if err_fd is not None else subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            env=child_env,
        )
    finally:
        if err_fd is not None:
            os.close(err_fd)


def maybe_start_background_refresh(
    db_dir: str | Path,
    *,
    spawn_cmd: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Start at most one detached refresh process across concurrent servers."""
    _reap_detached()
    directory = ensure_private_dir(Path(db_dir))
    spawn_lock_path = directory / "refresh.spawn.lock"
    spawn_fd = os.open(spawn_lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(spawn_fd, "a") as spawn_lock:
        fcntl.flock(spawn_lock, fcntl.LOCK_EX)
        if _writer_lock_held(directory):
            return {"started": False, "running": True}
        active, pid = _is_spawn_recent_and_alive(directory)
        if active:
            return {"started": False, "running": True, "pid": pid}
        try:
            cmd, child_env = _prepare_refresh_command_and_env(directory, spawn_cmd, env)
        except Exception as err:
            msg = _record_refresh_failure(directory, str(err))
            return {"started": False, "running": False, "error": msg}
        try:
            proc = _spawn_detached_process(directory, cmd, child_env)
        except OSError as err:
            msg = _record_refresh_failure(directory, err.strerror or str(err))
            return {"started": False, "running": False, "error": msg}
        token = uuid.uuid4().hex
        _DETACHED_PROCS.append((proc, directory, token))
        _write_json_private(
            directory,
            "refresh.spawn.json",
            {
                "pid": proc.pid,
                "started_at": time.time(),
                "token": token,
                "status": "running",
                "expect_receipt": spawn_cmd is None,
            },
        )
        return {"started": True, "running": True, "pid": proc.pid}

