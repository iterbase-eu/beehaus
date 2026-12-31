"""Import old browser chats from ChatGPT and claude.ai exports into Beehaus."""

from __future__ import annotations

import codecs
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Iterator, Optional, Tuple

from . import config
from .extract import TRANSCRIPT_MAX_BYTES, _normalize_title, _safe_utf8, decode_text_bytes, read_time_ns
from .policy import compile_forgotten, is_forgotten, load_forgotten
from .redact import redact_text
from .writer import WriterBusyError, reindex

IMPORT_KINDS = ("chatgpt", "claude-ai")
IMPORT_LABELS = {"chatgpt": "ChatGPT", "claude-ai": "claude.ai"}
MAX_JSON_BYTES = 1024 * 1024 * 1024
MAX_CHATS = 200_000
MAX_ITEM_CHARS = 128 * 1024 * 1024
MAX_ZIP_BYTES = 4 * MAX_JSON_BYTES
MAX_ZIP_ENTRIES = 100_000
MAX_ZIP_RATIO = 500
MAX_ZIP_RATIO_MIN_BYTES = 16 * 1024 * 1024
_CHUNK_BYTES = 1024 * 1024

_CONV_RE = re.compile(r"^conversations(?:-[^/]*)?\.json$", re.IGNORECASE)
_SEP_RE = re.compile(r"[ \t\r\n,]*")
_CITE_RE = re.compile(r"\ue200[^\ue201]*\ue201|[\ue200-\ue206]|\x00")
_SPEAKER_RE = re.compile(r"(?:User|Assistant), (\d{4}-\d\d-\d\d \d\d:\d\d) UTC:", re.ASCII)
_MONTHS = ("January", "February", "March", "April", "May", "June",
           "July", "August", "September", "October", "November", "December")


class ExportError(ValueError):
    """Raised when an export archive or JSON file cannot be imported safely."""


def _clean_str(value: Any) -> str:
    return value.replace("\x00", "").strip() if isinstance(value, str) else ""


def extract_imported_chat(
    stream: BinaryIO, path: Path, times: list[tuple[int, int]] | None = None
) -> tuple[str, str]:
    """Read an imported chat file. The first line has the title, and every message begins with speaker and time."""
    text = decode_text_bytes(stream.read(TRANSCRIPT_MAX_BYTES))
    for number, line in enumerate(text.split("\n") if times is not None else (), 1):
        found = _SPEAKER_RE.fullmatch(line)
        if found and times is not None and (when := read_time_ns(f"{found[1]}:00")) is not None:
            times.append((number, when))
    first = text.split("\n", 1)[0].strip()
    raw_title = first[6:].strip() if first.startswith("Title:") else ""
    return _safe_utf8(_normalize_title(raw_title) or path.name), _safe_utf8(text)


def _check_ratio(size: int, compressed: int) -> None:
    if compressed > 0 and size > MAX_ZIP_RATIO_MIN_BYTES and size > compressed * MAX_ZIP_RATIO:
        raise ExportError("Export archive looks like a ZIP bomb and was stopped.")


def _check_size(size: int, compressed: int = 0) -> None:
    if size > MAX_JSON_BYTES:
        raise ExportError("Export JSON file exceeds the 1 GB size limit.")
    _check_ratio(size, compressed)


def _zip_streams(source: Path) -> Iterator[tuple[BinaryIO, int]]:
    """Open conversations*.json entries inside a ZIP without unpacking anything to disk."""
    try:
        with zipfile.ZipFile(source, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise ExportError("Export archive has too many entries and was stopped.")
            selected: list[zipfile.ZipInfo] = []
            for info in infos:
                parts = [p for p in info.filename.replace("\\", "/").split("/") if p]
                # Allow one wrapper folder inside a ZIP, because real exports often wrap all files in one.
                if (not info.is_dir() and 1 <= len(parts) <= 2 and _CONV_RE.fullmatch(parts[-1])
                        and not any(p == "__MACOSX" or p.startswith(".") for p in parts)):
                    selected.append(info)
            if not selected:
                raise ExportError("No conversations.json file was found in this ZIP archive.")
            # Many small entries count like one large one.
            unpacked = sum(info.file_size for info in selected)
            if unpacked > MAX_ZIP_BYTES:
                raise ExportError("Export archive is larger than 4 GB when unpacked.")
            _check_ratio(unpacked, sum(info.compress_size for info in selected))
            for info in sorted(selected, key=lambda item: (len(item.filename), item.filename.lower())):
                _check_size(info.file_size, info.compress_size)
                with archive.open(info, "r") as stream:
                    yield stream, info.compress_size
    except (zipfile.BadZipFile, RuntimeError, OSError) as err:
        raise ExportError("Export ZIP archive is damaged or encrypted.") from err


def _open_streams(source: Path) -> Iterator[tuple[BinaryIO, int]]:
    """Open conversation JSON streams from a ZIP, an unpacked folder, or a single JSON file."""
    if source.is_dir():
        paths = [p for p in source.iterdir() if not p.is_symlink() and p.is_file() and _CONV_RE.fullmatch(p.name)]
        if not paths:
            raise ExportError("No conversations.json file was found in this folder.")
        paths.sort(key=lambda p: (len(p.name), p.name.lower()))
    elif not source.is_file():
        raise ExportError(f"File or folder not found: {source}")
    elif zipfile.is_zipfile(source):
        yield from _zip_streams(source)
        return
    else:
        paths = [source]
    for path in paths:
        _check_size(os.lstat(path).st_size)
        with path.open("rb") as stream:
            yield stream, 0


def _read_chunk(stream: BinaryIO, inc: Any, state: dict[str, Any], compressed: int) -> bool:
    if state["eof"]:
        return False
    try:
        raw = stream.read(_CHUNK_BYTES)
    except (zipfile.BadZipFile, zlib.error, OSError, EOFError, ValueError) as err:
        raise ExportError("Export archive could not be read cleanly.") from err
    if not raw:
        state["eof"] = True
        chunk = inc.decode(b"", final=True)
        if not chunk:
            return False
    else:
        chunk = inc.decode(raw, final=False)
        if state["bytes"] == 0:
            chunk = chunk.lstrip("\ufeff")
        state["bytes"] += len(raw)
        _check_size(state["bytes"], compressed)
    state["text"], state["pos"] = state["text"][state["pos"] :] + chunk, 0
    if len(state["text"]) > MAX_ITEM_CHARS:
        raise ExportError("A single chat in the export JSON is too large.")
    return True


def _read_json_list(stream: BinaryIO, compressed: int = 0) -> Iterator[tuple[Any, str | None]]:
    """Stream items of a JSON array via raw_decode over a sliding 1 MB text buffer."""
    inc = codecs.getincrementaldecoder("utf-8")(errors="replace")
    decoder = json.JSONDecoder()
    state: dict[str, Any] = {"bytes": 0, "eof": False, "text": "", "pos": 0}
    while not state["text"] and _read_chunk(stream, inc, state, compressed):
        state["text"] = state["text"].lstrip(" \t\r\n")
    if not state["text"] or state["text"][0] != "[":
        raise ExportError("Export JSON file does not contain a list of chats.")
    state["pos"], seen = 1, 0
    while True:
        state["pos"] = _SEP_RE.match(state["text"], state["pos"]).end()
        if state["pos"] >= len(state["text"]):
            if _read_chunk(stream, inc, state, compressed):
                continue
            if seen == 0:
                raise ExportError("Export JSON file is incomplete or damaged.")
            yield None, "export JSON ended unexpectedly"
            return
        if state["text"][state["pos"]] == "]":
            return
        try:
            item, state["pos"] = decoder.raw_decode(state["text"], state["pos"])
        except RecursionError as err:
            raise ExportError("Export JSON is nested too deeply.") from err
        except json.JSONDecodeError as err:
            near_end = "Unterminated" in err.msg or err.pos >= len(state["text"]) - 5
            if not state["eof"] and near_end and _read_chunk(stream, inc, state, compressed):
                continue
            if seen == 0:
                raise ExportError("Export JSON file is damaged.") from err
            yield None, "export JSON is damaged"
            return
        seen += 1
        yield item, None
        # Drop already-parsed text so a 300 MB file stays within a few MB of memory.
        if state["pos"] > max(_CHUNK_BYTES // 2, 4096):
            state["text"], state["pos"] = state["text"][state["pos"] :], 0


def _unix_time(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    ts = float(value) / 1000.0 if value > 1e12 else float(value)
    return ts if ts == ts and 0 < ts <= 4_102_444_800 else None


def _iso_time(value: Any) -> float | None:
    return _unix_time((read_time_ns(value) or 0) // 1_000_000_000)


def _chatgpt_branch(mapping: dict[str, Any], current_node: Any) -> list[dict[str, Any]]:
    # Editing or regenerating creates sibling branches; current_node is the branch shown today.
    # Without a known one the last entry counts, so that no chat is lost.
    known = isinstance(current_node, str) and current_node in mapping
    leaf = current_node if known else next(reversed(mapping), None)
    chain: list[dict[str, Any]] = []
    seen: set[str] = set()
    while isinstance(leaf, str) and leaf in mapping and leaf not in seen and len(chain) < 100_000:
        seen.add(leaf)
        node = mapping[leaf]
        if not isinstance(node, dict):
            break
        chain.append(node)
        leaf = node.get("parent")
    return list(reversed(chain))


# One message: speaker, text, time.
_Turn = Tuple[str, str, Optional[float]]


def _parse_chatgpt(chat: Any) -> tuple[str, str, float | None, list[_Turn]] | None:
    if not isinstance(chat, dict) or not isinstance(chat.get("mapping"), dict):
        return None
    turns, last_ts = [], None
    for node in _chatgpt_branch(chat["mapping"], chat.get("current_node")):
        msg = node.get("message")
        if not isinstance(msg, dict):
            continue
        author, meta, content = msg.get("author"), msg.get("metadata"), msg.get("content")
        role = author.get("role") if isinstance(author, dict) else None
        hidden = isinstance(meta, dict) and (
            meta.get("is_visually_hidden_from_conversation") or meta.get("is_user_system_message")
        )
        if role not in ("user", "assistant") or hidden or not isinstance(content, dict):
            continue
        ctype = content.get("content_type")
        if ctype not in ("text", "multimodal_text") or msg.get("recipient") not in (None, "", "all"):
            continue
        parts = [_CITE_RE.sub("", part).strip() for part in content.get("parts") or () if isinstance(part, str)]
        body = "\n".join(part for part in parts if part)
        if body:
            ts = _unix_time(msg.get("create_time")) or _unix_time(msg.get("update_time"))
            turns.append(("User" if role == "user" else "Assistant", body, ts))
            if ts is not None:
                last_ts = max(last_ts, ts) if last_ts is not None else ts
    last_ts = last_ts or _unix_time(chat.get("update_time")) or _unix_time(chat.get("create_time"))
    return _clean_str(chat.get("conversation_id") or chat.get("id")), _clean_str(chat.get("title")), last_ts, turns


def _parse_claude(chat: Any) -> tuple[str, str, float | None, list[_Turn]] | None:
    if not isinstance(chat, dict) or not isinstance(chat.get("chat_messages"), list):
        return None
    turns, last_ts = [], None
    for msg in chat["chat_messages"]:
        if not isinstance(msg, dict) or msg.get("sender") not in ("human", "assistant"):
            continue
        blocks = msg.get("content")
        if isinstance(blocks, list) and blocks:
            texts = [_clean_str(b.get("text")) for b in blocks
                     if isinstance(b, dict) and b.get("type") in ("text", "voice_note")]
            body = "\n".join(text for text in texts if text)
        else:  # next to blocks "text" also holds the thinking, so it counts only without them
            body = _clean_str(msg.get("text"))
        if body:
            ts = _iso_time(msg.get("created_at")) or _iso_time(msg.get("updated_at"))
            turns.append(("User" if msg["sender"] == "human" else "Assistant", body, ts))
            if ts is not None:
                last_ts = max(last_ts, ts) if last_ts is not None else ts
    last_ts = last_ts or _iso_time(chat.get("updated_at")) or _iso_time(chat.get("created_at"))
    chat_id = _clean_str(chat.get("uuid") or chat.get("id"))
    return chat_id, _clean_str(chat.get("name") or chat.get("summary")), last_ts, turns


_PARSERS = {"chatgpt": _parse_chatgpt, "claude-ai": _parse_claude}


def _iter_chats(source: Path, kind: str | None = None) -> Iterator[dict[str, Any]]:
    """Yield parsed chat records (or damaged/stopped markers) across every JSON file in source."""
    seen_items = 0
    for stream, compressed in _open_streams(source):
        for item, stop_reason in _read_json_list(stream, compressed):
            if stop_reason is not None:
                yield {"kind": kind or "", "stopped": stop_reason}
                break
            seen_items += 1
            if seen_items > MAX_CHATS:
                raise ExportError(f"Export contains more than {MAX_CHATS:,} chats.")
            if kind is None and isinstance(item, dict):
                if isinstance(item.get("mapping"), dict) or "current_node" in item:
                    kind = "chatgpt"
                elif isinstance(item.get("chat_messages"), list):
                    kind = "claude-ai"
            parsed = _PARSERS[kind](item) if kind else None
            if parsed is None:
                yield {"kind": kind or "", "damaged": True}
                continue
            chat_id, title, last_ts, turns = parsed
            if not turns:
                continue
            # Hash the chat id so no name from the foreign ZIP ever becomes a path on disk,
            # and re-importing a newer export still maps each chat to the same file.
            stable = chat_id or f"fallback:{title}:{last_ts}:{turns[0][1][:200]}"
            digest = hashlib.sha256(f"{kind}:{stable}".encode("utf-8", errors="replace")).hexdigest()[:24]
            yield {"kind": kind, "filename": f"chat-{digest}.txt", "date": last_ts, "title": title, "turns": turns}
    if kind is None:
        raise ExportError("Could not tell whether this export is from ChatGPT or claude.ai.")


def count_chats(source_path: str | Path) -> dict[str, Any]:
    """Scan an export without writing anything, returning kind, count, date span, and damage."""
    kind, found, damaged, start, end, stopped = "", set(), 0, None, None, None
    for record in _iter_chats(Path(source_path)):
        kind = record["kind"] or kind
        if record.get("stopped"):
            stopped = record["stopped"]
        elif record.get("damaged"):
            damaged += 1
        else:
            found.add(record["filename"])
            ts = record["date"]
            if ts is not None:
                start = ts if start is None or ts < start else start
                end = ts if end is None or ts > end else end
    return {"kind": kind, "chats": len(found), "damaged": damaged, "start": start, "end": end, "stopped": stopped}


def _private_dir(path: Path) -> Path:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise ExportError(f"Refused to write into unsafe path: {path}")
    path.mkdir(mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _format_chat(kind: str, title: str, ts: float | None, turns: list[_Turn]) -> bytes:
    if not title:
        # Filter first and cut then, because half a password is not recognized any more.
        title = next((redact_text(body).splitlines()[0][:80] for speaker, body, _ in turns if speaker == "User"), "")
    clean_title = re.sub(r"\s+", " ", title).strip() or "Untitled chat"
    lines = [f"Title: {clean_title}", f"Date: {_utc(ts) if ts else 'unknown'}", f"Source: {IMPORT_LABELS[kind]}", ""]
    for speaker, body, when in turns:
        lines.extend((f"{speaker}, {_utc(when)}:" if when else f"{speaker}:", body, ""))
    # Remove secrets before writing so raw keys never touch Beehaus's own files on disk.
    return redact_text(_safe_utf8("\n".join(lines).rstrip() + "\n")).encode("utf-8")


def _write_chat_file(dest_dir: Path, filename: str, payload: bytes, mtime: int | None) -> str:
    target = dest_dir / filename
    st = os.lstat(target) if target.exists() or target.is_symlink() else None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise ExportError(f"Refused to overwrite unsafe path: {target}")
        if mtime is not None and int(st.st_mtime) > mtime:
            return "unchanged"  # it comes from a newer export
        if target.read_bytes() == payload and (mtime is None or int(st.st_mtime) == mtime):
            return "unchanged"
    fd, tmp = tempfile.mkstemp(prefix=".chat.", dir=dest_dir)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        # Set mtime to the last message so 'since' and 'timeline' reflect when the chat happened.
        if mtime is not None:
            os.utime(tmp, (mtime, mtime))
        os.replace(tmp, target)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return "updated" if st is not None else "added"


def write_chats(source_path: str | Path, base_data_dir: Path, *, kind: str | None = None) -> dict[str, Any]:
    """Stream an export into <data_dir>/imports/<kind>/ as private redacted text files."""
    ddir = config.ensure_private_dir(base_data_dir)
    imports_dir = _private_dir(ddir / "imports")
    forgotten = load_forgotten(ddir)
    fmatcher = compile_forgotten(forgotten)
    seen_time: dict[str, float] = {}
    counts = {"added": 0, "updated": 0, "unchanged": 0, "damaged": 0, "forgotten": 0}
    dest_dir, final_kind = None, kind or ""
    for record in _iter_chats(Path(source_path), kind=kind):
        final_kind = record["kind"] or final_kind
        if record.get("stopped") or record.get("damaged"):
            counts["damaged"] += 1 if record.get("damaged") else 0
            continue
        dest_dir = dest_dir or _private_dir(imports_dir / final_kind)
        filename, ts = record["filename"], record["date"]
        rank, seen_before = (ts if ts is not None else -1.0), filename in seen_time
        if seen_before and rank <= seen_time[filename]:
            continue
        seen_time[filename] = rank
        if fmatcher is not None and is_forgotten(str(dest_dir / filename), forgotten, matcher=fmatcher):
            counts["forgotten"] += 0 if seen_before else 1
            continue
        payload = _format_chat(final_kind, record["title"], ts, record["turns"])
        outcome = _write_chat_file(dest_dir, filename, payload, int(ts) if ts else None)
        if not seen_before:
            counts[outcome] += 1
    return {"kind": final_kind, "dest_dir": str(dest_dir or (imports_dir / final_kind)), **counts}


def imported_files(base_data_dir: Path, target: str | Path) -> list[Path]:
    """Return regular imported chat files matched by target (one file or one kind folder)."""
    imports_root = Path(config.canonical_disk_path(base_data_dir)[0]) / "imports"
    raw = os.path.expanduser(str(target))
    cand_real, exists = config.canonical_disk_path(raw)
    if not exists or not imports_root.is_dir() or imports_root.is_symlink() or os.path.islink(raw):
        return []
    cand = Path(cand_real)
    for kind in IMPORT_KINDS:
        folder = imports_root / kind
        if folder.is_dir() and not folder.is_symlink():
            if config.same_path_identity(cand, folder):
                return sorted(p for p in folder.iterdir() if p.suffix == ".txt" and not p.is_symlink() and p.is_file())
            if cand.suffix == ".txt" and config.same_path_identity(cand.parent, folder) and cand.is_file():
                return [folder / cand.name]
    return []


def _register_source(cfg_dir: Path, base_data_dir: Path, kind: str) -> dict[str, Any]:
    existing = config.load_config(cfg_dir)
    cfg = dict(existing) if existing is not None else config.default_config()
    sources = list(cfg.get("sources", []))
    root = str(Path(config.canonical_disk_path(base_data_dir)[0]) / "imports" / kind)
    added = not any(config.same_path_identity(src["root"], root) for src in sources)
    if added:
        sources.append({"id": f"{kind}-chats", "root": root, "kind": kind, "transcript": True,
                        "optional": True, "visibility": "private", "include_patterns": ["*.txt"]})
        cfg["sources"] = sources
    if added or existing is None:
        config.save_config(cfg, cfg_dir)
    return cfg


def import_chats(file_path: str, *, yes: bool, prompt_yes_no: Any, short_path: Any, escape_text: Any) -> int:
    """Run 'beehaus import FILE': preview, ask, write redacted files, register source, and index."""
    config.require_fts5()
    ddir, cdir = config.data_dir(), config.config_dir()
    try:
        found = count_chats(file_path)
        count = int(found["chats"])
        word = "chat" if count == 1 else "chats"
        line = f"{IMPORT_LABELS[found['kind']]}, {count:,} {word}"
        if found["start"] is not None and found["end"] is not None:
            start = datetime.fromtimestamp(found["start"], tz=timezone.utc)
            end = datetime.fromtimestamp(found["end"], tz=timezone.utc)
            first, last = (f"{_MONTHS[when.month - 1]} {when.year}" for when in (start, end))
            line = f"{line} from {first}" if first == last else f"{line} from {first} to {last}"
        print(escape_text(f"{line}, {found['damaged']:,} damaged left out" if found["damaged"] else line))
        if found["stopped"]:
            print(f"Stopped after {count:,} {word}: {found['stopped']}.", file=sys.stderr)
        if count == 0 or (not yes and not prompt_yes_no("Import these chats into Beehaus?", default=False)):
            print("No chats with text to import." if count == 0 else "Import cancelled.")
            return 0
        config.check_adoptable_dir(cdir)
        result = write_chats(file_path, ddir, kind=found["kind"])
    except ExportError as err:
        print(escape_text(str(err)), file=sys.stderr)
        return 2
    except OSError as err:
        reason = escape_text(str(err.strerror or err))
        print(f"The import stopped: {reason}. What was saved stays, and you can run it again.", file=sys.stderr)
        return 2
    cfg = _register_source(cdir, ddir, result["kind"])
    parts = [f"Added {result['added']:,}", f"updated {result['updated']:,}", f"unchanged {result['unchanged']:,}"]
    for key, label in (("damaged", "damaged left out"), ("forgotten", "forgotten skipped")):
        if result[key]:
            parts.append(f"{label} {result[key]:,}")
    print(f"{', '.join(parts)} in {short_path(result['dest_dir'])}.")
    try:
        print(f"Indexed {reindex(ddir, cfg)['indexed']:,} file(s).")
    except WriterBusyError:
        print("Another refresh is running. Chats were saved; run 'beehaus refresh' once it finishes.", file=sys.stderr)
    return 0
