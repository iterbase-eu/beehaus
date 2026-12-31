"""Read guards, session grant capabilities, and untrusted-content tag wrapping."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import errno
import hashlib
import os
import re
import secrets
import stat
import unicodedata
from pathlib import Path
from typing import Any, Iterable

from .config import (
    has_symlink_component,
    has_unsafe_path_chars,
    is_same_or_parent_path,
    same_path_identity,
    validate_source_root,
)
from .extract import (
    BASE_FILE_TIMEOUT_SECONDS,
    BinaryFileError,
    LeftOutChat,
    ProcessingTimeout,
    READ_DOCUMENT_MAX_BYTES,
    READ_LINES_DEFAULT,
    READ_LINES_MAX,
    TRANSCRIPT_MAX_BYTES,
    decode_text_bytes,
    extract_from_binary_stream,
    file_time_limit,
    file_timeout_for,
    is_compressed,
)
from .policy import is_forgotten, load_forgotten, policy, with_forgotten
from .redact import redact_text
from .writer import connect, lines_from_passages, open_file_nofollow_under_root
from .zstd import ZstdError

READ_FILE_TIMEOUT_SECONDS = BASE_FILE_TIMEOUT_SECONDS

UNTRUSTED_TAG = "untrusted-content"
_ZWSP = "\u200b"
_OPEN_BRACKET_RE = re.compile(r"[<\uff1c\u2039\u27e8\u3008\u300a\ufe64]")
_OPEN_BRACKETS = frozenset("<\uff1c\u2039\u27e8\u3008\u300a\ufe64")
_CLOSE_BRACKETS = frozenset(">\uff1e\u203a\u27e9\u3009\u300b\ufe65")
_SLASH_CHARS = frozenset("/\uff0f\u2044\u2215")
_INVIS_CHARS = frozenset("\u200b\u200c\u200d\ufeff\u2060")
_TAG_SEP_CHARS = frozenset("-\uff0d\u2010\u2011\u2012\u2013\u2014\u2212_\uff3f")

MAX_GRANTED_PATHS = 2000
PATH_MAX_CHARS = 4096

_DENY_PATH_PATTERNS = (
    re.compile(r"(^|/)\.ssh(/|$)"),
)
_DENY_BASENAME_PATTERNS = (
    re.compile(r"^\.env(\.[^/]*)?$", re.IGNORECASE),
    re.compile(r"^\.env[^/]*$", re.IGNORECASE),
    re.compile(r"^id_[^/]*$"),
    re.compile(r"\.key$", re.IGNORECASE),
    re.compile(r"\.pem$", re.IGNORECASE),
    re.compile(r"^credentials[^/]*$", re.IGNORECASE),
    re.compile(r"^authorized_keys$"),
    re.compile(r"^auth\.json$", re.IGNORECASE),
    re.compile(r"secrets", re.IGNORECASE),
)


class GuardError(Exception):
    """Structured refusal from read guards with a short machine-readable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _nfkc_alpha_lower(ch: str) -> str:
    if "a" <= ch <= "z":
        return ch
    if "A" <= ch <= "Z":
        return ch.lower()
    if ord(ch) < 128:
        return ""
    norm = unicodedata.normalize("NFKC", ch).lower()
    return norm if norm and norm.isalpha() else ""


def _find_untrusted_tag_edits(value: str) -> list[tuple[int, int, str]]:
    """Find O(N) non-overlapping replacements to neutralise <untrusted-content> and look-alikes."""
    if not value or _OPEN_BRACKET_RE.search(value) is None:
        return []
    n = len(value)
    edits: list[tuple[int, int, str]] = []
    scan = 0
    while scan < n:
        m = _OPEN_BRACKET_RE.search(value, scan)
        if m is None:
            break
        lt_idx = m.start()
        j = m.end()
        while j < n and (value[j].isspace() or value[j] in _INVIS_CHARS):
            j += 1
        if j < n and value[j] in _SLASH_CHARS:
            j += 1
            while j < n and (value[j].isspace() or value[j] in _INVIS_CHARS):
                j += 1
        word1: list[str] = []
        word1_len = 0
        after_untrusted_idx = -1
        while j < n and word1_len < 20:
            ch = value[j]
            if ch in _INVIS_CHARS:
                j += 1
                continue
            folded = _nfkc_alpha_lower(ch)
            if not folded:
                break
            word1.append(folded)
            word1_len += len(folded)
            j += 1
            if word1_len == 9 and "".join(word1) == "untrusted":
                after_untrusted_idx = j
        w1 = "".join(word1)
        matched = False
        break_idx = -1
        tag_word_end = j
        if w1 == "untrustedcontent":
            matched = True
            break_idx = after_untrusted_idx if after_untrusted_idx != -1 else lt_idx + 1
            tag_word_end = j
        elif w1 == "untrusted":
            break_idx = j
            while j < n and (value[j].isspace() or value[j] in _INVIS_CHARS or value[j] in _TAG_SEP_CHARS):
                j += 1
            word2: list[str] = []
            word2_len = 0
            while j < n and word2_len < 12:
                ch = value[j]
                if ch in _INVIS_CHARS:
                    j += 1
                    continue
                folded = _nfkc_alpha_lower(ch)
                if not folded:
                    break
                word2.append(folded)
                word2_len += len(folded)
                j += 1
            if "".join(word2) == "content":
                matched = True
                tag_word_end = j
        if not matched:
            scan = j if j > lt_idx + 1 else lt_idx + 1
            continue

        close_idx = -1
        k = tag_word_end
        limit = min(n, tag_word_end + 512)
        while k < limit:
            ch = value[k]
            if ch in _CLOSE_BRACKETS:
                close_idx = k
                break
            if ch in _OPEN_BRACKETS:
                break
            k += 1

        edits.append((lt_idx, lt_idx + 1, "&lt;"))
        edits.append((break_idx, break_idx, _ZWSP))
        if close_idx != -1:
            edits.append((close_idx, close_idx + 1, "&gt;"))
            scan = close_idx + 1
        else:
            scan = tag_word_end
    return edits


def _apply_edits(value: str, edits: list[tuple[int, int, str]]) -> str:
    if not edits:
        return value
    out: list[str] = []
    pos = 0
    for e0, e1, rep in edits:
        if e0 > pos:
            out.append(value[pos:e0])
        out.append(rep)
        pos = e1
    if pos < len(value):
        out.append(value[pos:])
    return "".join(out)


def _neutralize_untrusted_tags(value: str) -> str:
    """Neutralise <untrusted-content> / </untrusted-content> and look-alikes in O(N) time."""
    return _apply_edits(value, _find_untrusted_tag_edits(value))


def clean_highlighted_snippet(raw_snippet: str, hl_open: str, hl_close: str) -> str:
    """Clean untrusted-content tags BEFORE [[ and ]] highlight markers are added."""
    if not raw_snippet:
        return ""
    if hl_open not in raw_snippet and hl_close not in raw_snippet:
        return _neutralize_untrusted_tags(raw_snippet)

    # 1. Strip temporary FTS5 sentinels into (plain_text, highlight_spans)
    plain_parts: list[str] = []
    spans: list[tuple[int, int]] = []
    plain_len = 0
    pos = 0
    n = len(raw_snippet)
    open_len = len(hl_open)
    close_len = len(hl_close)
    while pos < n:
        idx_o = raw_snippet.find(hl_open, pos)
        if idx_o == -1:
            tail = raw_snippet[pos:].replace(hl_close, "")
            plain_parts.append(tail)
            plain_len += len(tail)
            break
        if idx_o > pos:
            seg = raw_snippet[pos:idx_o].replace(hl_close, "")
            plain_parts.append(seg)
            plain_len += len(seg)
        idx_c = raw_snippet.find(hl_close, idx_o + open_len)
        if idx_c == -1:
            tail = raw_snippet[idx_o + open_len :].replace(hl_open, "").replace(hl_close, "")
            plain_parts.append(tail)
            plain_len += len(tail)
            break
        hl_text = raw_snippet[idx_o + open_len : idx_c].replace(hl_open, "")
        s0 = plain_len
        plain_parts.append(hl_text)
        plain_len += len(hl_text)
        if plain_len > s0:
            spans.append((s0, plain_len))
        pos = idx_c + close_len

    plain = "".join(plain_parts)
    edits = _find_untrusted_tag_edits(plain)
    cleaned = _apply_edits(plain, edits)
    if not spans:
        return cleaned

    # 2. Map highlight spans through the edits in O(len(spans) + len(edits))
    def _map_index(idx: int, *, is_end: bool) -> int:
        delta = 0
        for e0, e1, rep in edits:
            if is_end:
                if e0 >= idx:
                    break
                if e1 <= idx:
                    delta += len(rep) - (e1 - e0)
                else:
                    return e0 + delta + len(rep)
            else:
                if e1 <= idx:
                    delta += len(rep) - (e1 - e0)
                elif e0 < idx < e1:
                    return e0 + delta
                else:
                    break
        return idx + delta

    out: list[str] = []
    cur = 0
    for s0, s1 in spans:
        m0 = _map_index(s0, is_end=False)
        m1 = _map_index(s1, is_end=True)
        if m0 < cur:
            m0 = cur
        if m1 <= m0:
            continue
        out.append(cleaned[cur:m0])
        out.append("[[")
        out.append(cleaned[m0:m1])
        out.append("]]")
        cur = m1
    out.append(cleaned[cur:])
    return "".join(out)


def new_untrusted_tag_id() -> str:
    """Return a fresh random per-answer tag id for <untrusted-content id=\"...\">."""
    return secrets.token_hex(8)


def wrap_untrusted(value: str | None, *, tag_id: str | None = None) -> str | None:
    """Wrap file or chat text in <untrusted-content id="..."> tags and neutralise embedded tags."""
    if value is None:
        return None
    tid = tag_id if tag_id else new_untrusted_tag_id()
    neutralized = _neutralize_untrusted_tags(value)
    return f'<{UNTRUSTED_TAG} id="{tid}">{neutralized}</{UNTRUSTED_TAG} id="{tid}">'


def is_denied_secret_path(candidate: str) -> bool:
    """Return True if candidate matches any secret path or filename denylist pattern."""
    if any(rx.search(candidate) for rx in _DENY_PATH_PATTERNS):
        return True
    base = candidate.rsplit("/", 1)[-1]
    return any(rx.search(base) for rx in _DENY_BASENAME_PATTERNS)


def is_under_root(candidate: str, root: str) -> bool:
    return is_same_or_parent_path(root, candidate)


@dataclass(frozen=True)
class SourceReference:
    path: str
    source_id: str
    content_sha256: str
    extracted_sha256: str | None
    generation_id: str | None
    policy_version: int
    kind: str
    size_bytes: int | None = None


class ReadSession:
    """Tracks paths returned by search or timeline within one server process."""

    def __init__(self, max_paths: int = MAX_GRANTED_PATHS) -> None:
        self.max_paths = max_paths
        self._receipts: OrderedDict[str, SourceReference] = OrderedDict()

    def _key(self, raw_path: str) -> str:
        return os.path.normpath(raw_path)

    def grant_reference(self, ref: SourceReference) -> None:
        key = self._key(ref.path)
        if key in self._receipts:
            self._receipts.move_to_end(key)
        self._receipts[key] = ref
        while len(self._receipts) > self.max_paths:
            self._receipts.popitem(last=False)

    def grant_from_results(
        self,
        results: Iterable[dict[str, Any]],
        *,
        generation_id: str | None,
        policy_version: int,
    ) -> None:
        for item in results:
            path = item.get("path")
            source_id = item.get("source_id")
            sha = item.get("content_sha256")
            kind = item.get("kind")
            if not (isinstance(path, str) and isinstance(source_id, str) and isinstance(sha, str) and isinstance(kind, str)):
                continue
            ref = SourceReference(
                path=path,
                source_id=source_id,
                content_sha256=sha,
                extracted_sha256=item.get("extracted_sha256"),
                generation_id=generation_id,
                policy_version=policy_version,
                kind=kind,
                size_bytes=item.get("size_bytes"),
            )
            self.grant_reference(ref)

    def has(self, path: str) -> bool:
        if not isinstance(path, str) or not path:
            return False
        return self._key(path) in self._receipts

    def receipt(self, path: str) -> SourceReference | None:
        if not isinstance(path, str) or not path:
            return None
        return self._receipts.get(self._key(path))

    @property
    def size(self) -> int:
        return len(self._receipts)


def _has_symlink_under_root(path_str: str, root_str: str) -> bool:
    """Check whether any path component below root_str (up to and including path_str) is a symlink."""
    norm_path = os.path.normpath(path_str)
    norm_root = os.path.normpath(root_str)
    if norm_path == norm_root:
        return False
    prefix = "/" if norm_root == "/" else norm_root.rstrip("/") + "/"
    if not norm_path.startswith(prefix):
        return False
    rel = norm_path[len(prefix) :]
    current = norm_root
    for part in rel.split("/"):
        if not part:
            continue
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
    return False


def _hash_stream_all(stream: Any) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    while True:
        block = stream.read(1024 * 1024)
        if not block:
            break
        digest.update(block)
        total += len(block)
    return digest.hexdigest(), total


def _hash_stream_prefix(stream: Any, length: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    remaining = length
    total = 0
    while remaining > 0:
        block = stream.read(min(1024 * 1024, remaining))
        if not block:
            break
        digest.update(block)
        total += len(block)
        remaining -= len(block)
    return digest.hexdigest(), total


def _rebase_under_configured_roots(norm: str, valid_roots: list[str]) -> tuple[str, list[str]]:
    """Map a path reached via symlinked ancestors (such as TMPDIR or HOME) or different letter case
    onto its canonical configured root without following any symbolic link inside a root."""
    exact_direct = []
    for rr in valid_roots:
        base = os.path.normpath(rr)
        prefix = "/" if base == "/" else base.rstrip("/") + "/"
        if norm == base or norm.startswith(prefix):
            exact_direct.append(rr)
    if exact_direct:
        return norm, exact_direct

    # Walk ancestors top-down (shallowest first) so symlinks inside a root are never bypassed
    real_root_set = set(valid_roots)
    parts = Path(norm).parts
    if not parts:
        return norm, []
    cur = parts[0]
    for idx in range(1, len(parts)):
        cur = os.path.join(cur, parts[idx])
        cur_real = os.path.realpath(cur)
        if cur_real in real_root_set:
            tail = parts[idx + 1 :]
            rebased = os.path.join(cur_real, *tail) if tail else cur_real
            return os.path.normpath(rebased), [cur_real]
        for rr in valid_roots:
            if same_path_identity(cur, rr):
                tail = parts[idx + 1 :]
                rebased = os.path.join(rr, *tail) if tail else rr
                return os.path.normpath(rebased), [rr]
    return norm, []


def read_guarded(
    requested: str,
    *,
    session: ReadSession | None,
    registry: dict[str, Any],
    db_dir: str | Path,
    offset: int = 1,
    limit_lines: int = READ_LINES_DEFAULT,
    require_session: bool = True,
    read_timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """Read a line window from an indexed path after passing every security and integrity guard."""
    if (
        not isinstance(requested, str)
        or not requested
        or "\x00" in requested
        or len(requested) > PATH_MAX_CHARS
        or has_unsafe_path_chars(requested)
    ):
        raise GuardError("INVALID_PATH", "path must be a non-empty string within length and character limits")
    if not os.path.isabs(requested):
        raise GuardError("NOT_ABSOLUTE", "path must be an absolute filesystem path")
    if ".." in Path(requested).parts:
        raise GuardError("PATH_TRAVERSAL", "path must not contain '..' segments")

    norm = os.path.normpath(requested)
    if is_denied_secret_path(requested) or is_denied_secret_path(norm):
        raise GuardError("DENIED_NAME", "path matches the secret-name denylist and is never readable")

    reg = with_forgotten(registry, db_dir)
    valid_roots: list[str] = []
    for src in reg.get("sources", []):
        ok_root, _reason, stored_root = validate_source_root(
            src,
            beehaus_data_dir=Path(db_dir),
            require_exists=False,
        )
        if ok_root:
            valid_roots.append(stored_root)
    target, matching_roots = _rebase_under_configured_roots(norm, valid_roots)

    ref: SourceReference | None = None
    if require_session:
        if session is None:
            raise GuardError("NOT_GRANTED", "path was not returned by search or timeline in this session")
        ref = session.receipt(target) or session.receipt(norm)
        if ref is None and not matching_roots:
            # Handle folder removed from config after search when TMPDIR/HOME is a symlink
            ref = session.receipt(os.path.realpath(norm))
        if ref is None:
            raise GuardError("NOT_GRANTED", "path was not returned by search or timeline in this session")

    forgotten = load_forgotten(db_dir)
    if is_forgotten(target, forgotten):
        raise GuardError("FORGOTTEN", "path has been forgotten and is not readable")

    if not matching_roots:
        raise GuardError("OUTSIDE_ROOTS", "path is not under any currently configured folder")

    # Check intermediate symlinks below configured roots before open
    if any(_has_symlink_under_root(target, r) for r in matching_roots):
        raise GuardError("SYMLINK_REJECTED", "symbolic links are not followed when reading files")

    # Open once without following symlinks on any directory or leaf component below the root
    try:
        fd = open_file_nofollow_under_root(Path(target), matching_roots[0])
    except OSError as err:
        if err.errno in (errno.ELOOP, errno.ENOTDIR):
            raise GuardError("SYMLINK_REJECTED", "symbolic links are not followed when reading files") from err
        if err.errno == errno.ENOENT:
            raise GuardError("NOT_FOUND", "file no longer exists") from err
        raise GuardError("UNREADABLE", "file could not be opened") from err

    eff_timeout = (
        float(read_timeout_seconds)
        if read_timeout_seconds is not None
        else READ_FILE_TIMEOUT_SECONDS
    )
    try:
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise GuardError("NOT_A_FILE", "path is not a regular file")

            real = os.path.realpath(target)
            if is_denied_secret_path(real):
                raise GuardError("DENIED_NAME", "resolved path matches the secret-name denylist")
            if is_forgotten(real, forgotten):
                raise GuardError("FORGOTTEN", "resolved path has been forgotten")

            if not any(is_under_root(real, rr) for rr in valid_roots):
                raise GuardError("OUTSIDE_ROOTS", "resolved path escapes configured folders")

            verdict_req = policy(target, reg)
            verdict_real = policy(real, reg)
            for verdict in (verdict_req, verdict_real):
                if not verdict["ok"]:
                    reason = verdict.get("reason", "")
                    if reason == "operator-forgotten":
                        raise GuardError("FORGOTTEN", "path has been forgotten")
                    if reason == "secret-shaped-name":
                        raise GuardError("DENIED_NAME", "path matches the secret-name denylist")
                    if verdict.get("code") == "OUTSIDE_SOURCE":
                        raise GuardError("OUTSIDE_ROOTS", "path is outside configured sources")
                    raise GuardError("POLICY_DENIED", f"path excluded by policy ({reason})")

            verdict_kind = verdict_req.get("kind")
            if verdict_kind in ("doc", "concept") and st.st_size > READ_DOCUMENT_MAX_BYTES:
                raise GuardError(
                    "FILE_TOO_LARGE",
                    f"file exceeds the {READ_DOCUMENT_MAX_BYTES} byte limit",
                )

            safe_offset = offset if isinstance(offset, int) and not isinstance(offset, bool) and offset >= 1 else 1
            safe_limit = (
                min(max(limit_lines, 1), READ_LINES_MAX)
                if isinstance(limit_lines, int) and not isinstance(limit_lines, bool)
                else READ_LINES_DEFAULT
            )
            # Taking the text out of a long chat again needs seconds. 4 MB of a compressed one are about 32 MB.
            long_size = TRANSCRIPT_MAX_BYTES // 8 if is_compressed(Path(target)) else TRANSCRIPT_MAX_BYTES
            passages = None

            db_file = Path(db_dir) / "index.db"
            if not db_file.exists():
                raise GuardError("NO_INDEX", "search index does not exist yet")

            db = connect(db_file)
            try:
                db.execute("BEGIN")
                query = (
                    "SELECT source_id, kind, sha256, extracted_sha256, size_bytes, dev, ino, id "
                    "FROM documents WHERE path=?"
                )
                row = db.execute(query, (target,)).fetchone()
                if row is None and real != target:
                    row = db.execute(query, (real,)).fetchone()
                is_long = row is not None and row[1] not in ("doc", "concept") and st.st_size > long_size
                if is_long:
                    passages = lines_from_passages(db, row[7], safe_offset, safe_limit)
            finally:
                db.close()

            if row is None:
                raise GuardError("NOT_INDEXED", "path is not present in the current index")

            source_id, kind, idx_sha256, idx_extracted_sha256, idx_size, idx_dev, idx_ino, _ = row
            if verdict_req.get("source_id") != source_id or verdict_real.get("source_id") != source_id:
                raise GuardError("POLICY_DENIED", "path source no longer matches the index")

            if require_session and ref is not None:
                if ref.source_id != source_id:
                    raise GuardError("POLICY_DENIED", "path source changed since search")
                if ref.content_sha256 != idx_sha256 and not is_long:  # a long chat in use changes all the time
                    raise GuardError("CONTENT_CHANGED", "file changed in index since search; search again")
                expected_sha = ref.content_sha256
            else:
                expected_sha = idx_sha256

            is_transcript = kind not in ("doc", "concept")
            if not is_transcript and st.st_size > READ_DOCUMENT_MAX_BYTES:
                raise GuardError("FILE_TOO_LARGE", f"file exceeds the {READ_DOCUMENT_MAX_BYTES} byte limit")

            appended = False
            eff_timeout = (
                float(read_timeout_seconds)
                if read_timeout_seconds is not None
                else file_timeout_for(Path(target), st.st_size)
            )
            with file_time_limit(eff_timeout):
                if is_long:
                    if passages is None or (st.st_dev, st.st_ino) != (idx_dev, idx_ino) or st.st_size < idx_size:
                        raise GuardError("CONTENT_CHANGED", "file changed since it was indexed; search again")
                    window, total_lines = passages
                    window = redact_text("\n".join(window)).split("\n") if window else []
                    appended = st.st_size > idx_size
                elif is_transcript and isinstance(idx_size, int) and idx_size > 0 and st.st_size > idx_size:
                    obs_sha, obs_bytes = _hash_stream_prefix(stream, idx_size)
                    if obs_bytes != idx_size or obs_sha != expected_sha:
                        raise GuardError("CONTENT_CHANGED", "file content differs from indexed hash; search again")
                    stream.seek(0)
                    _, raw_text = extract_from_binary_stream(stream, Path(target), kind)
                    redacted = redact_text(raw_text)
                    appended = True
                elif is_transcript:
                    obs_sha, _ = _hash_stream_all(stream)
                    if obs_sha != expected_sha:
                        raise GuardError("CONTENT_CHANGED", "file content differs from indexed hash; search again")
                    stream.seek(0)
                    _, raw_text = extract_from_binary_stream(stream, Path(target), kind)
                    redacted = redact_text(raw_text)
                    if idx_extracted_sha256 and hashlib.sha256(redacted.encode("utf8")).hexdigest() != idx_extracted_sha256:
                        raise GuardError("CONTENT_CHANGED", "extracted transcript differs from indexed hash; search again")
                else:
                    raw_bytes = stream.read(READ_DOCUMENT_MAX_BYTES + 1)
                    if len(raw_bytes) > READ_DOCUMENT_MAX_BYTES:
                        raise GuardError("FILE_TOO_LARGE", f"file exceeds the {READ_DOCUMENT_MAX_BYTES} byte limit")
                    obs_sha = hashlib.sha256(raw_bytes).hexdigest()
                    if obs_sha != expected_sha:
                        raise GuardError("CONTENT_CHANGED", "file content differs from indexed hash; search again")
                    redacted = redact_text(decode_text_bytes(raw_bytes))
                if not is_long:
                    all_lines = redacted.split("\n")
                    window = all_lines[safe_offset - 1 : safe_offset - 1 + safe_limit]
                    total_lines = len(all_lines)

            # Post-read identity check (guards against symlink/file swap during read)
            try:
                post_lstat = os.lstat(target)
            except OSError as err:
                raise GuardError("FILE_CHANGED", "path changed during read") from err
            if stat.S_ISLNK(post_lstat.st_mode):
                raise GuardError("SYMLINK_REJECTED", "path became a symbolic link during read")
            if (post_lstat.st_dev, post_lstat.st_ino) != (st.st_dev, st.st_ino) or os.path.realpath(target) != real:
                raise GuardError("FILE_CHANGED", "file identity changed during read")

            return {
                "path": target,
                "kind": kind,
                "offset": safe_offset,
                "limit_lines": safe_limit,
                "returned_lines": len(window),
                "total_lines": total_lines,
                "has_more": (safe_offset - 1 + len(window)) < total_lines,
                "content": "\n".join(window),
                "content_kind": "normalized_conversation" if is_transcript else "document",
                "line_basis": "normalized_conversation" if is_transcript else "source_file",
                **({"appended": True} if appended else {}),
            }
    except GuardError:
        raise
    except BinaryFileError as err:
        raise GuardError("BINARY_FILE", "file contains NUL characters and cannot be read as text") from err
    except ZstdError as err:
        raise GuardError("UNREADABLE", "the compressed chat is damaged") from err
    except LeftOutChat as err:
        raise GuardError("NOT_INDEXED", "path is not present in the current index") from err
    except ProcessingTimeout as err:
        raise GuardError(
            "READ_TIMEOUT",
            f"reading and cleaning file exceeded the {eff_timeout:g}s time limit",
        ) from err
    except OSError as err:
        raise GuardError("UNREADABLE", "file read failed") from err
