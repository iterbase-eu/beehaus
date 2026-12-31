"""Declarative source policy and forgotten-path tombstones shared by indexing and reads."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import fcntl
import fnmatch
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any, Iterator

from .config import (
    ConfigError,
    canonical_index_path,
    ensure_private_dir,
    fold_path_key,
    has_unsafe_filename_chars,
    has_valid_marker,
    is_same_or_parent_path,
    load_config,
    same_path_identity,
    validate_source_root,
)


class ForgottenListError(ConfigError):
    """Raised when forgotten.json exists but is damaged, unreadable, or invalid."""

_SEGMENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_CANONICAL_ORIGINAL_TAILS = frozenset({
    (),
    (".system_generated",),
    (".system_generated", "logs"),
    (".system_generated", "logs", "transcript.jsonl"),
})
_COMPILED_CACHE: dict[Any, Any] = {}
_COMPILED_CACHE_MAX = 32
_FORGOTTEN_CACHE: dict[str, tuple[tuple[Any, ...], frozenset[str]]] = {}
_FORGOTTEN_CACHE_MAX = 32


def _configured_roots(roots: list[str] | tuple[str, ...] | None = None) -> list[str]:
    """Return configured source root paths from roots or config.json, ignoring broken config."""
    if roots is not None:
        return [r for r in roots if isinstance(r, str) and r]
    try:
        cfg = load_config()
    except ConfigError:
        return []
    if not isinstance(cfg, dict):
        return []
    out: list[str] = []
    for src in cfg.get("sources", ()):
        if isinstance(src, dict) and isinstance(src.get("root"), str) and src["root"]:
            out.append(src["root"])
    return out


def _canonical_path(
    target: str | Path,
    roots: list[str] | tuple[str, ...] | None = None,
) -> str:
    """Return the canonical index-spelling path for target."""
    canonical, _ = canonical_index_path(target, roots)
    return canonical


def forgotten_file(db_dir: str | Path) -> Path:
    return Path(db_dir) / "forgotten.json"


def _forgotten_lock_file(db_dir: str | Path) -> Path:
    return Path(db_dir) / "forgotten.lock"


@contextmanager
def _forgotten_lock(db_dir: str | Path, *, exclusive: bool) -> Iterator[Path | None]:
    directory = Path(db_dir)
    if exclusive:
        directory = ensure_private_dir(directory)
        lock_path = _forgotten_lock_file(directory)
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        except OSError as err:
            raise ForgottenListError(f"Beehaus forgotten lock {lock_path} could not be opened safely.") from err
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield directory
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
        return

    if not directory.exists():
        yield None
        return

    target = forgotten_file(directory)
    lock_path = _forgotten_lock_file(directory)
    need_lock = target.exists() or target.is_symlink() or lock_path.exists() or lock_path.is_symlink() or has_valid_marker(directory)
    if not need_lock:
        yield directory
        return

    fd: int | None = None
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
    except OSError as err:
        if err.errno == errno.ELOOP:
            raise ForgottenListError(f"Beehaus forgotten lock {lock_path} is a symbolic link.") from err
        if lock_path.exists() and not lock_path.is_symlink():
            try:
                fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW)
            except OSError:
                fd = None
        else:
            fd = None

    if fd is None:
        yield directory
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield directory
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _read_forgotten_unlocked(
    target: Path,
    *,
    roots: list[str] | tuple[str, ...] | None = None,
) -> frozenset[str]:
    """Read and validate forgotten.json while the caller holds the lock."""
    if target.is_symlink():
        raise ForgottenListError(
            f"Beehaus forgotten list {target} is a symbolic link and cannot be trusted."
        )
    if not target.exists():
        return frozenset()
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except OSError as err:
        raise ForgottenListError(f"Beehaus forgotten list {target} could not be read.") from err
    try:
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ForgottenListError(f"Beehaus forgotten list {target} is not a regular file.")
            raw_bytes = handle.read()
    except ForgottenListError:
        raise
    except OSError as err:
        raise ForgottenListError(f"Beehaus forgotten list {target} could not be read.") from err
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ForgottenListError(f"Beehaus forgotten list {target} is not valid UTF-8.") from err
    try:
        raw = json.loads(raw_text)
    except (ValueError, RecursionError) as err:
        raise ForgottenListError(
            f"Beehaus forgotten list {target} is damaged and not valid JSON."
        ) from err
    if not isinstance(raw, dict):
        raise ForgottenListError(f"Beehaus forgotten list {target} must contain a JSON object.")
    paths = raw.get("paths")
    if not isinstance(paths, list):
        raise ForgottenListError(
            f"Beehaus forgotten list {target} has a missing or invalid 'paths' list."
        )
    eff_roots = _configured_roots(roots)
    out: set[str] = set()
    for item in paths:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise ForgottenListError(
                f"Beehaus forgotten list {target} contains an invalid path entry."
            )
        out.add(_canonical_path(item, eff_roots))
    return frozenset(out)


def _write_forgotten_unlocked(
    directory: Path,
    paths: Any,
    *,
    roots: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Atomically persist sorted canonical forgotten paths while the caller holds the lock."""
    eff_roots = _configured_roots(roots)
    ordered = sorted({_canonical_path(p, eff_roots) for p in paths if isinstance(p, str) and p})
    fd, tmp = tempfile.mkstemp(prefix=".forgotten.", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"schema_version": 1, "paths": ordered}, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, forgotten_file(directory))
        _FORGOTTEN_CACHE.pop(os.path.realpath(os.path.abspath(str(directory))), None)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return ordered


def load_forgotten(db_dir: str | Path | None) -> frozenset[str]:
    if not db_dir:
        return frozenset()
    norm_dir = os.path.realpath(os.path.abspath(str(db_dir)))
    with _forgotten_lock(norm_dir, exclusive=False) as locked_dir:
        if locked_dir is None:
            return frozenset()
        target = forgotten_file(locked_dir)
        if target.is_symlink():
            raise ForgottenListError(f"Beehaus forgotten list {target} is a symbolic link and cannot be trusted.")
        try:
            st = os.lstat(target)
            sig: tuple[Any, ...] = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError:
            sig = (None, None, None)
        except OSError as err:
            raise ForgottenListError(f"Beehaus forgotten list {target} could not be inspected.") from err
        cached = _FORGOTTEN_CACHE.get(norm_dir)
        if cached is not None and cached[0] == sig:
            return cached[1]
        if sig[0] is None:
            result: frozenset[str] = frozenset()
        else:
            result = _read_forgotten_unlocked(target)
        if len(_FORGOTTEN_CACHE) >= _FORGOTTEN_CACHE_MAX:
            _FORGOTTEN_CACHE.pop(next(iter(_FORGOTTEN_CACHE)))
        _FORGOTTEN_CACHE[norm_dir] = (sig, result)
        return result


def save_forgotten(db_dir: str | Path, paths: Any) -> list[str]:
    with _forgotten_lock(db_dir, exclusive=True) as directory:
        assert directory is not None
        return _write_forgotten_unlocked(directory, paths)


def forget_path_detailed(
    db_dir: str | Path,
    target: str | Path,
    *,
    purge_index: bool = True,
    checkpoint_timeout_seconds: float = 5.0,
    roots: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Record target in forgotten.json using index spelling and purge it from index.db."""
    eff_roots = _configured_roots(roots)
    resolved, exists = canonical_index_path(target, eff_roots)
    with _forgotten_lock(db_dir, exclusive=True) as directory:
        assert directory is not None
        current = set(_read_forgotten_unlocked(forgotten_file(directory), roots=eff_roots))
        current.add(resolved)
        ordered = _write_forgotten_unlocked(directory, current, roots=eff_roots)
    purge_info: dict[str, Any] = {
        "purged": 0,
        "target_purged": 0,
        "checkpoint_complete": True,
        "warning": None,
    }
    if purge_index:
        from .writer import purge_forgotten_from_index_detailed

        purge_info = purge_forgotten_from_index_detailed(
            db_dir,
            checkpoint_timeout_seconds=checkpoint_timeout_seconds,
            target_path=resolved,
        )
    target_purged = int(purge_info.get("target_purged", purge_info["purged"]))
    note: str | None = None
    if not exists:
        note = f"Path does not exist on disk: {resolved}"
    elif purge_index and target_purged == 0:
        note = f"Nothing from {resolved} was in the index."
    return {
        "forgotten": resolved,
        "exists": exists,
        "paths": ordered,
        "purged": purge_info["purged"],
        "target_purged": target_purged,
        "checkpoint_complete": purge_info["checkpoint_complete"],
        "warning": purge_info.get("warning"),
        "note": note,
    }


def forget_path(
    db_dir: str | Path,
    target: str | Path,
    *,
    purge_index: bool = True,
    roots: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Add target to forgotten.json and return the updated sorted list."""
    return forget_path_detailed(
        db_dir,
        target,
        purge_index=purge_index,
        roots=roots,
    )["paths"]


def unforget_path(
    db_dir: str | Path,
    target: str | Path,
    *,
    roots: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Remove target (and any path with the same identity) from forgotten.json."""
    eff_roots = _configured_roots(roots)
    resolved, _exists = canonical_index_path(target, eff_roots)
    with _forgotten_lock(db_dir, exclusive=True) as directory:
        assert directory is not None
        existing = _read_forgotten_unlocked(forgotten_file(directory), roots=eff_roots)
        forms = all_forms(resolved)
        current = {p for p in existing if p not in forms and not same_path_identity(p, resolved)}
        return _write_forgotten_unlocked(directory, current, roots=eff_roots)


def with_forgotten(registry: dict[str, Any], db_dir: str | Path | None) -> dict[str, Any]:
    loaded = load_forgotten(db_dir)
    extra: dict[str, Any] = {}
    if loaded or "_forgotten" in registry:
        extra["_forgotten"] = loaded
    if db_dir:
        extra["_beehaus_data_dir"] = os.path.realpath(os.path.abspath(str(db_dir)))
    if not extra:
        return registry
    return {**registry, **extra}


class ForgottenMatcher:
    """Fast matcher for forgotten paths using exact text, NFC-lowercase, and filesystem identity."""

    __slots__ = (
        "exact",
        "folded_map",
        "existing_set",
        "existing_dir_paths",
        "unstat_existing_paths",
        "existing_file_inodes",
        "existing_ino_numbers",
        "gemini_chats",
        "_dir_match_cache",
    )

    def __init__(self, forgotten: frozenset[str] | set[str]) -> None:
        exact_set: set[str] = set()
        folded_map: dict[str, list[str]] = {}
        existing_set: set[str] = set()
        existing_dir_paths: list[str] = []
        unstat_existing_paths: list[str] = []
        existing_file_inodes: dict[tuple[int, int], list[str]] = {}
        existing_ino_numbers: set[int] = set()

        # The chats of subagents of Gemini CLI are in a folder with the id of the chat.
        self.gemini_chats = frozenset(filter(None, map(_gemini_parent, forgotten)))
        # A forgotten chat stays forgotten when its agent gives the file another name or place.
        for norm in {form for raw in forgotten for form in all_forms(raw.rstrip("/") or "/")}:
            exact_set.add(norm)
            folded_map.setdefault(fold_path_key(norm), []).append(norm)
            try:
                st = os.stat(norm)
            except OSError:
                if os.path.exists(norm):
                    existing_set.add(norm)
                    unstat_existing_paths.append(norm)
                continue
            existing_set.add(norm)
            existing_ino_numbers.add(st.st_ino)
            if stat.S_ISDIR(st.st_mode):
                existing_dir_paths.append(norm)
            else:
                existing_file_inodes.setdefault((st.st_dev, st.st_ino), []).append(norm)

        self.exact = frozenset(exact_set)
        self.folded_map = {k: tuple(v) for k, v in folded_map.items()}
        self.existing_set = frozenset(existing_set)
        self.existing_dir_paths = tuple(existing_dir_paths)
        self.unstat_existing_paths = tuple(unstat_existing_paths)
        self.existing_file_inodes = {k: tuple(v) for k, v in existing_file_inodes.items()}
        self.existing_ino_numbers = frozenset(existing_ino_numbers)
        self._dir_match_cache: dict[str, bool] = {}

    def _matches_folded(self, norm: str) -> bool:
        """Compare NFC-lowercased prefixes first, then confirm with the filesystem."""
        cur = norm.rstrip("/") or "/"
        while True:
            candidates = self.folded_map.get(fold_path_key(cur))
            if candidates:
                for blocked in candidates:
                    if blocked in self.existing_set:
                        try:
                            if os.path.samefile(cur, blocked):
                                return True
                        except OSError:
                            pass
                    elif is_same_or_parent_path(blocked, norm):
                        return True
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        return False

    def _matches_file_inode(
        self,
        norm: str,
        stat_result: os.stat_result | None,
        inode: int | None,
    ) -> bool:
        """Check whether norm has the same device and inode as an existing forgotten file."""
        if stat_result is not None:
            key = (stat_result.st_dev, stat_result.st_ino)
        elif inode is not None:
            if inode not in self.existing_ino_numbers:
                return False
            try:
                st = os.stat(norm)
            except OSError:
                return False
            key = (st.st_dev, st.st_ino)
        else:
            try:
                st = os.stat(norm)
            except OSError:
                return False
            key = (st.st_dev, st.st_ino)
        matched_files = self.existing_file_inodes.get(key)
        if not matched_files:
            return False
        for blocked in matched_files:
            try:
                if os.path.samefile(norm, blocked):
                    return True
            except OSError:
                pass
        return False

    def _matches_dir_ancestors(self, start_path: str) -> bool:
        """Check with caching whether start_path or any parent matches a forgotten folder."""
        cur = start_path.rstrip("/") or "/"
        visited: list[str] = []
        matched = False
        while True:
            cached = self._dir_match_cache.get(cur)
            if cached is not None:
                matched = cached
                break
            visited.append(cur)
            for blocked in self.existing_dir_paths:
                try:
                    if os.path.samefile(cur, blocked):
                        matched = True
                        break
                except OSError:
                    pass
            if matched:
                break
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        if len(self._dir_match_cache) < 4096:
            for item in visited:
                self._dir_match_cache[item] = matched
        return matched

    def _matches_unstat_existing(self, norm: str) -> bool:
        """Confirm samefile for existing paths whose stat failed under partial test mocks."""
        cur = norm.rstrip("/") or "/"
        while True:
            for blocked in self.unstat_existing_paths:
                try:
                    if os.path.samefile(cur, blocked):
                        return True
                except OSError:
                    pass
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        return False

    def matches(
        self,
        norm: str,
        *,
        already_real: bool = True,
        stat_result: os.stat_result | None = None,
        inode: int | None = None,
        is_dir: bool | None = None,
    ) -> bool:
        """Return True if norm matches any forgotten file or directory."""
        if not self.exact:
            return False
        cur = norm.rstrip("/") or "/"
        while True:
            if cur in self.exact:
                return True
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent

        if self._matches_folded(norm):
            return True

        if self.gemini_chats and _gemini_parent(norm) in self.gemini_chats:
            return True

        if not self.existing_set:
            return False

        if self.existing_file_inodes and self._matches_file_inode(norm, stat_result, inode):
            return True

        if self.existing_dir_paths:
            check_self = (
                is_dir is True
                or (stat_result is not None and stat.S_ISDIR(stat_result.st_mode))
                or (is_dir is None and (not already_real or os.path.isdir(norm)))
            )
            start = norm if check_self else os.path.dirname(norm.rstrip("/") or "/")
            if self._matches_dir_ancestors(start):
                return True

        if self.unstat_existing_paths and self._matches_unstat_existing(norm):
            return True
        return False


def compile_forgotten(forgotten: frozenset[str] | set[str] | None) -> ForgottenMatcher | None:
    """Compile a set of forgotten paths into a reusable ForgottenMatcher."""
    if not forgotten:
        return None
    return ForgottenMatcher(forgotten)


def is_forgotten(
    candidate_str: str,
    forgotten: frozenset[str] | set[str],
    *,
    already_real: bool = False,
    matcher: ForgottenMatcher | None = None,
    stat_result: os.stat_result | None = None,
    inode: int | None = None,
    is_dir: bool | None = None,
) -> bool:
    """Return True if candidate_str is blocked by forgotten paths."""
    if not forgotten and matcher is None:
        return False
    norm = candidate_str if already_real else _canonical_path(candidate_str)
    active_matcher = matcher if matcher is not None else ForgottenMatcher(forgotten)
    return active_matcher.matches(
        norm,
        already_real=already_real,
        stat_result=stat_result,
        inode=inode,
        is_dir=is_dir,
    )


_CHAT_ENDINGS = (".jsonl.zst", ".jsonl", ".json")


def chat_endings(source: dict[str, Any]) -> tuple[str, ...]:
    """Return the endings that chats of this source have. Without a pattern it is .jsonl alone."""
    if source.get("kind") in ("chatgpt", "claude-ai"):
        return (".txt",)
    patterns = [pat.lower() for pat in source.get("include_patterns") or () if isinstance(pat, str)]
    named = (end for end in _CHAT_ENDINGS if any(pat.endswith(end) for pat in patterns))
    return tuple(dict.fromkeys((".jsonl", *named)))


def has_chat_ending(name: str, endings: tuple[str, ...]) -> bool:
    """Return True if a file is a chat by its ending. A name that is nothing but the ending is none."""
    lower = name.lower()
    return lower.endswith(endings) and lower not in endings


_CODEX_CHAT_RE = re.compile(
    r"(?P<root>.*)/(?:sessions/(?:.*/)?|archived_sessions/)(?P<name>rollout-(?:(\d{4})-(\d\d)-(\d\d)T)?[^/]+)"
)
_CLAUDE_CHAT_RE = re.compile(r".*/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_GEMINI_CHAT_RE = re.compile(r"(?P<folder>.*/chats)/session-.*-(?P<short>[^/-]{1,8})")
_GEMINI_SUBAGENT_RE = re.compile(r"(?P<folder>.*/chats)/(?P<parent>[^/]+)/[^/]+")


def all_forms(path: str) -> tuple[str, ...]:
    """Return the path and every other place where its agent may put the same chat, or a part of it.

    Codex turns X.jsonl into X.jsonl.zst and back, and moves a chat into its archive and back.
    Gemini CLI continues an old X.json as X.jsonl. Claude Code keeps the chats of subagents in the folder X.
    """
    ending = next((end for end in _CHAT_ENDINGS if path.lower().endswith(end)), None)
    if ending is None:
        return (path,)
    base = path[: -len(ending)]
    bases = [base]
    codex = _CODEX_CHAT_RE.fullmatch(base)
    if codex:
        root, name, *day = codex.group("root", "name", 3, 4, 5)
        bases.append(f"{root}/archived_sessions/{name}")
        if all(day):
            bases.append(f"{root}/sessions/{'/'.join(day)}/{name}")
    folders = [base] if _CLAUDE_CHAT_RE.fullmatch(base) else []
    return tuple(dict.fromkeys([path, *(one + end for one in bases for end in _CHAT_ENDINGS), *folders]))


def _gemini_parent(path: str) -> tuple[str, str] | None:
    """Return the folder and the short id of a Gemini CLI chat, for a subagent those of its parent."""
    base = path.rsplit(".", 1)[0]
    chat = _GEMINI_CHAT_RE.fullmatch(base)
    if chat:
        return fold_path_key(chat["folder"]), chat["short"].lower()
    subagent = _GEMINI_SUBAGENT_RE.fullmatch(base)
    return (fold_path_key(subagent["folder"]), subagent["parent"][:8].lower()) if subagent else None


def preferred_form(name: str) -> str | None:
    """Return the file that counts instead of this one if both have a chat in them."""
    lower = name.lower()
    if lower.endswith(".jsonl.zst"):
        return name[: -len(".zst")]
    return name + "l" if lower.endswith(".json") else None


def _secret_names_re(terms: list[str]) -> re.Pattern[str]:
    """Return one pattern for all names, in lower case, that look like a place for secrets.

    id_ is for the keys of ssh, not for android_build.md. An ending such as .key has to end there, or go on
    like .keys, .env2, .envrc or .envfile, so that api.keynote.md is an ordinary note.
    """
    parts = []
    for term in map(str.lower, terms):
        if term == "id_":
            parts.append(r"^id_|id_(?:rsa|dsa|ecdsa|ed25519|xmss)")
        elif term.startswith("."):
            parts.append(rf"^{re.escape(term)}|{re.escape(term)}(?:s|rc|file)?\d*(?![a-z0-9])")
        elif term:
            parts.append(re.escape(term))
    return re.compile("|".join(parts) or r"(?!)")


def _validated_sources(registry: dict[str, Any]) -> list[tuple[dict[str, Any], bool, str]]:
    data_dir_override = Path(registry["_beehaus_data_dir"]) if registry.get("_beehaus_data_dir") else None
    out: list[tuple[dict[str, Any], bool, str]] = []
    for source in registry["sources"]:
        ok_root, _reason, stored_root = validate_source_root(
            source,
            beehaus_data_dir=data_dir_override,
            require_exists=False,
        )
        out.append((source, ok_root, stored_root))
    return out


def _registry_signature(
    registry: dict[str, Any],
    validated: list[tuple[dict[str, Any], bool, str]],
) -> tuple[Any, ...]:
    sources_sig = tuple(
        (
            source["id"],
            stored_root,
            ok_root,
            source["kind"],
            source.get("visibility", "private"),
            bool(source.get("transcript")),
            bool(source.get("canonical_original")),
            tuple(source.get("include_patterns") or ()),
            tuple(source.get("include_dirs") or ()),
        )
        for source, ok_root, stored_root in validated
    )
    return (
        sources_sig,
        tuple(registry["secret_names"]),
        tuple(registry["deny_fragments"]),
        tuple(registry["deny_segments"]),
        tuple(registry["extensions"]),
    )


def compile_registry(registry: dict[str, Any]) -> tuple[Any, ...]:
    validated = _validated_sources(registry)
    sig = _registry_signature(registry, validated)
    cached = _COMPILED_CACHE.get(sig)
    if cached is not None:
        return cached
    compiled_sources = []
    for source, ok_root, root_abs in validated:
        if not ok_root:
            continue
        root_prefix = "/" if root_abs == "/" else root_abs + "/"
        depth = len(Path(root_abs).parts)
        patterns = source.get("include_patterns") or ()
        pattern_res = tuple(re.compile(fnmatch.translate(pat)) for pat in patterns)
        include_dirs = frozenset(source.get("include_dirs") or ())
        compiled_sources.append(
            (
                depth,
                root_abs,
                root_prefix,
                source["id"],
                source.get("visibility", "private"),
                source["kind"],
                bool(source.get("transcript")),
                chat_endings(source),
                bool(source.get("canonical_original")),
                pattern_res,
                include_dirs,
            )
        )
    compiled_sources.sort(key=lambda entry: entry[0], reverse=True)
    compiled = (
        tuple(compiled_sources),
        _secret_names_re(registry["secret_names"]),
        tuple(fragment.lower() for fragment in registry["deny_fragments"]),
        frozenset(term.lower() for term in registry["deny_segments"])
        | {"history", "backup", "backups", ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".password-store"},
        frozenset(ext.lower() for ext in registry["extensions"]),
    )
    if len(_COMPILED_CACHE) >= _COMPILED_CACHE_MAX:
        _COMPILED_CACHE.pop(next(iter(_COMPILED_CACHE)))
    _COMPILED_CACHE[sig] = compiled
    return compiled


_compile_registry = compile_registry


def _registry_roots(registry: dict[str, Any]) -> list[str]:
    """Return configured source root paths from an in-memory registry mapping."""
    sources = registry.get("sources", ()) if isinstance(registry, dict) else ()
    return [
        src["root"]
        for src in sources
        if isinstance(src, dict) and isinstance(src.get("root"), str) and src["root"]
    ]


def policy(
    path: str | Path,
    registry: dict[str, Any],
    *,
    already_real: bool = False,
    is_dir: bool | None = None,
    compiled: tuple[Any, ...] | None = None,
    forgotten_matcher: ForgottenMatcher | None = None,
    stat_result: os.stat_result | None = None,
    inode: int | None = None,
) -> dict[str, Any]:
    cand_str = str(path) if already_real else _canonical_path(path, _registry_roots(registry))
    if any(has_unsafe_filename_chars(seg) for seg in Path(cand_str).parts):
        return {"ok": False, "code": "DENIED", "reason": "invalid-filename"}
    forgotten = registry.get("_forgotten")
    if (forgotten or forgotten_matcher is not None) and is_forgotten(
        cand_str,
        forgotten or frozenset(),
        already_real=True,
        matcher=forgotten_matcher,
        stat_result=stat_result,
        inode=inode,
        is_dir=is_dir,
    ):
        return {"ok": False, "code": "DENIED", "reason": "operator-forgotten"}
    compiled_sources, secret_names_re, deny_fragments, deny_segments, extensions = (
        compiled if compiled is not None else compile_registry(registry)
    )

    matching = []
    best_depth = -1
    for src in compiled_sources:
        depth = src[0]
        if best_depth != -1 and depth < best_depth:
            break
        root_abs = src[1]
        if cand_str == root_abs:
            rel_str = ""
        elif cand_str.startswith(src[2]):
            rel_str = cand_str[len(src[2]) :]
        elif not already_real and is_same_or_parent_path(root_abs, cand_str):
            # Case-insensitive FS match: derive relative tail from parent matching root_abs
            cur = cand_str
            rel_parts: list[str] = []
            matched_root = False
            while True:
                if same_path_identity(cur, root_abs):
                    matched_root = True
                    break
                parent, base = os.path.split(cur)
                if not base or parent == cur:
                    break
                rel_parts.append(base)
                cur = parent
            if not matched_root:
                continue
            rel_str = "/".join(reversed(rel_parts))
        else:
            continue
        best_depth = depth
        matching.append((src, rel_str))

    original = False
    for src, rel_str in matching:
        if src[8]:
            steps = tuple(rel_str.split("/")) if rel_str else ()
            original = (
                len(steps) <= 4
                and bool(steps)
                and bool(_SEGMENT_RE.fullmatch(steps[0]))
                and steps[0].lower() not in deny_segments
                and steps[1:] in _CANONICAL_ORIGINAL_TAILS
            )

    slash = cand_str.rfind("/")
    name_lower = (cand_str[slash + 1 :] if slash != -1 else cand_str).lower()
    # In the chats of an agent the folders have the names of projects. A project may be called
    # external-secrets, history or build. The rules for names are for files, and for folders with notes.
    chats = bool(matching) and all(src[6] for src, _ in matching)
    if not (chats and is_dir) and secret_names_re.search(name_lower):
        return {"ok": False, "code": "DENIED", "reason": "secret-shaped-name"}

    cand_lower = cand_str.lower()
    for fragment in deny_fragments:
        if fragment in cand_lower and not (original and fragment == "/.system_generated/"):
            return {"ok": False, "code": "DENIED", "reason": "generated-or-historical-copy"}

    is_dir_checked: bool | None = is_dir
    dot = name_lower.rfind(".")
    suffix = name_lower[dot:] if 0 < dot < len(name_lower) - 1 else ""
    for src, rel_str in matching:
        if src[8] and not original and rel_str:
            continue
        if rel_str:
            rel_lower = rel_str.lower()
            parts = rel_lower.split("/")
            if chats:
                parts = [] if is_dir else parts[-1:]
            for part in parts:
                if (
                    part in deny_segments
                    or part.startswith((".tmp", "_restic-"))
                    or part.endswith((".bak", ".backup"))
                ):
                    return {"ok": False, "code": "DENIED", "reason": "denied-directory-or-backup"}
            if not chats and "data" in rel_lower:
                dir_flag = is_dir_checked
                if dir_flag is None and (rel_lower == "data" or rel_lower.endswith("/data")):
                    dir_flag = os.path.isdir(cand_str)
                    is_dir_checked = dir_flag
                lowered = "/" + rel_lower + ("/" if dir_flag else "")
                if "/data/" in lowered and "/docs/data/" not in lowered:
                    return {"ok": False, "code": "DENIED", "reason": "runtime-data"}
            include_dirs = src[10]
            if include_dirs:
                slash_pos = rel_str.find("/")
                if slash_pos != -1 and rel_str[:slash_pos] not in include_dirs:
                    continue
            if src[6]:
                extension_ok = has_chat_ending(name_lower, src[7])
            else:
                extension_ok = suffix in extensions
            pattern_res = src[9]
            pattern_ok = not pattern_res or any(rx.match(rel_str) for rx in pattern_res)
            if extension_ok and pattern_ok:
                return {
                    "ok": True,
                    "code": "OK",
                    "reason": "source-allowed",
                    "source_id": src[3],
                    "visibility": src[4],
                    "kind": src[5],
                }
            if is_dir_checked is None:
                is_dir_checked = os.path.isdir(cand_str)
            if is_dir_checked:
                if include_dirs and rel_str.split("/", 1)[0] not in include_dirs:
                    continue
                return {
                    "ok": True,
                    "code": "OK",
                    "reason": "source-allowed",
                    "source_id": src[3],
                    "visibility": src[4],
                    "kind": src[5],
                }
        else:
            return {
                "ok": True,
                "code": "OK",
                "reason": "source-allowed",
                "source_id": src[3],
                "visibility": src[4],
                "kind": src[5],
            }
    return {"ok": False, "code": "OUTSIDE_SOURCE", "reason": "not a canonical file under a named source"}
