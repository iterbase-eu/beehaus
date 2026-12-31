"""Configuration, XDG paths, permissions, folder validation, and marker files."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any

_DIR_LOCK = threading.Lock()

MARKER_FILENAME = ".beehaus-marker"
MARKER_CONTENT = {"app": "beehaus", "schema_version": 1}
SCHEMA_VERSION = 1
POLICY_VERSION = 1

PRIVATE_FOLDER_NAMES = frozenset({
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".password-store",
})

DEFAULT_DENY_SEGMENTS = [
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".password-store",
    "node_modules",
    "dist",
    "build",
    ".cache",
    "tmp",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    "target",
    "vendor",
    ".codex-worktrees",
    "worktrees",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    "scratch",
    "history",
    "backup",
    "backups",
]

DEFAULT_DENY_FRAGMENTS = [
    "/_restic-",
    "/.system_generated/",
    "/.claude/plugins/cache/",
]

DEFAULT_EXTENSIONS = [
    ".md",
    ".txt",
    ".rst",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".sh",
]

DEFAULT_SECRET_NAMES = [
    ".env",
    "id_",
    ".key",
    ".pem",
    "credentials",
    "secrets",
    "authorized_keys",
    "auth.json",
]

# Which files in the folder of an agent are chats. Codex can compress a chat that nobody used for a week
# (.jsonl.zst), Gemini CLI wrote .json until April 2026.
_CHAT_FILES: dict[str, dict[str, list[str]]] = {
    "claude-chats": {},
    "codex-chats": {
        "include_dirs": ["sessions", "archived_sessions"],
        "include_patterns": [
            "sessions/*.jsonl",
            "sessions/*.jsonl.zst",
            "archived_sessions/*.jsonl",
            "archived_sessions/*.jsonl.zst",
        ],
    },
    "antigravity-chats": {"include_patterns": ["*/.system_generated/logs/transcript.jsonl"]},
    "gemini-cli-chats": {
        "include_patterns": ["*/chats/session-*.jsonl", "*/chats/session-*.json", "*/chats/*/*.jsonl"],
    },
}

# The end of the id of a chat source whose folder was moved, for example with CLAUDE_CONFIG_DIR.
MOVED = "-moved"

# What versions before 1.1.1 wrote into config.json. If a source still has exactly these patterns,
# load_config puts the present ones in their place. Patterns that were changed by hand stay.
_OLD_CHAT_PATTERNS = {
    "codex-chats": [
        "sessions/*.jsonl",
        "sessions/**/*.jsonl",
        "archived_sessions/*.jsonl",
        "archived_sessions/**/*.jsonl",
    ],
    "gemini-cli-chats": ["*/chats/session-*.json"],
}


def chat_files(source_id: str) -> dict[str, list[str]]:
    """Return the folders and patterns of a chat source that Beehaus made, nothing for any other."""
    known = _CHAT_FILES.get(source_id.removesuffix(MOVED), {})
    return {key: list(values) for key, values in known.items()}


def home_dir() -> Path:
    env_home = os.environ.get("HOME")
    if env_home:
        return Path(env_home)
    return Path.home()


def config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (home_dir() / ".config")
    return base / "beehaus"


def data_dir() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else (home_dir() / ".local" / "share")
    return base / "beehaus"


def config_path(cfg_dir: Path | None = None) -> Path:
    return (cfg_dir or config_dir()) / "config.json"


def db_path(db_dir: Path | None = None) -> Path:
    return (db_dir or data_dir()) / "index.db"


class ConfigError(ValueError):
    """Raised when Beehaus config.json exists but cannot be parsed or is malformed."""


class DirectorySafetyError(ConfigError):
    """Raised when a Beehaus config/data directory cannot be safely adopted or used."""


def check_adoptable_dir(directory: Path) -> None:
    """Refuse to adopt a path that is a symlink, not a directory, or already non-empty without a marker."""
    if directory.is_symlink():
        raise DirectorySafetyError(f"Refused to use {directory}: path is a symbolic link.")
    if not directory.exists():
        return
    if not directory.is_dir():
        raise DirectorySafetyError(f"Refused to use {directory}: path exists and is not a directory.")
    if has_valid_marker(directory):
        return
    for attempt in range(20):
        try:
            names = [entry.name for entry in directory.iterdir()]
        except OSError as err:
            raise DirectorySafetyError(f"Refused to use {directory}: folder could not be inspected.") from err
        if not names:
            return
        if has_valid_marker(directory):
            return
        # Allow a concurrent Beehaus process finishing its atomic .marker.* -> .beehaus-marker write
        if attempt < 19 and all(name.startswith(".marker.") for name in names):
            time.sleep(0.005)
            continue
        raise DirectorySafetyError(
            f"Refused to use {directory}: folder exists, is not empty, and has no Beehaus marker."
        )


def ensure_private_dir(directory: Path) -> Path:
    with _DIR_LOCK:
        check_adoptable_dir(directory)
        if not directory.exists():
            directory.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                check_adoptable_dir(directory)
        os.chmod(directory, 0o700)
        write_marker(directory)
        return directory


def write_marker(directory: Path) -> Path:
    marker = directory / MARKER_FILENAME
    if marker.exists():
        return marker
    fd, tmp = tempfile.mkstemp(prefix=".marker.", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(MARKER_CONTENT, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, marker)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return marker


def has_valid_marker(directory: Path) -> bool:
    if not directory.is_dir() or directory.is_symlink():
        return False
    marker = directory / MARKER_FILENAME
    if not marker.is_file() or marker.is_symlink():
        return False
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
        return isinstance(data, dict) and data.get("app") == "beehaus"
    except (OSError, ValueError):
        return False


def default_config(sources: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    resolved_sources: list[dict[str, Any]] = []
    for src in sources or []:
        if isinstance(src, dict) and isinstance(src.get("root"), str) and src["root"]:
            entry = dict(src)
            entry["root"], _ = canonical_disk_path(entry["root"])
            resolved_sources.append(entry)
        else:
            resolved_sources.append(src)
    return {
        "schema_version": SCHEMA_VERSION,
        "policy_version": POLICY_VERSION,
        "sources": resolved_sources,
        "deny_segments": list(DEFAULT_DENY_SEGMENTS),
        "deny_fragments": list(DEFAULT_DENY_FRAGMENTS),
        "extensions": list(DEFAULT_EXTENSIONS),
        "secret_names": list(DEFAULT_SECRET_NAMES),
        "registered": {},
    }


def is_list_of_names(value: Any) -> bool:
    return value is None or (isinstance(value, list) and all(isinstance(item, str) for item in value))


def load_config(cfg_dir: Path | None = None) -> dict[str, Any] | None:
    target = config_path(cfg_dir)
    if not target.exists():
        return None
    try:
        raw_text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise ConfigError(f"Beehaus config file {target} could not be read.") from err
    try:
        raw = json.loads(raw_text)
    except (ValueError, RecursionError) as err:
        raise ConfigError(f"Beehaus config file {target} is not valid JSON.") from err
    if not isinstance(raw, dict):
        raise ConfigError(f"Beehaus config file {target} must contain a JSON object.")
    cfg = default_config()
    cfg.update(raw)
    for key in ("sources", "deny_segments", "deny_fragments", "extensions", "secret_names"):
        if not isinstance(cfg.get(key), list):
            raise ConfigError(f"Beehaus config file {target} has an invalid '{key}' field; expected a list.")
    for src in cfg["sources"]:
        if (
            not isinstance(src, dict)
            or not isinstance(src.get("id"), str)
            or not src["id"]
            or not isinstance(src.get("root"), str)
            or not src["root"]
            or not isinstance(src.get("kind"), str)
            or not src["kind"]
        ):
            raise ConfigError(f"Beehaus config file {target} contains a malformed source entry.")
        if not all(is_list_of_names(src.get(key)) for key in ("include_patterns", "include_dirs")):
            raise ConfigError(f"Beehaus config file {target} contains a malformed source entry.")
        if src.get("include_patterns") and src["include_patterns"] == _OLD_CHAT_PATTERNS.get(src["id"]):
            src["include_patterns"] = chat_files(src["id"])["include_patterns"]
    if not isinstance(cfg.get("registered"), dict):
        cfg["registered"] = {}
    if not is_list_of_names(cfg.get("declined_chats")):
        cfg["declined_chats"] = []
    if not is_list_of_names(cfg.get("retention_asked")):
        cfg["retention_asked"] = []
    return cfg


def save_config(cfg: dict[str, Any], cfg_dir: Path | None = None) -> Path:
    directory = ensure_private_dir(cfg_dir or config_dir())
    target = config_path(directory)
    normalized = dict(cfg)
    raw_sources = normalized.get("sources")
    if isinstance(raw_sources, list):
        kept_sources = []
        for src in raw_sources:
            if isinstance(src, dict) and isinstance(src.get("root"), str) and src["root"]:
                entry = dict(src)
                entry["root"] = os.path.normpath(os.path.abspath(entry["root"]))
                kept_sources.append(entry)
            else:
                kept_sources.append(src)
        normalized["sources"] = kept_sources
    fd, tmp = tempfile.mkstemp(prefix=".config.", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(normalized, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return target


_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def has_unsafe_filename_chars(name: str) -> bool:
    """Return True if a path segment contains <, >, control, line-separator, surrogate, or bidi/format chars."""
    if not isinstance(name, str):
        return True
    for ch in name:
        if ch in "<>" or unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            return True
    return False


def has_unsafe_path_chars(path_str: str) -> bool:
    """Return True if any component of path_str contains unsafe filename characters."""
    if not isinstance(path_str, str):
        return True
    for part in Path(path_str).parts:
        if has_unsafe_filename_chars(part):
            return True
    return False


def fold_path_key(path_text: str) -> str:
    """Normalize a path string to NFC and lowercase for loose comparison."""
    return unicodedata.normalize("NFC", path_text).lower()


def _deepest_existing_prefix(path_str: str) -> tuple[str, tuple[str, ...]]:
    norm = os.path.normpath(os.path.abspath(str(path_str)))
    tail: list[str] = []
    cur = norm
    while True:
        if os.path.exists(cur):
            return cur, tuple(reversed(tail))
        parent, base = os.path.split(cur)
        if not base or parent == cur:
            return cur, tuple(reversed(tail))
        tail.append(base)
        cur = parent


def _is_case_insensitive_path(existing_path: str) -> bool:
    """Probe whether the filesystem containing existing_path folds ASCII letter case."""
    cur = os.path.normpath(os.path.abspath(existing_path))
    while True:
        parent, base = os.path.split(cur)
        if base and any(ch.isalpha() and ch.isascii() for ch in base):
            swapped = base.swapcase()
            if swapped != base:
                alt = os.path.join(parent, swapped)
                try:
                    return os.path.samefile(cur, alt)
                except OSError:
                    return False
        if not base or parent == cur:
            return False
        cur = parent


def same_path_identity(a: str | Path, b: str | Path) -> bool:
    """Compare two paths by filesystem identity (os.path.samefile), not just text."""
    sa = os.path.normpath(os.path.abspath(str(a)))
    sb = os.path.normpath(os.path.abspath(str(b)))
    if sa == sb:
        return True
    try:
        return os.path.samefile(sa, sb)
    except OSError:
        pass
    ea, ta = _deepest_existing_prefix(sa)
    eb, tb = _deepest_existing_prefix(sb)
    if len(ta) != len(tb):
        return False
    try:
        if not os.path.samefile(ea, eb):
            return False
    except OSError:
        return False
    if ta == tb:
        return True
    if _is_case_insensitive_path(ea):
        return tuple(fold_path_key(p) for p in ta) == tuple(fold_path_key(p) for p in tb)
    return False


def is_same_or_parent_path(ancestor: str | Path, child: str | Path) -> bool:
    """Return True if ancestor is the same path as or a parent of child by filesystem identity."""
    anc = os.path.normpath(os.path.abspath(str(ancestor)))
    ch = os.path.normpath(os.path.abspath(str(child)))
    if ch == anc:
        return True
    prefix = "/" if anc == "/" else anc.rstrip("/") + "/"
    if ch.startswith(prefix):
        return True

    # Walk up the chain of parents of child comparing by os.path.samefile
    if os.path.exists(anc):
        cur = ch
        while True:
            try:
                if os.path.samefile(cur, anc):
                    return True
            except OSError:
                pass
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        return False

    # Ancestor itself does not exist yet: match deepest existing prefixes via samefile + tail prefix
    ea, ta = _deepest_existing_prefix(anc)
    cur = ch
    ch_tail: list[str] = []
    while True:
        try:
            if os.path.samefile(cur, ea):
                rel = tuple(reversed(ch_tail))
                if len(rel) < len(ta):
                    return False
                if rel[: len(ta)] == ta:
                    return True
                if _is_case_insensitive_path(ea):
                    rel_folded = tuple(fold_path_key(p) for p in rel[: len(ta)])
                    ta_folded = tuple(fold_path_key(p) for p in ta)
                    return rel_folded == ta_folded
                return False
        except OSError:
            pass
        parent, base = os.path.split(cur)
        if not base or parent == cur:
            break
        ch_tail.append(base)
        cur = parent
    return False


def _same_entry_identity(entry_path: str, candidate: str) -> bool:
    """Confirm via the filesystem that two directory entries refer to the same inode."""
    try:
        return os.path.samefile(entry_path, candidate)
    except OSError:
        try:
            return os.path.samestat(os.lstat(entry_path), os.lstat(candidate))
        except OSError:
            return False


def _match_disk_entry(parent_dir: str, part: str, candidate: str) -> str:
    """Return the exact on-disk name in parent_dir matching part by NFC-lowercase and identity."""
    part_key = fold_path_key(part)
    try:
        with os.scandir(parent_dir) as it:
            matched_name: str | None = None
            for entry in it:
                if entry.name == part:
                    return part
                if matched_name is None and fold_path_key(entry.name) == part_key:
                    if _same_entry_identity(entry.path, candidate):
                        matched_name = entry.name
            if matched_name is not None:
                return matched_name
    except OSError:
        pass
    return part


def _resolve_disk_segments(base_dir: str, tail: tuple[str, ...]) -> tuple[str, bool]:
    """Walk tail segments below base_dir and replace each existing segment with its on-disk name."""
    cur = base_dir
    for idx, part in enumerate(tail):
        nxt = os.path.join(cur, part)
        if not os.path.lexists(nxt):
            return os.path.normpath(os.path.join(cur, *tail[idx:])), False
        chosen = _match_disk_entry(cur, part, nxt)
        cur = os.path.join(cur, chosen)
    return os.path.normpath(cur), os.path.lexists(cur)


def canonical_disk_path(target: str | Path) -> tuple[str, bool]:
    """Return (canonical_on_disk_path, exists_on_disk) with real on-disk casing and form."""
    expanded = os.path.abspath(os.path.expanduser(str(target)))
    resolved = os.path.realpath(expanded)
    parts = Path(resolved).parts
    if not parts:
        return resolved, os.path.lexists(resolved)
    return _resolve_disk_segments(parts[0], parts[1:])


def _match_configured_root(
    disk_path: str,
    roots: list[str],
) -> tuple[str | None, tuple[str, ...]]:
    """Find the deepest configured root matching disk_path or one of its ancestors."""
    norm_roots = [os.path.normpath(os.path.abspath(r)) for r in roots if isinstance(r, str) and r]
    if not norm_roots:
        return None, ()
    norm_roots.sort(key=lambda r: (len(Path(r).parts), len(r)), reverse=True)
    cur = os.path.normpath(disk_path)
    tail: list[str] = []
    while True:
        for root in norm_roots:
            if cur == root:
                return root, tuple(reversed(tail))
        for root in norm_roots:
            if same_path_identity(cur, root):
                return root, tuple(reversed(tail))
        parent, base = os.path.split(cur)
        if not base or parent == cur:
            break
        tail.append(base)
        cur = parent
    return None, ()


def canonical_index_path(
    target: str | Path,
    roots: list[str] | tuple[str, ...] | None = None,
) -> tuple[str, bool]:
    """Return (index_spelling, exists_on_disk) with on-disk names and matching root in front."""
    disk_path, exists = canonical_disk_path(target)
    if not roots:
        return disk_path, exists
    matched_root, tail = _match_configured_root(disk_path, list(roots))
    if matched_root is None:
        return disk_path, exists
    if not tail:
        return matched_root, exists or os.path.lexists(matched_root)
    rebased, tail_exists = _resolve_disk_segments(matched_root, tail)
    return rebased, exists or tail_exists


def _is_same_or_parent(candidate: str, child: str) -> bool:
    return is_same_or_parent_path(candidate, child)


def has_symlink_component(path_str: str) -> bool:
    """Return True if path_str or any existing ancestor component is a symbolic link."""
    norm = os.path.normpath(os.path.abspath(path_str))
    parts = Path(norm).parts
    if not parts:
        return False
    cur = parts[0]
    for part in parts[1:]:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return False
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
    return False


def validate_project_folder(
    folder: str | Path,
    *,
    home: Path | None = None,
    beehaus_data_dir: Path | None = None,
    beehaus_config_dir: Path | None = None,
    require_exists: bool = True,
    allow_import_kind: str | None = None,
) -> Path:
    raw = str(folder)
    if not raw or "\x00" in raw or has_unsafe_path_chars(raw):
        raise ValueError("folder path must be a non-empty path without control or unsafe characters")
    expanded = os.path.abspath(os.path.expanduser(raw))
    resolved, _ = canonical_disk_path(expanded)
    if has_unsafe_path_chars(resolved):
        raise ValueError("folder path contains unsafe control or direction characters")
    if resolved == "/" or expanded == "/" or same_path_identity(resolved, "/"):
        raise ValueError("refusing to index the filesystem root '/'")

    resolved_home, _ = canonical_disk_path(home or home_dir())
    if same_path_identity(resolved, resolved_home) or same_path_identity(expanded, resolved_home):
        raise ValueError("refusing to index the home folder itself")
    if is_same_or_parent_path(resolved, resolved_home) or is_same_or_parent_path(expanded, resolved_home):
        raise ValueError("refusing to index a folder that contains the home folder")

    resolved_data, _ = canonical_disk_path(beehaus_data_dir or data_dir())
    is_allowed_import = False
    if allow_import_kind in ("chatgpt", "claude-ai"):
        expected_import = os.path.normpath(os.path.join(resolved_data, "imports", allow_import_kind))
        is_allowed_import = same_path_identity(resolved, expected_import) and same_path_identity(
            expanded, expected_import
        )
    if is_same_or_parent_path(resolved, resolved_data) or is_same_or_parent_path(expanded, resolved_data):
        raise ValueError("refusing to index a folder that contains the Beehaus data folder")
    if not is_allowed_import and (
        is_same_or_parent_path(resolved_data, resolved) or is_same_or_parent_path(resolved_data, expanded)
    ):
        raise ValueError("refusing to index a folder inside the Beehaus data folder")

    resolved_cfg, _ = canonical_disk_path(beehaus_config_dir or config_dir())
    if is_same_or_parent_path(resolved, resolved_cfg) or is_same_or_parent_path(expanded, resolved_cfg):
        raise ValueError("refusing to index a folder that contains the Beehaus config folder")
    if is_same_or_parent_path(resolved_cfg, resolved) or is_same_or_parent_path(resolved_cfg, expanded):
        raise ValueError("refusing to index a folder inside the Beehaus config folder")

    for candidate_path in (expanded, resolved):
        for part in Path(candidate_path).parts:
            if part.lower() in PRIVATE_FOLDER_NAMES:
                raise ValueError(
                    f"refusing to index private folder '{part}' or any folder inside it"
                )

    path = Path(resolved)
    if require_exists:
        if not path.exists():
            raise ValueError(f"folder does not exist: {path}")
        if not path.is_dir():
            raise ValueError(f"path is not a directory: {path}")
    return path


def _check_root_dir_lstat(stored_root: str, require_exists: bool) -> str | None:
    """Verify stored_root lstat status and return an error reason or None when valid."""
    try:
        st = os.lstat(stored_root)
    except OSError:
        return "missing-root" if require_exists else None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return "root-moved"
    return None


def validate_source_root(
    source: dict[str, Any],
    *,
    home: Path | None = None,
    beehaus_data_dir: Path | None = None,
    beehaus_config_dir: Path | None = None,
    require_exists: bool = True,
) -> tuple[bool, str, str]:
    """Validate a configured source root without following symlinks."""
    raw_root = source.get("root")
    if (
        not isinstance(raw_root, str)
        or not raw_root
        or "\x00" in raw_root
        or has_unsafe_path_chars(raw_root)
    ):
        return False, "invalid-root", ""
    if not os.path.isabs(raw_root) or ".." in Path(raw_root).parts:
        return False, "invalid-root", str(raw_root)

    stored_root = os.path.normpath(raw_root)
    if has_symlink_component(stored_root):
        return False, "root-moved", stored_root

    real_root = os.path.realpath(stored_root)
    if real_root != stored_root:
        same_folded = fold_path_key(real_root) == fold_path_key(stored_root)
        if not (same_folded and same_path_identity(real_root, stored_root)):
            return False, "root-moved", stored_root

    lstat_err = _check_root_dir_lstat(stored_root, require_exists)
    if lstat_err is not None:
        return False, lstat_err, stored_root

    need_dir = require_exists and not source.get("transcript")
    import_kind = (
        source["kind"]
        if source.get("transcript")
        and source.get("kind") in ("chatgpt", "claude-ai")
        and source.get("id") == f"{source['kind']}-chats"
        else None
    )
    try:
        validate_project_folder(
            stored_root,
            home=home,
            beehaus_data_dir=beehaus_data_dir,
            beehaus_config_dir=beehaus_config_dir,
            require_exists=need_dir,
            allow_import_kind=import_kind,
        )
    except ValueError:
        return False, "invalid-root", stored_root

    return True, "ok", stored_root


def has_fts5() -> bool:
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE VIRTUAL TABLE _fts5_check USING fts5(x)")
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        conn.close()


def require_fts5() -> None:
    if not has_fts5():
        print(
            "This Python SQLite build does not include FTS5 support, which Beehaus requires.",
            file=sys.stderr,
        )
        raise SystemExit(2)
