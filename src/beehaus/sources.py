"""Source discovery for AI agent chats and project folders, plus safe directory walking."""

from __future__ import annotations

import fnmatch
from itertools import islice
import os
import re
from pathlib import Path
from typing import Any, Sequence

from .config import (
    MOVED,
    canonical_disk_path,
    chat_files,
    default_config,
    has_unsafe_filename_chars,
    home_dir,
    validate_source_root,
)
from .extract import READ_DOCUMENT_MAX_BYTES
from .policy import (
    ForgottenMatcher,
    chat_endings,
    compile_forgotten,
    compile_registry,
    has_chat_ending,
    policy,
    preferred_form,
)

# Where an agent puts its chats, whatever their ending is. For all agents: a .jsonl with one more ending.
_CHAT_PLACES = {
    "codex": re.compile(r"(?:.*/)?rollout-[^/]+"),
    "gemini-cli": re.compile(r"[^/]+/chats/session-[^/]+"),
}
_NO_CHAT_ENDINGS = frozenset({"tmp", "lock", "part", "bak", "log", "md", "txt"})
REPORTABLE_LEFT_OUT_NAMES = frozenset({"history", "scratch", "backup", "backups", "data", "worktrees", "build", "dist", "target", "vendor", "tmp"})
LEFT_OUT_ENTRY_LIMIT = 2000
LEFT_OUT_FOLDER_LIMIT = 50


def format_left_out_names(names: Sequence[str]) -> str:
    items = list(names)
    return ", ".join(items) if len(items) <= 3 else f"{', '.join(items[:2])} and {len(items) - 2} more"


def left_out_folders(
    db: Any, registry: dict[str, Any], *, source_ids: set[str] | None = None,
    max_folders: int = LEFT_OUT_FOLDER_LIMIT, max_entries: int = LEFT_OUT_ENTRY_LIMIT,
) -> dict[str, list[str]]:
    """Return reportable left-out relative folders per source_id by probing exclusions with walk_source."""
    all_sources = [(s, os.path.normpath(os.path.abspath(str(s["root"])))) for s in registry.get("sources", ()) if isinstance(s, dict) and s.get("root")]
    doc_sources = sorted(
        [(str(s["id"]), root) for s, root in all_sources if not s.get("transcript") and (source_ids is None or s.get("id") in source_ids)],
        key=lambda item: len(Path(item[1]).parts), reverse=True,
    )
    if not doc_sources:
        return {}
    all_roots = {root for _, root in all_sources}
    fmatcher = compile_forgotten(registry.get("_forgotten"))
    candidates: list[tuple[int, str, str, str, str]] = []
    for (raw_path,) in db.execute("SELECT DISTINCT path FROM exclusions WHERE reason IN ('denied-directory-or-backup', 'runtime-data')"):
        folder = str(raw_path or "").rstrip("/")
        if folder in all_roots or os.path.basename(folder).lower() not in REPORTABLE_LEFT_OUT_NAMES:
            continue
        if fmatcher is not None and fmatcher.matches(folder, already_real=True, is_dir=True):
            continue
        for src_id, root in doc_sources:
            prefix = "/" if root == "/" else root + "/"
            if folder.startswith(prefix):
                rel = folder[len(prefix) :].replace("\\", "/")
                candidates.append((rel.count("/"), rel.lower(), rel, src_id, folder))
                break
    out: dict[str, list[str]] = {}
    for _d, _low, rel, src_id, folder in sorted(candidates)[:max_folders]:
        probe_src = {"id": "_left_out_probe", "root": folder, "kind": "doc", "visibility": "local"}
        deeper = [s for s, root in all_sources if root.startswith(folder + "/")]
        if walk_source(probe_src, {**registry, "sources": [probe_src, *deeper]}, forgotten_matcher=fmatcher, probe_limit=max_entries)[0]:
            out.setdefault(src_id, []).append(rel)
    return out


def is_valid_utf8_str(value: str) -> bool:
    try:
        value.encode("utf-8", errors="strict")
        return True
    except UnicodeEncodeError:
        return False


def safe_utf8_str(value: str) -> str:
    if is_valid_utf8_str(value):
        return value
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _real_root(path: str | Path) -> str:
    resolved, _ = canonical_disk_path(path)
    return resolved


def _is_unknown_chat(relative: str, source: dict[str, Any]) -> bool:
    """Return True for a chat that Beehaus cannot read, because its agent uses an ending we do not know."""
    name = relative.rsplit("/", 1)[-1].lower()
    ending = name.rsplit(".", 1)[-1] if "." in name else ""
    if not re.fullmatch(r"[a-z0-9]{1,8}", ending) or ending in _NO_CHAT_ENDINGS:
        return False
    if has_chat_ending(name, chat_endings(chat_files(source["id"]))):
        return False  # a chat that the settings leave out
    place = _CHAT_PLACES.get(source["kind"])
    return ".jsonl." in name or bool(place and place.fullmatch(relative))


def count_chats(source: dict[str, Any], forgotten: Any = None) -> int:
    root = Path(_real_root(source["root"]))
    if not root.is_dir():
        return 0
    temp_reg = default_config([source])
    if forgotten:
        temp_reg["_forgotten"] = forgotten
    paths = {str(path) for path in walk_source(source, temp_reg)[0]}
    return sum(1 for path in paths if preferred_form(path) not in paths)


def _moved_folder(variable: str) -> Path | None:
    value = os.environ.get(variable, "").strip()
    return Path(value).expanduser() if value else None


def chat_source_specs(home: Path | None = None) -> list[dict[str, Any]]:
    """Return the chat folders of all agents we know, first the usual ones, then those that were moved."""
    base = home or home_dir()
    specs = _specs_below(base / ".claude", base / ".codex", base / ".gemini")
    if home is not None:
        return specs
    claude, codex, gemini = map(_moved_folder, ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME"))
    moved = _specs_below(claude, codex, gemini / ".gemini" if gemini else None)
    usual = {spec["source"]["root"] for spec in specs}
    for spec in moved:
        if spec["source"]["root"] not in usual:
            spec["source"]["id"] += MOVED
            specs.append(spec)
    return specs


def _specs_below(claude: Path | None, codex: Path | None, gemini: Path | None) -> list[dict[str, Any]]:
    specs = [
        {
            "agent": "Claude Code",
            "source": {
                "id": "claude-chats",
                "root": claude and claude / "projects",
                "kind": "claude",
                "transcript": True,
                "optional": True,
                "visibility": "private",
            },
        },
        {
            "agent": "Codex",
            "source": {
                "id": "codex-chats",
                "root": codex,
                "kind": "codex",
                "transcript": True,
                "optional": True,
                "visibility": "private",
                **chat_files("codex-chats"),
            },
        },
        {
            "agent": "Antigravity",
            "source": {
                "id": "antigravity-chats",
                "root": gemini and gemini / "antigravity" / "brain",
                "kind": "antigravity",
                "transcript": True,
                "optional": True,
                "canonical_original": True,
                "visibility": "private",
                **chat_files("antigravity-chats"),
            },
        },
        {
            "agent": "Gemini CLI",
            "source": {
                "id": "gemini-cli-chats",
                "root": gemini and gemini / "tmp",
                "kind": "gemini-cli",
                "transcript": True,
                "optional": True,
                "visibility": "private",
                **chat_files("gemini-cli-chats"),
            },
        },
    ]
    found = [spec for spec in specs if spec["source"]["root"]]
    for spec in found:
        spec["source"]["root"] = _real_root(spec["source"]["root"])
    return found


def discover_chat_sources(home: Path | None = None) -> list[dict[str, Any]]:
    discovered = []
    for spec in chat_source_specs(home):
        src = spec["source"]
        root = Path(src["root"])
        exists = root.is_dir()
        count = count_chats(src) if exists else 0
        discovered.append(
            {
                "id": src["id"],
                "label": f"{spec['agent']} chats",
                "kind": src["kind"],
                "root": src["root"],
                "exists": exists,
                "file_count": count,
                "source": src,
            }
        )
    return discovered


def make_folder_source(folder: str | Path, existing_ids: set[str] | None = None) -> dict[str, Any]:
    resolved, _ = canonical_disk_path(folder)
    name = Path(resolved).name or "folder"
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "folder"
    base_id = f"folder-{slug[:32]}"
    used = existing_ids if existing_ids is not None else set()
    source_id = base_id
    counter = 2
    while source_id in used:
        source_id = f"{base_id}-{counter}"
        counter += 1
    return {
        "id": source_id,
        "root": resolved,
        "kind": "doc",
        "visibility": "local",
    }


def allowed_pattern(path: Path, root: Path, source: dict[str, Any]) -> bool:
    patterns = source.get("include_patterns")
    if not patterns:
        return True
    relative = str(path.relative_to(root)).replace("\\", "/")
    return any(fnmatch.fnmatchcase(relative, pattern) for pattern in patterns)


def walk_source(
    source: dict[str, Any],
    registry: dict[str, Any],
    *,
    beehaus_data_dir: Path | None = None,
    beehaus_config_dir: Path | None = None,
    compiled: tuple[Any, ...] | None = None,
    forgotten_matcher: ForgottenMatcher | None = None,
    probe_limit: int | None = None,
) -> tuple[list[Path], list[tuple[str, str]]]:
    data_dir_override = beehaus_data_dir
    if data_dir_override is None and registry.get("_beehaus_data_dir"):
        data_dir_override = Path(registry["_beehaus_data_dir"])
    ok_root, reason, root_str = validate_source_root(
        source,
        beehaus_data_dir=data_dir_override,
        beehaus_config_dir=beehaus_config_dir,
        require_exists=True,
    )
    if not ok_root:
        return [], [(reason, safe_utf8_str(root_str or str(source.get("root", ""))))]
    try:
        with os.scandir(root_str) as entries:
            if next(entries, None) is None:
                return [], [("missing-root", safe_utf8_str(root_str))]
    except FileNotFoundError:
        return [], [("missing-root", safe_utf8_str(root_str))]
    except OSError:
        return [], [("walk-error", safe_utf8_str(root_str))]

    paths: list[Path] = []
    exclusions: list[tuple[str, str]] = []
    is_transcript = bool(source.get("transcript"))
    endings = chat_endings(source) if is_transcript else ()
    include_dirs = set(source["include_dirs"]) if source.get("include_dirs") else None
    patterns = source.get("include_patterns")
    pattern_res = tuple(re.compile(fnmatch.translate(pat)) for pat in patterns) if patterns else ()
    extensions = {ext.lower() for ext in registry["extensions"]}
    compiled = compiled if compiled is not None else compile_registry(registry)
    fmatcher = forgotten_matcher if forgotten_matcher is not None else compile_forgotten(registry.get("_forgotten"))
    root_prefix = "/" if root_str == "/" else root_str + "/"
    source_id = source["id"]
    other_roots = {src[1] for src in compiled[0] if src[3] != source_id and src[1] != root_str}

    # Walk from the already-resolved root skipping symlinks before calling policy().
    # Every path built beneath root_str with symlinks excluded is guaranteed real.
    seen_entries = 0
    stack: list[str] = [root_str]
    while stack:
        cur_dir = stack.pop(0) if probe_limit else stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = list(islice(it, max(0, probe_limit - seen_entries))) if probe_limit else list(it)
        except OSError:
            exclusions.append(("walk-error", safe_utf8_str(cur_dir)))
            continue

        seen_entries += len(entries)
        at_root = cur_dir == root_str
        subdirs: list[str] = []
        for entry in entries:
            name = entry.name
            epath = entry.path
            if not is_valid_utf8_str(name) or has_unsafe_filename_chars(name):
                exclusions.append(("invalid-filename", safe_utf8_str(epath)))
                continue
            try:
                if entry.is_symlink():
                    exclusions.append(("symlink", safe_utf8_str(epath)))
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if include_dirs is not None and at_root and name not in include_dirs:
                        continue
                    verdict = policy(
                        epath,
                        registry,
                        already_real=True,
                        is_dir=True,
                        compiled=compiled,
                        forgotten_matcher=fmatcher,
                        inode=entry.inode(),
                    )
                    if verdict["ok"]:
                        if epath not in other_roots:
                            subdirs.append(epath)
                    else:
                        exclusions.append((verdict["reason"], safe_utf8_str(epath)))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    exclusions.append(("special-file", safe_utf8_str(epath)))
                    continue
                entry_ino = entry.inode()
            except OSError:
                exclusions.append(("unreadable", safe_utf8_str(epath)))
                continue

            verdict = policy(
                epath,
                registry,
                already_real=True,
                is_dir=False,
                compiled=compiled,
                forgotten_matcher=fmatcher,
                inode=entry_ino,
            )
            if not verdict["ok"]:
                reason = verdict["reason"]
                if (
                    is_transcript
                    and verdict["code"] == "OUTSIDE_SOURCE"
                    and _is_unknown_chat(epath[len(root_prefix) :], source)
                ):
                    reason = "unknown-chat-form"
                exclusions.append((reason, safe_utf8_str(epath)))
                continue
            if verdict.get("source_id") != source_id:
                continue
            dot = name.rfind(".")
            suffix = name[dot:].lower() if 0 < dot < len(name) - 1 else ""
            if is_transcript:
                ext_ok = has_chat_ending(name, endings)
            else:
                ext_ok = suffix in extensions
            if not ext_ok:
                continue
            if pattern_res:
                rel = epath[len(root_prefix) :].replace("\\", "/")
                if not any(rx.match(rel) for rx in pattern_res):
                    continue
            if probe_limit:
                try:
                    if entry.stat(follow_symlinks=False).st_size <= READ_DOCUMENT_MAX_BYTES:
                        return [Path(epath)], exclusions
                except OSError:
                    pass
                continue
            paths.append(Path(epath))
        if probe_limit and seen_entries >= probe_limit:
            break
        if subdirs:
            stack.extend(subdirs if probe_limit else reversed(subdirs))
    return paths, exclusions
