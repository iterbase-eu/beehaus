"""Source discovery for AI agent chats and project folders, plus safe directory walking."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any

from .config import (
    canonical_disk_path,
    chat_files,
    default_config,
    has_unsafe_filename_chars,
    home_dir,
    validate_source_root,
)
from .policy import (
    ForgottenMatcher,
    chat_endings,
    compile_forgotten,
    compile_registry,
    has_chat_ending,
    policy,
    preferred_form,
)

# A file in the folder of an agent that is a chat by its name, but has an ending we do not know.
_CHAT_NAME_RE = re.compile(r"(?:(?:rollout|session)-.+|.+\.jsonl)\.(?!tmp$|lock$|part$|bak$)[a-z0-9]+", re.IGNORECASE)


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


def count_chats(source: dict[str, Any]) -> int:
    root = Path(_real_root(source["root"]))
    if not root.is_dir():
        return 0
    temp_reg = default_config([source])
    paths, _ = walk_source(source, temp_reg)
    return len(paths)


def chat_source_specs(home: Path | None = None) -> list[dict[str, Any]]:
    base = home or home_dir()
    return [
        {
            "agent": "Claude Code",
            "source": {
                "id": "claude-chats",
                "root": _real_root(base / ".claude" / "projects"),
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
                "root": _real_root(base / ".codex"),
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
                "root": _real_root(base / ".gemini" / "antigravity" / "brain"),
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
                "root": _real_root(base / ".gemini" / "tmp"),
                "kind": "gemini-cli",
                "transcript": True,
                "optional": True,
                "visibility": "private",
                **chat_files("gemini-cli-chats"),
            },
        },
    ]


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

    # Walk from the already-resolved root skipping symlinks before calling policy().
    # Every path built beneath root_str with symlinks excluded is guaranteed real.
    stack: list[str] = [root_str]
    while stack:
        cur_dir = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = list(it)
        except OSError:
            exclusions.append(("walk-error", safe_utf8_str(cur_dir)))
            continue

        at_root = cur_dir == root_str
        names = {entry.name for entry in entries} if is_transcript else set()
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
                if is_transcript and verdict["code"] == "OUTSIDE_SOURCE" and _CHAT_NAME_RE.fullmatch(name):
                    reason = "unknown-chat-form"
                exclusions.append((reason, safe_utf8_str(epath)))
                continue
            dot = name.rfind(".")
            suffix = name[dot:].lower() if 0 < dot < len(name) - 1 else ""
            if is_transcript:
                ext_ok = has_chat_ending(name, endings) and preferred_form(name) not in names
            else:
                ext_ok = suffix in extensions
            if not ext_ok:
                continue
            if pattern_res:
                rel = epath[len(root_prefix) :].replace("\\", "/")
                if not any(rx.match(rel) for rx in pattern_res):
                    continue
            paths.append(Path(epath))
        if subdirs:
            stack.extend(reversed(subdirs))
    return paths, exclusions
