"""Beehaus command-line interface: setup, serve, refresh, search, read, status, forget, unforget, recall, uninstall."""

from __future__ import annotations

from . import LAUNCHER_ARG_PREFIX, __version__, get_launcher_path, sanitize_sys_path, set_launcher_path

sanitize_sys_path()

import argparse
from contextlib import closing
import errno
import fcntl
import json
import os
import shlex
import shutil
import sqlite3
import sys
import unicodedata
from pathlib import Path
from typing import Any, Sequence

from .config import (
    ConfigError,
    MARKER_FILENAME,
    canonical_disk_path,
    check_adoptable_dir,
    config_dir,
    data_dir,
    default_config,
    has_valid_marker,
    home_dir,
    load_config,
    require_fts5,
    same_path_identity,
    save_config,
    validate_project_folder,
)
from .exports import IMPORT_KINDS, import_chats, imported_files
from .guards import GuardError, read_guarded
from .installed import remove_script_install, script_install
from .mcp_server import run_stdio_server
from .notices import unreadable_chats
from .policy import forget_path, forget_path_detailed, unforget_path, with_forgotten
from .recall import run_recall
from .register import (
    AGENT_NOTE,
    BeehausCommandError,
    SettingsFileError,
    agent_note_path,
    beehaus_shell_command,
    check_install_command,
    detect_agent_binaries,
    install_agent_note,
    install_recall_hook,
    mcp_json_snippet,
    register_agent,
    resolve_beehaus_command,
    uninstall_agent_note,
    uninstall_recall_hook,
    unregister_agent,
)
from .retention import (
    DEFAULT_MONTHS,
    MAX_MONTHS,
    MIN_MONTHS,
    RETENTION_AGENTS,
    configure_setup_retention,
    deletion_clause,
    inspect_retention,
    keep_months_arg,
    note_uninstall_retention,
)
from .search import internal_search, internal_status
from .sources import discover_chat_sources, format_left_out_names, left_out_folders, make_folder_source
from .writer import (
    REFRESH_STALE_SECONDS,
    WriterBusyError,
    _record_refresh_failure,
    connect,
    is_refresh_running,
    last_refresh_age_seconds,
    maybe_start_background_refresh,
    read_progress,
    read_refresh_error,
    reindex,
)


_TERMINAL_ESCAPE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _escape_terminal_char(ch: str) -> str:
    """Format one control, format, or line-separator character as a visible escape."""
    if ch == "\n":
        return "\\n"
    if ch == "\r":
        return "\\r"
    if ch == "\t":
        return "\\t"
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def escape_terminal_text(text: str, *, allow_newlines_and_tabs: bool = False) -> str:
    """Escape control and format chars for safe terminal display while keeping normal accents."""
    if not text:
        return ""
    out: list[str] = []
    changed = False
    n = len(text)
    for idx, ch in enumerate(text):
        if allow_newlines_and_tabs:
            if ch in ("\n", "\t"):
                out.append(ch)
                continue
            if ch == "\r" and idx + 1 < n and text[idx + 1] == "\n":
                out.append(ch)
                continue
        if unicodedata.category(ch) in _TERMINAL_ESCAPE_CATEGORIES:
            out.append(_escape_terminal_char(ch))
            changed = True
        else:
            out.append(ch)
    return "".join(out) if changed else text


def _prompt_yes_no(question: str, default: bool | None = False, *, raise_eof: bool = False) -> bool:
    """Ask until there is a clear answer. With default=None, Enter alone is not one."""
    hint = {True: "[Y/n]", False: "[y/N]", None: "[y/n]"}[default]
    while True:
        try:
            answer = input(f"{question} {hint} ").strip().lower()
        except EOFError:
            print()
            if raise_eof:
                raise
            return bool(default)
        if not answer and default is not None:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False


_KNOWN_BEEHAUS_FILES = frozenset({
    "config.json",
    "index.db",
    "index.db-wal",
    "index.db-shm",
    "index.db-journal",
    "writer.lock",
    "forgotten.json",
    "forgotten.lock",
    "refresh.progress.json",
    "refresh.spawn.lock",
    "refresh.spawn.json",
    "refresh.error.json",
    "refresh.stderr.log",
})


def _remove_beehaus_dir_files(target: Path) -> tuple[bool, list[str]]:
    """Delete ONLY known Beehaus files by name, then remove the folder only when empty.

    Returns (directory_removed, remaining_entry_names).
    Raises RuntimeError if target is a symlink or lacks a valid Beehaus marker.
    """
    if not target.exists() and not target.is_symlink():
        return False, []
    if target.is_symlink() or not has_valid_marker(target):
        raise RuntimeError(
            f"Refused to remove {target}: folder does not contain a valid Beehaus marker file."
        )

    for name in _KNOWN_BEEHAUS_FILES:
        cand = target / name
        if not cand.is_symlink() and cand.is_file():
            try:
                cand.unlink()
            except FileNotFoundError:
                pass

    # Delete known shadow database files (index.next.*) by prefix, only regular non-symlink files
    try:
        entries = list(target.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        if entry.name.startswith("index.next.") and not entry.is_symlink() and entry.is_file():
            try:
                entry.unlink()
            except FileNotFoundError:
                pass

    # Clean known *.state files inside recall_state and remove recall_state only when empty
    recall_dir = target / "recall_state"
    if not recall_dir.is_symlink() and recall_dir.is_dir():
        try:
            for item in list(recall_dir.iterdir()):
                if item.name.endswith(".state") and not item.is_symlink() and item.is_file():
                    try:
                        item.unlink()
                    except FileNotFoundError:
                        pass
            if not any(recall_dir.iterdir()):
                recall_dir.rmdir()
        except OSError:
            pass

    imports_dir = target / "imports"
    if not imports_dir.is_symlink() and imports_dir.is_dir():
        for kind in IMPORT_KINDS:
            folder = imports_dir / kind
            for item in imported_files(target, folder):
                item.unlink(missing_ok=True)
            if not folder.is_symlink() and folder.is_dir():
                for item in folder.glob(".chat.*"):  # left by an import that was stopped
                    if item.is_file() and not item.is_symlink():
                        item.unlink(missing_ok=True)
                if not any(folder.iterdir()):
                    folder.rmdir()
        if not any(imports_dir.iterdir()):
            imports_dir.rmdir()

    marker = target / MARKER_FILENAME
    if not marker.is_symlink() and marker.is_file():
        try:
            marker.unlink()
        except FileNotFoundError:
            pass

    remaining = sorted(entry.name for entry in target.iterdir())
    if not remaining:
        target.rmdir()
        return True, []
    return False, remaining


def safe_remove_beehaus_dir(target: Path) -> bool:
    """Delete known Beehaus files from a marker-verified folder and remove the folder only when empty."""
    removed, _ = _remove_beehaus_dir_files(target)
    return removed


_AGENT_NAMES = {"claude": "Claude Code", "codex": "Codex"}
_CHAT_ARG_KINDS = {
    "claude": "claude",
    "codex": "codex",
    "antigravity": "antigravity",
    "gemini-cli": "gemini-cli",
    "gemini": "gemini-cli",
}
CONNECT_HELP_URL = "https://github.com/iterbase-eu/beehaus/blob/main/docs/REFERENCE.md#connect-another-mcp-agent"


def _how_many(count: int, thing: str) -> str:
    return f"{count:,} {thing}" if count == 1 else f"{count:,} {thing}s"


def _short_path(path: str | Path) -> str:
    """Show a path below the home folder with ~, also when the home folder is reached through a link."""
    text = str(path)
    for home in (str(home_dir()), os.path.realpath(home_dir())):
        if text.startswith(home + os.sep):
            text = "~" + text[len(home) :]
    return escape_terminal_text(text)


# Ordinary questions for the last line of setup. It shows the first one that finds something.
_FIRST_QUESTIONS = ("login problem", "test fails", "database error", "error", "login", "test", "fix")


def _first_question(database: Path, cfg: dict[str, Any]) -> str:
    """Return a question that has an answer in this index, so that the first try is not in vain."""
    for question in _FIRST_QUESTIONS:
        try:
            if internal_search(database, {"query": question, "limit": 1}, cfg)["results"]:
                return question
        except (ValueError, OSError, sqlite3.Error):
            break
    return "a word from an old chat"


def _command_to_type() -> str:
    """Return what a person can type to start Beehaus, also when its folder is not in PATH yet."""
    launcher = get_launcher_path()
    if launcher is None or shutil.which("beehaus"):
        return "beehaus"
    home = f"{home_dir()}{os.sep}"
    if launcher.startswith(home):
        return "~/" + shlex.quote(launcher[len(home) :])
    return shlex.quote(launcher)


def _left_out_add_line(root: str, left_out: Sequence[str]) -> str:
    cmd = beehaus_shell_command() if get_launcher_path() else "beehaus"
    names = escape_terminal_text(format_left_out_names(left_out))
    short = _short_path(os.path.join(root, left_out[0]))
    arg = ("~/" + shlex.quote(short[2:]) if shlex.quote(short[2:]) != short[2:] else short) if short.startswith("~/") else shlex.quote(short)
    return f"Left out because of their names: {names}. To read one: {cmd} add {arg}"


def _print_left_out_for(db: sqlite3.Connection, cfg: dict[str, Any], ddir: Path, targets: Sequence[dict[str, Any]]) -> None:
    if not targets:
        return
    lo_map = left_out_folders(db, with_forgotten(cfg, ddir), source_ids={s["id"] for s in targets})
    for src in targets:
        if lo_map.get(src["id"]):
            print(_left_out_add_line(src["root"], lo_map[src["id"]]))


def _print_indented_note() -> None:
    """Print AGENT_NOTE indented by two spaces."""
    for line in AGENT_NOTE.splitlines():
        print(f"  {line}" if line else "")


def _note_skip_sentence(reason: str, target_display: str, paste_display: str) -> str:
    """Return one plain sentence explaining why the note file was left untouched and where to paste it."""
    if reason == "shadowed-by-override":
        return (
            f"Left {target_display} untouched because {paste_display} exists and Codex reads that file instead; "
            f"paste this note into {paste_display}:"
        )
    if reason == "user-modified":
        return (
            f"Left {target_display} untouched because its Beehaus note was changed; "
            f"update {paste_display} by hand with this note if you want:"
        )
    if reason == "multiple-blocks":
        return (
            f"Left {target_display} untouched because it has more than one Beehaus note block; "
            f"keep one copy of this note in {paste_display}:"
        )
    if reason == "broken-markers":
        return (
            f"Left {target_display} untouched because its Beehaus note markers are incomplete; "
            f"fix it by hand with this note in {paste_display}:"
        )
    if reason == "is-directory":
        return (
            f"Could not write the note because {target_display} is a folder; "
            "paste this note into your agent instructions file:"
        )
    if reason == "changed-in-between":
        return (
            f"Left {target_display} untouched because it changed while Beehaus was reading it; "
            f"paste this note into {paste_display}:"
        )
    return (
        f"Could not write the note to {target_display}; "
        f"paste this note into {paste_display}:"
    )


def _ask_chat_sources(discovered: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ask about every agent that has chats here. The others are only named."""
    found = [item for item in discovered if item["file_count"]]
    missing = [item["label"].removesuffix(" chats") for item in discovered if not item["file_count"]]
    chosen = []
    for item in found:
        name = item["label"].removesuffix(" chats")
        amount = _how_many(item["file_count"], "chat")
        if _prompt_yes_no(f"Read {name}? {amount} in {_short_path(item['root'])}", default=True):
            chosen.append(item)
    if missing:
        print(f"No new chats from: {', '.join(missing)}. If that changes, run beehaus setup again.")
    return chosen


def _cmd_setup_show() -> int:
    """Print what chats are here and how to ask before running setup. Writes nothing."""
    cdir = config_dir()
    existing_cfg = load_config(cdir)
    existing_roots = [
        os.path.normpath(os.path.abspath(str(src["root"])))
        for src in ((existing_cfg or {}).get("sources", []))
        if isinstance(src, dict) and src.get("root")
    ]
    retention_asked = set((existing_cfg or {}).get("retention_asked") or ())
    discovered = discover_chat_sources()

    found: list[tuple[dict[str, Any], bool]] = []
    missing: list[str] = []
    active_kinds: set[str] = set()
    for item in discovered:
        real_root, _ = canonical_disk_path(item["root"])
        already_read = any(same_path_identity(existing, real_root) for existing in existing_roots)
        if already_read:
            active_kinds.add(item["kind"])
        if item["file_count"] > 0:
            found.append((item, already_read))
            active_kinds.add(item["kind"])
        else:
            missing.append(item["kind"])

    need_retention = []
    for agent in RETENTION_AGENTS:
        if agent not in active_kinds or agent in retention_asked:
            continue
        state = inspect_retention(agent)
        if not state.keeps_year:
            need_retention.append(state)

    cmd = beehaus_shell_command()

    if found:
        print("Chats found on this computer:")
        for item, already_read in found:
            name = item["label"].removesuffix(" chats")
            status = "already read" if already_read else "not read yet"
            print(
                f"  {item['kind']} ({name}): {_how_many(item['file_count'], 'chat')} "
                f"in {_short_path(item['root'])} ({status})"
            )
    if missing:
        print(f"No chats found for: {', '.join(missing)}.")
    doc_sources = [s for s in ((existing_cfg or {}).get("sources", [])) if isinstance(s, dict) and not s.get("transcript") and s.get("root")]
    if doc_sources:
        lo_map: dict[str, list[str]] = {}
        db_file = data_dir() / "index.db"
        if db_file.exists() and existing_cfg is not None:
            try:
                with closing(connect(db_file)) as db:
                    lo_map = left_out_folders(db, with_forgotten(existing_cfg, db_file.parent))
            except (ConfigError, OSError, sqlite3.Error):
                pass
        print("Folders already read:")
        for src in doc_sources:
            names = lo_map.get(str(src["id"]))
            print(f"  {_short_path(str(src['root']))}" + (f" (left out: {escape_terminal_text(format_left_out_names(names))})" if names else ""))
        if any(lo_map.get(str(s["id"])) for s in doc_sources):
            print(f"To read a left-out folder: {cmd} add FOLDER")
    if existing_roots:
        print(f"To stop reading one of them: {cmd} remove FOLDER")

    if need_retention:
        print()
        print(f"{deletion_clause(need_retention, possessive=True)}. Then nobody finds them any more.")

    print()
    print("Before running anything, ask the person:")
    if found:
        print("1. Which of these chats Beehaus should read (or none).")
        if need_retention:
            print(
                "2. Whether to keep those chats longer, and if yes for how many months "
                f"({MIN_MONTHS} to {MAX_MONTHS}, suggestion {DEFAULT_MONTHS}), or no to leave agent settings unchanged."
            )
            print("3. Whether they want to include any folders with notes.")
        else:
            print("2. Whether they want to include any folders with notes.")
    else:
        print("1. Whether they want to include any folders with notes (or set up Beehaus with no chats yet).")

    print()
    print("Then replace the words in the command below and run it:")
    if found:
        example = ",".join(item["kind"] for item, _ in found[:2])
        print(f"  CHATS: one or more of the names listed (for example {example}), or --no-chats instead of --chats CHATS.")
    else:
        print("  CHATS: replace --chats CHATS with --no-chats.")
    if need_retention:
        print(f"  MONTHS: a whole number from {MIN_MONTHS} to {MAX_MONTHS}, or no.")
    print('  Notes folders: add --add-folder "/path" once for each folder with notes, left out if there is none.')

    if need_retention:
        print(f"{cmd} setup --yes --chats CHATS --keep-months MONTHS")
    else:
        print(f"{cmd} setup --yes --chats CHATS")
    return 0


def _cmd_setup(args: argparse.Namespace) -> int:
    if args.show:
        return _cmd_setup_show()
    chosen_chat_kinds: set[str] | None = None
    if args.chats is not None:
        if args.no_chats:
            print("Cannot use --chats and --no-chats together.", file=sys.stderr)
            return 2
        if args.chats.strip() == "CHATS":
            print(
                "Replace CHATS with one or more chat agent names (for example claude,codex), "
                "or use --no-chats instead. Nothing was changed.",
                file=sys.stderr,
            )
            return 2
        chosen_chat_kinds = set()
        for raw_name in args.chats.split(","):
            name = raw_name.strip().lower()
            if not name:
                continue
            kind = _CHAT_ARG_KINDS.get(name)
            if kind is None:
                print(f"Unsupported chat agent in --chats: {escape_terminal_text(name)}", file=sys.stderr)
                return 2
            chosen_chat_kinds.add(kind)
        if not chosen_chat_kinds:
            print("Empty --chats value. Name at least one agent, or use --no-chats.", file=sys.stderr)
            return 2

    require_fts5()
    interactive = sys.stdin.isatty() and not args.yes
    hdir = home_dir()
    ddir = data_dir()
    cdir = config_dir()

    check_adoptable_dir(cdir)
    check_adoptable_dir(ddir)

    existing_cfg = load_config(cdir)
    cfg = dict(existing_cfg) if existing_cfg is not None else default_config()

    selected_sources: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    existing_roots: list[str] = []

    def _has_root(cand: str) -> bool:
        return any(same_path_identity(existing, cand) for existing in existing_roots)

    for src in cfg.get("sources", []):
        entry = dict(src)
        stored_root = os.path.normpath(os.path.abspath(str(entry["root"])))
        entry["root"] = stored_root
        if not _has_root(stored_root):
            selected_sources.append(entry)
            existing_roots.append(stored_root)
            used_ids.add(entry["id"])

    discovered = discover_chat_sources()

    if not args.no_chats:
        if chosen_chat_kinds is not None:
            for item in discovered:
                if item["kind"] not in chosen_chat_kinds:
                    continue
                real_root, _ = canonical_disk_path(item["root"])
                if _has_root(real_root):
                    continue
                if item["exists"] or item["file_count"] > 0:
                    selected_sources.append(item["source"])
                    used_ids.add(item["id"])
                    existing_roots.append(real_root)
        elif interactive:
            new_items = [item for item in discovered if not _has_root(canonical_disk_path(item["root"])[0])]
            for item in _ask_chat_sources(new_items):
                selected_sources.append(item["source"])
                used_ids.add(item["id"])
                existing_roots.append(canonical_disk_path(item["root"])[0])
        else:
            for item in discovered:
                real_root, _ = canonical_disk_path(item["root"])
                if _has_root(real_root):
                    continue
                if item["exists"] or item["file_count"] > 0:
                    selected_sources.append(item["source"])
                    used_ids.add(item["id"])
                    existing_roots.append(real_root)

    # Who said no is not asked about it again by every status.
    cfg.pop("declined_chats", None)
    declined = [item["id"] for item in discovered if item["file_count"] and not _has_root(item["root"])]
    if declined:
        cfg["declined_chats"] = declined

    registered: dict[str, Any] = {
        k: (dict(v) if isinstance(v, dict) else v)
        for k, v in cfg.get("registered", {}).items()
    }

    if interactive:
        configure_setup_retention(
            selected_sources,
            interactive=True,
            keep_months=args.keep_months,
            cfg=cfg,
            registered=registered,
            short_path=_short_path,
            prompt_yes_no=_prompt_yes_no,
        )

    folders: list[str] = list(args.add_folder or [])
    if interactive:
        print()
        print("It can read notes too. Type a folder, or just press Enter.")
        while True:
            try:
                raw = input("Folder: ").strip()
            except EOFError:
                break
            if not raw:
                break
            try:
                validated = validate_project_folder(
                    raw,
                    home=hdir,
                    beehaus_data_dir=ddir,
                    beehaus_config_dir=cdir,
                )
                folders.append(str(validated))
            except ValueError as err:
                print(f"Not this one: {escape_terminal_text(str(err))}", file=sys.stderr)

    added_folders: list[dict[str, Any]] = []
    for folder in folders:
        try:
            validated = validate_project_folder(
                folder,
                home=hdir,
                beehaus_data_dir=ddir,
                beehaus_config_dir=cdir,
            )
        except ValueError as err:
            safe_folder = escape_terminal_text(str(folder))
            safe_err = escape_terminal_text(str(err))
            print(f"Refused folder '{safe_folder}': {safe_err}", file=sys.stderr)
            return 2
        real_root, _ = canonical_disk_path(validated)
        if not _has_root(real_root):
            src = make_folder_source(validated, used_ids)
            selected_sources.append(src)
            used_ids.add(src["id"])
            existing_roots.append(real_root)
        match = next((s for s in selected_sources if same_path_identity(s["root"], real_root)), None)
        if match is not None and match not in added_folders:
            added_folders.append(match)

    cfg["sources"] = selected_sources
    raw_notes = registered.get("agent_notes")
    agent_notes: dict[str, dict[str, Any]] = (
        {k: dict(v) for k, v in raw_notes.items() if isinstance(v, dict)}
        if isinstance(raw_notes, dict)
        else {}
    )

    want_note = not bool(args.no_note)

    # MCP registration (consent required)
    agents_to_register: list[str] = []
    if args.register:
        for item in args.register.split(","):
            agent = item.strip().lower()
            if agent:
                if agent not in ("claude", "codex"):
                    print(f"Unsupported agent in --register: {agent}", file=sys.stderr)
                    return 2
                if agent not in agents_to_register:
                    agents_to_register.append(agent)
    elif interactive:
        detected = detect_agent_binaries()
        detected_agents = [agent for agent in ("claude", "codex") if agent in detected]
        if detected_agents:
            print()
            if want_note:
                print("Whoever you connect also gets this note:")
                print()
                _print_indented_note()
                print()
            for agent in detected_agents:
                if want_note:
                    note_short = _short_path(agent_note_path(agent))
                    question = (
                        f"Connect {_AGENT_NAMES[agent]}, so that it can search your old chats? "
                        f"The note goes into {note_short}."
                    )
                else:
                    question = f"Connect {_AGENT_NAMES[agent]}, so that it can search your old chats?"
                if _prompt_yes_no(question, default=None):
                    agents_to_register.append(agent)

    if not interactive:
        configure_setup_retention(
            selected_sources,
            interactive=False,
            keep_months=args.keep_months,
            cfg=cfg,
            registered=registered,
            short_path=_short_path,
            prompt_yes_no=_prompt_yes_no,
        )

    # Optional Claude Code prompt recall hook (off by default)
    want_recall = bool(args.enable_recall)
    if not want_recall and "claude" in agents_to_register and interactive:
        want_recall = _prompt_yes_no(
            "Shall Claude Code also get up to three hints from old chats with every longer question?",
            default=False,
        )

    beehaus_cmd: list[str] | None = None
    cmd_error: str | None = None
    try:
        beehaus_cmd = resolve_beehaus_command()
        check_install_command(beehaus_cmd)
    except BeehausCommandError as err:
        beehaus_cmd = None
        cmd_error = escape_terminal_text(str(err))
        if agents_to_register or want_recall:
            print(cmd_error, file=sys.stderr)
            return 1

    for agent in agents_to_register:
        assert beehaus_cmd is not None
        res = register_agent(agent, beehaus_bin=beehaus_cmd)
        if res.get("ok"):
            registered[agent] = {"command": res["command"]}
            print(f"{_AGENT_NAMES[agent]} is connected.")
            if want_note:
                note_res = install_agent_note(agent)
                if note_res.get("ok"):
                    if note_res.get("already_present"):
                        if agent not in agent_notes:
                            agent_notes[agent] = {
                                "installed": True,
                                "agent": agent,
                                "path": note_res["path"],
                                "created_file": False,
                            }
                    else:
                        agent_notes[agent] = {
                            "installed": True,
                            "agent": agent,
                            "path": note_res["path"],
                            "created_file": bool(note_res.get("created_file")),
                            "prefix_eols": note_res.get("prefix_eols"),
                            "added_trailing_eol": note_res.get("added_trailing_eol"),
                            "eol": note_res.get("eol"),
                        }
                    note_short = _short_path(note_res["path"])
                    if note_res.get("status") == "unchanged":
                        print(f"The note is already in {note_short}.")
                    else:
                        print(f"The note is in {note_short}.")
                else:
                    target_display = _short_path(note_res["path"])
                    paste_display = _short_path(note_res.get("paste_path") or note_res["path"])
                    print(_note_skip_sentence(str(note_res.get("reason") or ""), target_display, paste_display))
                    print()
                    _print_indented_note()
        else:
            err_text = res.get("error") or res.get("stderr")
            print(f"Could not connect {_AGENT_NAMES[agent]}: {err_text}", file=sys.stderr)

    if agent_notes:
        registered["agent_notes"] = agent_notes

    if not agents_to_register:
        if beehaus_cmd is not None:
            print("To connect an agent, paste this into its MCP settings:")
            print(mcp_json_snippet(beehaus_bin=beehaus_cmd))
        else:
            note = cmd_error or (
                "Note: install beehaus first to generate an MCP client configuration snippet."
            )
            print(note, file=sys.stderr)

    recall_failed = False
    if want_recall:
        assert beehaus_cmd is not None
        prior_receipt = registered.get("recall_hook")
        try:
            hook_receipt = install_recall_hook(beehaus_bin=beehaus_cmd)
        except (SettingsFileError, BeehausCommandError, ValueError, OSError) as err:
            msg = " ".join(str(err).splitlines()).strip()
            print(msg, file=sys.stderr)
            recall_failed = True
        else:
            if hook_receipt.get("already_present") and isinstance(prior_receipt, dict):
                registered["recall_hook"] = prior_receipt
            else:
                registered["recall_hook"] = hook_receipt
            safe_hook_path = escape_terminal_text(str(hook_receipt["path"]))
            print(f"The hints are switched on in {safe_hook_path}.")

    cfg["registered"] = registered
    saved = save_config(cfg, cdir)
    print(f"Settings: {_short_path(saved)}")

    if not args.no_index:
        print("Reading. The first time takes a moment.", flush=True)
        try:
            summary = reindex(ddir, cfg)
        except WriterBusyError:
            print(
                "Another refresh is already running. Settings were saved; run 'beehaus refresh' once it finishes.",
                file=sys.stderr,
            )
        else:
            print(f"Done. {_how_many(summary['indexed'], 'file')} in the index.")
            with closing(connect(ddir / "index.db")) as db:
                _print_left_out_for(db, cfg, ddir, added_folders)
                for sentence in unreadable_chats(db, cfg):
                    print(escape_terminal_text(sentence))
            print()
            print(f'Try it: {_command_to_type()} search "{_first_question(ddir / "index.db", cfg)}"')
            if agents_to_register:
                print("Or start your agent and ask it about something from last month.")
                print(f"Another agent? The lines to paste are here: {CONNECT_HELP_URL}")
    return 1 if recall_failed else 0


def _cmd_add(args: argparse.Namespace) -> int:
    require_fts5()
    hdir = home_dir()
    ddir = data_dir()
    cdir = config_dir()

    check_adoptable_dir(cdir)
    check_adoptable_dir(ddir)

    try:
        validated = validate_project_folder(
            args.folder,
            home=hdir,
            beehaus_data_dir=ddir,
            beehaus_config_dir=cdir,
        )
    except ValueError as err:
        safe_folder = escape_terminal_text(str(args.folder))
        safe_err = escape_terminal_text(str(err))
        print(f"Refused folder '{safe_folder}': {safe_err}", file=sys.stderr)
        return 2

    existing_cfg = load_config(cdir)
    cfg = dict(existing_cfg) if existing_cfg is not None else default_config()
    sources_list = [dict(s) for s in cfg.get("sources", [])]
    used_ids = {s["id"] for s in sources_list}
    real_root, _ = canonical_disk_path(validated)
    target_src = next((s for s in sources_list if same_path_identity(s["root"], real_root)), None)
    if target_src is None:
        target_src = make_folder_source(validated, used_ids)
        sources_list.append(target_src)
        cfg["sources"] = sources_list
        save_config(cfg, cdir)
        print(f"Added folder {escape_terminal_text(real_root)}")
    else:
        print(f"Folder already configured: {escape_terminal_text(real_root)}")

    try:
        summary = reindex(ddir, cfg)
    except WriterBusyError:
        print(
            "Another refresh is already running. Folder was saved; run 'beehaus refresh' once it finishes.",
            file=sys.stderr,
        )
        return 0
    print(f"Indexed {summary['indexed']} file(s).")
    with closing(connect(ddir / "index.db")) as db:
        _print_left_out_for(db, cfg, ddir, [target_src])
    return 0


def _cmd_remove(args: argparse.Namespace) -> int:
    require_fts5()
    ddir = data_dir()
    cdir = config_dir()

    cfg = load_config(cdir)
    if cfg is None:
        print("Beehaus is not configured yet. Run 'beehaus setup' first.", file=sys.stderr)
        return 1

    raw_abs = os.path.abspath(os.path.expanduser(args.folder))
    target_real, _ = canonical_disk_path(raw_abs)
    kept: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    for src in cfg.get("sources", []):
        src_abs = os.path.abspath(str(src["root"]))
        if same_path_identity(src_abs, target_real) or same_path_identity(src_abs, raw_abs):
            removed.append(src)
        else:
            kept.append(src)

    if not removed:
        print(f"Folder is not configured: {escape_terminal_text(target_real)}", file=sys.stderr)
        return 1

    cfg["sources"] = kept
    save_config(cfg, cdir)
    safe_target = escape_terminal_text(target_real)
    try:
        summary = reindex(ddir, cfg, secure_purge=True)
    except WriterBusyError:
        print(f"Removed folder {safe_target}.")
        print(
            "Another refresh is already running. Removal was saved; "
            "run 'beehaus refresh' once it finishes.",
            file=sys.stderr,
        )
        return 0
    if summary.get("warning"):
        print(f"Warning: {escape_terminal_text(str(summary['warning']))}", file=sys.stderr)
    print(f"Removed folder {safe_target}. Indexed {summary['indexed']} file(s).")
    return 0


def _cmd_serve(_args: argparse.Namespace) -> int:
    return run_stdio_server()


def _cmd_refresh(args: argparse.Namespace) -> int:
    """Refresh the local search index immediately."""
    require_fts5()
    ddir = data_dir()
    try:
        cfg = load_config()
    except ConfigError as err:
        if args.quiet:
            _record_refresh_failure(ddir, str(err))
        raise
    if cfg is None:
        msg = "Beehaus is not configured yet. Run 'beehaus setup' first."
        if args.quiet:
            _record_refresh_failure(ddir, msg)
        else:
            print(msg, file=sys.stderr)
        return 1
    try:
        summary = reindex(
            ddir,
            cfg,
            retry_remembered=not getattr(args, "background", False),
        )
    except WriterBusyError:
        if args.quiet:
            return 0
        print("Another refresh is already running.", file=sys.stderr)
        return 1
    except Exception as err:
        if args.quiet:
            _record_refresh_failure(ddir, str(err))
        raise
    if not args.quiet:
        print(json.dumps(summary, indent=2))
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    """Search indexed chats and project folders from the terminal."""
    require_fts5()
    cfg = load_config()
    if cfg is None:
        print("Beehaus is not configured yet. Run 'beehaus setup' first.", file=sys.stderr)
        return 1
    ddir = data_dir()
    db_file = ddir / "index.db"
    refresh_error = read_refresh_error(ddir)
    if not db_file.exists():
        info = maybe_start_background_refresh(ddir)
        refresh_error = refresh_error or info.get("error")
        done = read_progress(ddir)
        payload: dict[str, Any] = {
            "building": True,
            "refreshing": bool(info.get("running", False)),
            "files_done": done,
            "count": 0,
            "hits": [],
            "message": f"First index is being built ({done} files done).",
        }
        if refresh_error:
            payload["refresh_error"] = refresh_error
            payload["warning"] = refresh_error
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(payload["message"])
            if refresh_error:
                print(f"Warning: {escape_terminal_text(refresh_error)}")
        return 0

    age = last_refresh_age_seconds(ddir)
    if age is not None and age > REFRESH_STALE_SECONDS:
        info = maybe_start_background_refresh(ddir)
        refreshing = bool(info.get("running", False))
        refresh_error = refresh_error or info.get("error")
    else:
        refreshing = is_refresh_running(ddir)

    req = {
        "query": args.query,
        "limit": args.limit,
        "folder": args.folder,
        "ext": args.ext,
        "since": args.since,
        "chats": args.chats,
        "syntax": args.syntax,
        "ranking": args.ranking,
    }
    try:
        res = internal_search(db_file, req, cfg)
    except ValueError as err:
        print(f"Bad query: {err}", file=sys.stderr)
        return 2
    res["refreshing"] = refreshing
    if refresh_error:
        res["refresh_error"] = refresh_error
        res["warning"] = refresh_error
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    if refresh_error:
        print(f"Warning: {escape_terminal_text(refresh_error)}")
    if not res["results"]:
        print("No hits.")
        return 0
    for hit in res["results"]:
        line_info = f":{hit['start_line']}" if hit.get("start_line") else ""
        safe_path = escape_terminal_text(str(hit["path"]))
        safe_kind = escape_terminal_text(str(hit["kind"]))
        safe_title = escape_terminal_text(str(hit.get("title") or ""))
        missing = hit.get("missing") or []
        missing_note = (
            f" (without: {', '.join(escape_terminal_text(str(w)) for w in missing)})"
            if missing
            else ""
        )
        print(f"{safe_path}{line_info} [{safe_kind}] {safe_title}{missing_note}")
        if hit.get("heading"):
            print(f"  {escape_terminal_text(str(hit['heading']))}")
        if hit.get("snippet"):
            print(f"  {escape_terminal_text(str(hit['snippet']))}")
    return 0


def _cmd_read(args: argparse.Namespace) -> int:
    """Read lines from an indexed file through Beehaus guards."""
    require_fts5()
    cfg = load_config()
    if cfg is None:
        print("Beehaus is not configured yet. Run 'beehaus setup' first.", file=sys.stderr)
        return 1
    try:
        data = read_guarded(
            args.path,
            session=None,
            registry=cfg,
            db_dir=data_dir(),
            offset=args.offset,
            limit_lines=args.limit_lines,
            require_session=False,
        )
    except GuardError as err:
        print(f"{err.code}: {escape_terminal_text(err.message)}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        content = data["content"]
        if sys.stdout.isatty():
            content = escape_terminal_text(content, allow_newlines_and_tabs=True)
        print(content)
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    """Print index counts, skipped items, folders, and warnings safely escaped for terminals."""
    require_fts5()
    cfg = load_config()
    if cfg is None:
        if args.json:
            empty = {
                "configured": False,
                "indexed": False,
                "files": 0,
                "chunks": 0,
                "skipped_files": 0,
            }
            print(json.dumps(empty, indent=2))
        else:
            print("Beehaus is not configured. Run 'beehaus setup'.")
        return 0
    st = internal_status(data_dir() / "index.db", cfg)
    st["configured"] = True
    st["refreshing"] = is_refresh_running(data_dir())
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    print(
        f"Files: {st['files']}  Chunks: {st['chunks']}  Skipped: {st['skipped_files']}  "
        f"Last refresh: {st['last_refresh'] or 'never'}"
    )
    for kind, count in sorted(st.get("files_by_kind", {}).items()):
        c_count = st.get("chunks_by_kind", {}).get(kind, 0)
        print(f"  {escape_terminal_text(str(kind))}: {count} files, {c_count} chunks")
    print("Folders:")
    for folder in st.get("folders", []):
        f_status = folder.get("status")
        status_note = f" [{f_status}]" if f_status not in (None, "ok") else ""
        left_out = folder.get("left_out") or []
        lo_note = f" (left out: {escape_terminal_text(format_left_out_names(left_out))})" if left_out else ""
        fid = escape_terminal_text(str(folder["id"]))
        fkind = escape_terminal_text(str(folder["kind"]))
        froot = escape_terminal_text(str(folder["root"]))
        print(f"  {fid} ({fkind}): {froot}{status_note}{lo_note}")
    skipped_items = st.get("skipped_items") or []
    skipped_more = int(st.get("skipped_more") or 0)
    if skipped_items:
        print("Skipped files:")
        for item in skipped_items:
            sname = escape_terminal_text(str(item["name"]))
            sreason = escape_terminal_text(str(item["reason"]))
            print(f"  {sname} ({sreason})")
        if skipped_more > 0:
            print(f"  ... and {skipped_more} more skipped file(s)")
    for warning in st.get("warnings", []):
        print(f"Warning: {escape_terminal_text(str(warning))}")
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    """Import browser chats from a ChatGPT or claude.ai export ZIP, folder, or JSON file."""
    return import_chats(
        args.file,
        yes=bool(args.yes),
        prompt_yes_no=_prompt_yes_no,
        short_path=_short_path,
        escape_text=escape_terminal_text,
    )


def _cmd_forget(args: argparse.Namespace) -> int:
    """Exclude a path using its index spelling and report missing or unindexed targets."""
    ddir = data_dir()
    imported = imported_files(ddir, args.path)
    if imported and not getattr(args, "yes", False):
        q = (
            f"This imported chat belongs to Beehaus. Forgetting it will also delete {_short_path(imported[0])}. Proceed?"
            if len(imported) == 1
            else f"These {_how_many(len(imported), 'imported chat')} belong to Beehaus. Forgetting them will also delete their files. Proceed?"
        )
        if not _prompt_yes_no(q, default=False):
            print("Forget cancelled.")
            return 0
    detail = forget_path_detailed(ddir, args.path)
    deleted = 0
    for item in imported:
        if not item.is_symlink() and item.is_file():
            try:
                item.unlink()
                deleted += 1
            except FileNotFoundError:
                pass
    canonical = detail["forgotten"]
    exists = detail["exists"]
    paths = detail["paths"]
    payload: dict[str, Any] = {
        "ok": True,
        "forgotten": canonical,
        "exists": exists,
        "purged": detail["purged"],
        "count": len(paths),
        "wal_checkpoint_complete": detail["checkpoint_complete"],
    }
    if deleted:
        payload["deleted"] = deleted
    if detail.get("note"):
        payload["note"] = detail["note"]
        print(f"Note: {escape_terminal_text(str(detail['note']))}", file=sys.stderr)
    if not detail["checkpoint_complete"] and detail.get("warning"):
        payload["warning"] = detail["warning"]
        print(f"Warning: {escape_terminal_text(str(detail['warning']))}", file=sys.stderr)
    print(json.dumps(payload))
    return 0


def _cmd_unforget(args: argparse.Namespace) -> int:
    """Remove a path from the forgotten list using its index spelling."""
    ddir = data_dir()
    from .config import canonical_index_path
    from .policy import _configured_roots

    canonical, _exists = canonical_index_path(args.path, _configured_roots())
    paths = unforget_path(ddir, canonical)
    print(json.dumps({"ok": True, "unforgotten": canonical, "count": len(paths)}))
    return 0


def _cmd_recall(_args: argparse.Namespace) -> int:
    return run_recall()


def _cmd_uninstall(args: argparse.Namespace) -> int:
    cdir = config_dir()
    ddir = data_dir()
    cfg = load_config(cdir) if (cdir / "config.json").exists() else None
    registered = cfg.get("registered", {}) if isinstance(cfg, dict) else {}

    plan: list[str] = []
    for agent in ("claude", "codex"):
        if registered.get(agent):
            plan.append(f"Unregister MCP server from {agent}")
    raw_notes = registered.get("agent_notes")
    agent_notes = raw_notes if isinstance(raw_notes, dict) else {}
    for agent in ("claude", "codex"):
        note_receipt = agent_notes.get(agent)
        if isinstance(note_receipt, dict) and note_receipt.get("path"):
            note_p = _short_path(str(note_receipt["path"]))
            plan.append(f"Remove Beehaus note from {note_p}")
    if registered.get("recall_hook"):
        hook_p = escape_terminal_text(str(registered["recall_hook"].get("path")))
        plan.append(f"Remove recall hook entry from {hook_p}")
    if cdir.exists():
        plan.append(f"Remove config folder {escape_terminal_text(str(cdir))}")
    imported_count = sum(len(imported_files(ddir, ddir / "imports" / k)) for k in IMPORT_KINDS) if ddir.exists() else 0
    if imported_count:
        plan.append(f"Remove {_how_many(imported_count, 'imported chat')} in {escape_terminal_text(str(ddir / 'imports'))}")
    if ddir.exists():
        plan.append(f"Remove data folder {escape_terminal_text(str(ddir))}")
    program = script_install()
    if program is not None:
        plan.append(f"Remove program folder {escape_terminal_text(program['app'])}")
        if program["launcher"]:
            plan.append(f"Remove command {escape_terminal_text(program['launcher'])}")

    if not plan:
        print("Nothing to remove.")
        return 0

    print("Beehaus uninstall will:")
    for item in plan:
        print(f"  - {item}")

    if not args.yes:
        if not _prompt_yes_no("Proceed with uninstall?", default=False):
            print("Uninstall cancelled.")
            return 0

    # Verify markers BEFORE removing anything so non-Beehaus dirs are refused cleanly
    for directory in (cdir, ddir):
        if (directory.exists() or directory.is_symlink()) and (directory.is_symlink() or not has_valid_marker(directory)):
            print(
                f"Refused to remove {directory}: folder does not contain a valid Beehaus marker file.",
                file=sys.stderr,
            )
            return 1

    # Acquire the write lock first so uninstall never races an active refresh
    lock_fd: int | None = None
    if ddir.is_dir() and not ddir.is_symlink() and has_valid_marker(ddir):
        lock_path = ddir / "writer.lock"
        try:
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if lock_fd is not None:
                os.close(lock_fd)
            print(
                "Another Beehaus refresh is running. Wait for it to finish and run 'beehaus uninstall' again.",
                file=sys.stderr,
            )
            return 1
        except OSError as err:
            if lock_fd is not None:
                os.close(lock_fd)
            detail = "writer.lock is a symbolic link" if err.errno == errno.ELOOP else (err.strerror or str(err))
            print(f"Refused to uninstall while lock could not be acquired ({detail}).", file=sys.stderr)
            return 1

    try:
        failures: list[str] = []
        for agent in ("claude", "codex"):
            if registered.get(agent):
                res = unregister_agent(agent)
                if not res.get("ok"):
                    manual_cmd = shlex.join(res["command"])
                    detail = res.get("error") or res.get("stderr") or f"exit code {res.get('returncode')}"
                    msg = f"Could not unregister {agent} ({detail}). Run manually: {manual_cmd}"
                    failures.append(msg)
                    print(msg, file=sys.stderr)
        for agent in ("claude", "codex"):
            note_receipt = agent_notes.get(agent)
            if isinstance(note_receipt, dict) and note_receipt.get("path"):
                nres = uninstall_agent_note(note_receipt)
                note_display = _short_path(str(nres.get("path") or note_receipt["path"]))
                if not nres.get("ok"):
                    detail = nres.get("error") or nres.get("reason") or "unknown error"
                    msg = (
                        f"Could not remove the Beehaus note from {note_display} ({detail}). "
                        f"Remove the Beehaus block from {note_display} by hand."
                    )
                    failures.append(msg)
                    print(msg, file=sys.stderr)
                elif nres.get("kept_modified"):
                    print(f"Left the Beehaus note in {note_display} because it was changed.")
        if registered.get("recall_hook"):
            hres = uninstall_recall_hook(registered["recall_hook"])
            if not hres.get("ok"):
                settings_file = hres.get("path") or registered["recall_hook"].get("path") or "~/.claude/settings.json"
                detail = hres.get("error") or hres.get("reason") or "unknown error"
                msg = (
                    f"Could not remove recall hook from {settings_file} ({detail}). "
                    f"Remove the beehaus recall entry manually, e.g. edit {shlex.quote(str(settings_file))}."
                )
                failures.append(msg)
                print(msg, file=sys.stderr)
        note_uninstall_retention(registered, short_path=_short_path)

        leftovers: list[tuple[Path, list[str]]] = []
        for directory in (cdir, ddir):
            _removed, remaining = _remove_beehaus_dir_files(directory)
            if remaining:
                leftovers.append((directory, remaining))
        for directory, remaining in leftovers:
            safe_dir = escape_terminal_text(str(directory))
            safe_rem = ", ".join(escape_terminal_text(name) for name in remaining)
            print(
                f"Left {safe_dir} in place because other files are present: {safe_rem}",
                file=sys.stderr,
            )
        problems = remove_script_install(program) if program is not None else []
        for problem in problems:
            print(f"Could not remove {escape_terminal_text(problem)}", file=sys.stderr)
        if problems and not failures:
            return 1
        if failures:
            print("Beehaus removed its own files, but one or more external registrations failed.", file=sys.stderr)
            return 1
        print("Beehaus removed.")
        return 0
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lock_fd)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="beehaus", description="Local search for AI agent chats and project folders.")
    parser.add_argument("--version", action="version", version=f"beehaus {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_setup = sub.add_parser("setup", help="Choose what to read, how long your agents keep their chats, and which agents to connect.")
    p_setup.add_argument("--show", action="store_true", help=argparse.SUPPRESS)
    p_setup.add_argument("--yes", action="store_true", help="Run non-interactively using discovered chats without changing agent settings.")
    p_setup.add_argument("--chats", help="Comma-separated chat agents to include (claude,codex,antigravity,gemini-cli). Others count as declined.")
    p_setup.add_argument("--no-chats", action="store_true", help="Do not include discovered AI agent chats.")
    p_setup.add_argument("--keep-months", type=keep_months_arg, metavar="N", help="Set how many months Claude Code and Gemini CLI keep chats (1 to 120, or 'no' to leave them as they are).")
    p_setup.add_argument("--add-folder", action="append", default=[], help="Add a project folder (repeatable).")
    p_setup.add_argument("--register", help="Comma-separated agents to connect and add the note for (claude,codex).")
    p_setup.add_argument("--no-note", action="store_true", help="Connect agents without adding the note to their standing orders.")
    p_setup.add_argument("--enable-recall", action="store_true", help="Install Claude Code UserPromptSubmit recall hook.")
    p_setup.add_argument("--no-index", action="store_true", help="Write config without building the initial index.")
    p_setup.set_defaults(func=_cmd_setup)

    p_add = sub.add_parser("add", help="Add a project folder and refresh the index.")
    p_add.add_argument("folder", help="Folder path to add.")
    p_add.set_defaults(func=_cmd_add)

    p_import = sub.add_parser("import", help="Import old chats from a ChatGPT or claude.ai export.")
    p_import.add_argument("file", help="Path to the export ZIP, unpacked folder, or conversations.json.")
    p_import.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")
    p_import.set_defaults(func=_cmd_import)

    p_remove = sub.add_parser("remove", help="Remove a configured project folder and refresh the index.")
    p_remove.add_argument("folder", help="Folder path to remove.")
    p_remove.set_defaults(func=_cmd_remove)

    p_serve = sub.add_parser("serve", help="Run the MCP server over stdio.")
    p_serve.set_defaults(func=_cmd_serve)

    p_refresh = sub.add_parser("refresh", help="Refresh the local search index.")
    p_refresh.add_argument("--quiet", action="store_true", help="Suppress stdout output.")
    p_refresh.add_argument("--background", action="store_true", help=argparse.SUPPRESS)
    p_refresh.set_defaults(func=_cmd_refresh)

    p_search = sub.add_parser("search", help="Search indexed chats and project files.")
    p_search.add_argument("query", help="Search terms.")
    p_search.add_argument("--limit", type=int, default=10)
    p_search.add_argument("--folder", help="Narrow search to an absolute folder path.")
    p_search.add_argument("--ext", help="Filter by extension.")
    p_search.add_argument("--since", help="Lookback duration (e.g. 24h, 7d).")
    p_search.add_argument("--chats", choices=("include", "exclude", "only"), default="include")
    p_search.add_argument("--syntax", choices=("plain", "boolean"), default="plain")
    p_search.add_argument("--ranking", choices=("hybrid", "bm25", "recent"), default="hybrid")
    p_search.add_argument("--json", action="store_true")
    p_search.set_defaults(func=_cmd_search)

    p_read = sub.add_parser("read", help="Read lines from an indexed file through Beehaus guards.")
    p_read.add_argument("path", help="Absolute path of the indexed file.")
    p_read.add_argument("--offset", type=int, default=1)
    p_read.add_argument("--limit-lines", type=int, default=200)
    p_read.add_argument("--json", action="store_true")
    p_read.set_defaults(func=_cmd_read)

    p_status = sub.add_parser("status", help="Show index counts, last refresh, and folders.")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_forget = sub.add_parser("forget", help="Exclude a path from search and read immediately.")
    p_forget.add_argument("path", help="Path to forget.")
    p_forget.add_argument("--yes", action="store_true", help="Skip confirmation when deleting an imported chat owned by Beehaus.")
    p_forget.set_defaults(func=_cmd_forget)

    p_unforget = sub.add_parser("unforget", help="Remove a path from the forgotten list.")
    p_unforget.add_argument("path", help="Path to unforget.")
    p_unforget.set_defaults(func=_cmd_unforget)

    p_recall = sub.add_parser("recall", help="Claude Code UserPromptSubmit hook handler.")
    p_recall.set_defaults(func=_cmd_recall)

    p_uninstall = sub.add_parser("uninstall", help="Remove Beehaus config, index, agent notes, and registered entries.")
    p_uninstall.add_argument("--yes", action="store_true", help="Skip confirmation prompt.")
    p_uninstall.set_defaults(func=_cmd_uninstall)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments (stripping the hidden launcher path if present) and dispatch."""
    sanitize_sys_path()
    raw_argv = list(argv) if argv is not None else list(sys.argv[1:])
    if raw_argv and raw_argv[0].startswith(LAUNCHER_ARG_PREFIX):
        set_launcher_path(raw_argv[0][len(LAUNCHER_ARG_PREFIX) :])
        raw_argv = raw_argv[1:]
    else:
        set_launcher_path(None)
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except ConfigError as err:
        print(escape_terminal_text(str(err)), file=sys.stderr)
        return 2
