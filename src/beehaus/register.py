"""Agent MCP registration (Claude Code, Codex, generic JSON) and byte-preserving hook edits."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from . import get_launcher_path
from .config import ConfigError, data_dir, ensure_private_dir, home_dir

_ISOLATED_RUN_CODE = (
    "import runpy, sys; "
    "sys.path.insert(0, sys.argv.pop(1)); "
    "runpy.run_module('beehaus', run_name='__main__')"
)
_COMMAND_CHECK_CACHE: dict[tuple[str, ...], bool] = {}


class SettingsFileError(ValueError):
    """Raised when an agent settings file cannot be read or is not valid JSON."""


class BeehausCommandError(ConfigError):
    """Raised when no existing, working beehaus command can be found for settings or refresh."""


def _is_executable_file(path: str | Path) -> bool:
    """Return True if path exists as a regular file (or link to one) and is executable."""
    p = str(path)
    return bool(p) and os.path.isabs(p) and os.path.isfile(p) and os.access(p, os.X_OK)


def _command_works(cmd: list[str]) -> bool:
    """Verify by running --help that cmd exists and can import and start beehaus."""
    if not cmd or not _is_executable_file(cmd[0]):
        return False
    key = tuple(cmd)
    cached = _COMMAND_CHECK_CACHE.get(key)
    if cached is not None:
        return cached
    clean_env = dict(os.environ)
    clean_env["PYTHONSAFEPATH"] = "1"
    clean_env.pop("PYTHONPATH", None)
    try:
        proc = subprocess.run(
            [*cmd, "--help"],
            cwd=tempfile.gettempdir(),
            env=clean_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        ok = proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    _COMMAND_CHECK_CACHE[key] = ok
    return ok


def _candidate_beehaus_bins() -> list[str]:
    """Collect distinct candidate absolute paths for an installed beehaus launcher."""
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(raw: str | Path | None) -> None:
        """Append normalized candidate path if not yet seen."""
        if not raw:
            return
        abs_p = os.path.abspath(str(raw))
        if abs_p not in seen:
            seen.add(abs_p)
            candidates.append(abs_p)

    if sys.executable:
        _add(Path(os.path.abspath(sys.executable)).parent / "beehaus")
    if sys.argv and sys.argv[0]:
        cand = Path(sys.argv[0])
        if cand.name == "beehaus":
            _add(cand)
    _add(shutil.which("beehaus"))
    return candidates


def resolve_beehaus_bin() -> str | None:
    """Return a verified existing beehaus executable path, or None if none is installed."""
    launcher = get_launcher_path()
    if launcher and _is_executable_file(launcher):
        return launcher
    for cand in _candidate_beehaus_bins():
        if _is_executable_file(cand) and _command_works([cand]):
            return cand
    return None


def resolve_beehaus_command() -> list[str]:
    """Return a verified command argv prefix that runs beehaus, or raise BeehausCommandError."""
    bin_path = resolve_beehaus_bin()
    if bin_path is not None:
        if _is_executable_file(bin_path):
            return [bin_path]
        raise BeehausCommandError(
            f"Beehaus command does not exist or is not executable: {bin_path}."
        )

    py = os.path.abspath(sys.executable) if sys.executable else ""
    if py and _is_executable_file(py):
        direct = [py, "-I", "-m", "beehaus"]
        if _command_works(direct):
            return direct
        pkg_parent = str(Path(__file__).resolve().parents[1])
        fallback = [py, "-I", "-c", _ISOLATED_RUN_CODE, pkg_parent]
        if _command_works(fallback):
            return fallback
    raise BeehausCommandError(
        "Could not find a working beehaus command; install beehaus and run setup again."
    )


def _path_is_within(path_str: str, root_str: str) -> bool:
    """Return True if normalized path_str is equal to or inside root_str."""
    norm_p = os.path.normpath(path_str)
    norm_r = os.path.normpath(root_str)
    if norm_p == norm_r:
        return True
    prefix = norm_r if norm_r.endswith(os.sep) else norm_r + os.sep
    return norm_p.startswith(prefix)


INSTALL_SOURCE = "git+https://github.com/iterbase-eu/beehaus"

_CACHE_FOLDER_PAIRS = frozenset(
    {
        ("pipx", ".cache"),
        (".cache", "pipx"),
        ("Caches", "pipx"),
        (".cache", "uv"),
        ("Caches", "uv"),
    }
)


def _parts_in_ephemeral_cache(parts: tuple[str, ...]) -> bool:
    """Return True if path segments belong to an ephemeral uv or pipx cache folder."""
    for idx, part in enumerate(parts):
        if part == "uv":
            tail = parts[idx + 1 :]
            if "archive-v0" in tail or "environments-v2" in tail:
                return True
        if idx + 1 < len(parts):
            pair = (part, parts[idx + 1])
            if pair in _CACHE_FOLDER_PAIRS:
                return True
    return False


def is_ephemeral_cache_path(path: str | Path) -> bool:
    """Return True if path sits inside an ephemeral uv or pipx cache directory."""
    raw = str(path)
    if not raw:
        return False
    abs_p = os.path.abspath(raw)
    real_p = os.path.realpath(abs_p)
    uv_cache = os.environ.get("UV_CACHE_DIR", "").strip()
    if uv_cache:
        uv_abs = os.path.abspath(uv_cache)
        uv_real = os.path.realpath(uv_abs)
        for cand in (abs_p, real_p):
            if _path_is_within(cand, uv_abs) or _path_is_within(cand, uv_real):
                return True
    for cand in (abs_p, real_p):
        if _parts_in_ephemeral_cache(Path(cand).parts):
            return True
    return False


def check_install_command(cmd_prefix: Sequence[str]) -> None:
    """Refuse registering a beehaus command located in an ephemeral uv or pipx cache."""
    if not cmd_prefix:
        return
    targets = [cmd_prefix[0]]
    if len(cmd_prefix) >= 5 and cmd_prefix[1] == "-I" and cmd_prefix[2] == "-c":
        targets.append(cmd_prefix[4])
    for target in targets:
        if is_ephemeral_cache_path(target):
            raise BeehausCommandError(
                f"Refused to use Beehaus from cache path {target} because that path "
                "disappears later. Install Beehaus first, for example with "
                f"`uv tool install {INSTALL_SOURCE}` or `pipx install {INSTALL_SOURCE}`."
            )


def _normalize_command_prefix(
    beehaus_bin: str | list[str] | tuple[str, ...] | None,
) -> list[str]:
    """Turn an explicit binary/command or None into a command argv list."""
    if beehaus_bin is None:
        return resolve_beehaus_command()
    if isinstance(beehaus_bin, str):
        return [beehaus_bin]
    return list(beehaus_bin)


def detect_agent_binaries() -> dict[str, str]:
    detected: dict[str, str] = {}
    for name in ("claude", "codex"):
        path = shutil.which(name)
        if path:
            detected[name] = path
    return detected


def mcp_json_snippet(
    beehaus_bin: str | list[str] | tuple[str, ...] | None = None,
) -> str:
    """Return the JSON MCP server snippet for agents without automatic registration."""
    cmd_prefix = _normalize_command_prefix(beehaus_bin)
    check_install_command(cmd_prefix)
    snippet = {
        "mcpServers": {
            "beehaus": {
                "command": cmd_prefix[0],
                "args": [*cmd_prefix[1:], "serve"],
            }
        }
    }
    return json.dumps(snippet, indent=2)


def _safe_child_cwd_and_env() -> tuple[str, dict[str, str]]:
    safe_dir = ensure_private_dir(data_dir())
    child_env = dict(os.environ)
    child_env["PYTHONSAFEPATH"] = "1"
    return str(safe_dir), child_env


def register_agent(
    agent: str,
    beehaus_bin: str | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Register the Beehaus MCP server with Claude Code or Codex."""
    cmd_prefix = _normalize_command_prefix(beehaus_bin)
    check_install_command(cmd_prefix)
    if agent == "claude":
        cmd = ["claude", "mcp", "add", "--scope", "user", "beehaus", "--", *cmd_prefix, "serve"]
    elif agent == "codex":
        cmd = ["codex", "mcp", "add", "beehaus", "--", *cmd_prefix, "serve"]
    else:
        raise ValueError(f"unsupported agent for automatic registration: {agent}")

    if shutil.which(agent) is None:
        return {"agent": agent, "ok": False, "command": cmd, "error": f"{agent} not found on PATH"}
    try:
        safe_cwd, child_env = _safe_child_cwd_and_env()
        proc = subprocess.run(cmd, cwd=safe_cwd, env=child_env, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as err:
        return {"agent": agent, "ok": False, "command": cmd, "error": str(err)}
    return {
        "agent": agent,
        "ok": proc.returncode == 0,
        "command": cmd,
        "returncode": proc.returncode,
        "stderr": proc.stderr.strip(),
    }


def unregister_agent(agent: str) -> dict[str, Any]:
    if agent == "claude":
        cmd = ["claude", "mcp", "remove", "--scope", "user", "beehaus"]
    elif agent == "codex":
        cmd = ["codex", "mcp", "remove", "beehaus"]
    else:
        raise ValueError(f"unsupported agent: {agent}")
    if shutil.which(agent) is None:
        return {"agent": agent, "ok": False, "command": cmd, "error": f"{agent} not found on PATH"}
    try:
        safe_cwd, child_env = _safe_child_cwd_and_env()
        proc = subprocess.run(cmd, cwd=safe_cwd, env=child_env, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as err:
        return {"agent": agent, "ok": False, "command": cmd, "error": str(err)}
    return {
        "agent": agent,
        "ok": proc.returncode == 0,
        "command": cmd,
        "returncode": proc.returncode,
        "stderr": proc.stderr.strip(),
    }


# ---------------------------------------------------------------------------
# Byte-for-byte preserving JSON surgical editor for .claude/settings.json
# ---------------------------------------------------------------------------

def _skip_ws(text: str, idx: int) -> int:
    n = len(text)
    while idx < n and text[idx] in " \t\r\n":
        idx += 1
    return idx


def _parse_object_spans(text: str, start: int) -> tuple[list[dict[str, Any]], int]:
    """Return (entries, close_brace_index) for the JSON object starting at `start`."""
    decoder = json.JSONDecoder()
    i = _skip_ws(text, start)
    if i >= len(text) or text[i] != "{":
        raise ValueError("expected JSON object")
    i = _skip_ws(text, i + 1)
    entries: list[dict[str, Any]] = []
    if i < len(text) and text[i] == "}":
        return entries, i
    while True:
        k_start = _skip_ws(text, i)
        key, k_end = decoder.raw_decode(text, k_start)
        if not isinstance(key, str):
            raise ValueError("expected string key")
        colon = _skip_ws(text, k_end)
        if colon >= len(text) or text[colon] != ":":
            raise ValueError("expected ':' after object key")
        v_start = _skip_ws(text, colon + 1)
        val, v_end = decoder.raw_decode(text, v_start)
        entries.append(
            {
                "key": key,
                "key_start": k_start,
                "key_end": k_end,
                "val_start": v_start,
                "val_end": v_end,
                "value": val,
            }
        )
        nxt = _skip_ws(text, v_end)
        if nxt < len(text) and text[nxt] == ",":
            i = nxt + 1
            continue
        if nxt < len(text) and text[nxt] == "}":
            return entries, nxt
        raise ValueError("malformed JSON object")


def _parse_array_spans(text: str, start: int) -> tuple[list[dict[str, Any]], int]:
    """Return (items, close_bracket_index) for the JSON array starting at `start`."""
    decoder = json.JSONDecoder()
    i = _skip_ws(text, start)
    if i >= len(text) or text[i] != "[":
        raise ValueError("expected JSON array")
    i = _skip_ws(text, i + 1)
    items: list[dict[str, Any]] = []
    if i < len(text) and text[i] == "]":
        return items, i
    while True:
        item_start = _skip_ws(text, i)
        val, item_end = decoder.raw_decode(text, item_start)
        items.append({"start": item_start, "end": item_end, "value": val})
        nxt = _skip_ws(text, item_end)
        if nxt < len(text) and text[nxt] == ",":
            i = nxt + 1
            continue
        if nxt < len(text) and text[nxt] == "]":
            return items, nxt
        raise ValueError("malformed JSON array")


def _is_beehaus_recall_command(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    cmd = item.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    try:
        parts = shlex.split(cmd)
    except ValueError:
        parts = cmd.split()
    if not parts:
        return False
    exe_name = Path(parts[0]).name
    if exe_name == "beehaus" and "recall" in parts[1:]:
        return True
    if len(parts) >= 3 and parts[-2:] == ["beehaus", "recall"]:
        return True
    if parts[-1] == "recall" and any("run_module('beehaus'" in part for part in parts):
        return True
    return False


def _is_beehaus_recall_entry(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    inner = item.get("hooks")
    if isinstance(inner, list):
        return any(_is_beehaus_recall_command(entry) for entry in inner)
    return _is_beehaus_recall_command(item)


def _remove_span_from_list(text: str, items: list[dict[str, Any]], index: int, close_idx: int) -> str:
    """Remove item at `index` from a JSON list/object-entry sequence while preserving surrounding bytes."""
    if len(items) == 1:
        item = items[0]
        open_pos = item["start"] - 1
        while open_pos >= 0 and text[open_pos] in " \t\r\n":
            open_pos -= 1
        return text[: open_pos + 1] + text[close_idx:]
    if index == 0:
        return text[: items[0]["start"]] + text[items[1]["start"] :]
    return text[: items[index - 1]["end"]] + text[items[index]["end"] :]


def _resolve_write_target(target: Path) -> Path:
    """If target is a symbolic link, resolve to the real file so atomic replace preserves the link."""
    if target.is_symlink():
        return Path(os.path.realpath(str(target)))
    return target


def _atomic_write_text(target: Path, content: str, mode: int | None = None) -> None:
    write_target = _resolve_write_target(target)
    write_target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".settings.", dir=write_target.parent)
    try:
        if mode is not None:
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, write_target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def claude_settings_path(home: Path | None = None) -> Path:
    return (home or home_dir()) / ".claude" / "settings.json"


def install_recall_hook(
    *,
    beehaus_bin: str | list[str] | tuple[str, ...] | None = None,
    settings_path: Path | None = None,
) -> dict[str, Any]:
    target = settings_path or claude_settings_path()
    cmd_prefix = _normalize_command_prefix(beehaus_bin)
    check_install_command(cmd_prefix)
    entry = {
        "hooks": [
            {
                "type": "command",
                "command": shlex.join([*cmd_prefix, "recall"]),
                "timeout": 2,
            }
        ]
    }
    entry_json = json.dumps(entry)

    if not target.exists() and not target.is_symlink():
        content = json.dumps({"hooks": {"UserPromptSubmit": [entry]}}, indent=2) + "\n"
        _atomic_write_text(target, content, mode=0o600)
        return {
            "installed": True,
            "path": str(target),
            "created_file": True,
            "added_hooks": True,
            "added_event": True,
        }

    try:
        with target.open("r", encoding="utf-8", newline="") as handle:
            raw = handle.read()
        existing_mode = target.stat().st_mode & 0o777
    except UnicodeDecodeError as err:
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because {target} is not valid UTF-8 JSON."
        ) from err
    except OSError as err:
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because {target} could not be read ({err.strerror or err})."
        ) from err

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as err:
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because {target} is not valid JSON (line {err.lineno}, column {err.colno}: {err.msg})."
        ) from err
    except RecursionError as err:
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because {target} has excessive JSON nesting."
        ) from err
    if not isinstance(parsed, dict):
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because {target} must contain a JSON object at the top level."
        )

    try:
        root_entries, root_close = _parse_object_spans(raw, 0)
    except (ValueError, RecursionError) as err:
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because {target} is not valid JSON ({err})."
        ) from err
    hooks_entry = next((e for e in root_entries if e["key"] == "hooks"), None)

    if hooks_entry is None:
        prefix = ", " if root_entries else ""
        insert_pos = root_entries[-1]["val_end"] if root_entries else root_close
        insertion = f'{prefix}"hooks": {{"UserPromptSubmit": [{entry_json}]}}'
        updated = raw[:insert_pos] + insertion + raw[insert_pos:]
        json.loads(updated)
        _atomic_write_text(target, updated, mode=existing_mode)
        return {
            "installed": True,
            "path": str(target),
            "created_file": False,
            "added_hooks": True,
            "added_event": True,
        }

    if not isinstance(hooks_entry["value"], dict):
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because 'hooks' in {target} must be a JSON object."
        )
    hooks_children, hooks_close = _parse_object_spans(raw, hooks_entry["val_start"])
    ups_entry = next((e for e in hooks_children if e["key"] == "UserPromptSubmit"), None)

    if ups_entry is None:
        prefix = ", " if hooks_children else ""
        insert_pos = hooks_children[-1]["val_end"] if hooks_children else hooks_close
        insertion = f'{prefix}"UserPromptSubmit": [{entry_json}]'
        updated = raw[:insert_pos] + insertion + raw[insert_pos:]
        json.loads(updated)
        _atomic_write_text(target, updated, mode=existing_mode)
        return {
            "installed": True,
            "path": str(target),
            "created_file": False,
            "added_hooks": False,
            "added_event": True,
        }

    if not isinstance(ups_entry["value"], list):
        raise SettingsFileError(
            f"Could not install Claude Code recall hook because 'hooks.UserPromptSubmit' in {target} must be a JSON list."
        )
    ups_items, ups_close = _parse_array_spans(raw, ups_entry["val_start"])
    if any(_is_beehaus_recall_entry(item["value"]) for item in ups_items):
        return {
            "installed": True,
            "path": str(target),
            "created_file": False,
            "added_hooks": False,
            "added_event": False,
            "already_present": True,
        }

    prefix = ", " if ups_items else ""
    insert_pos = ups_items[-1]["end"] if ups_items else ups_close
    updated = raw[:insert_pos] + f"{prefix}{entry_json}" + raw[insert_pos:]
    json.loads(updated)
    _atomic_write_text(target, updated, mode=existing_mode)
    return {
        "installed": True,
        "path": str(target),
        "created_file": False,
        "added_hooks": False,
        "added_event": False,
    }


def _reparse_ups(text: str) -> tuple[list[dict[str, Any]], int]:
    root_entries, _ = _parse_object_spans(text, 0)
    h_e = next(e for e in root_entries if e["key"] == "hooks")
    h_c, _ = _parse_object_spans(text, h_e["val_start"])
    u_e = next(e for e in h_c if e["key"] == "UserPromptSubmit")
    return _parse_array_spans(text, u_e["val_start"])


def uninstall_recall_hook(
    receipt: dict[str, Any] | None = None,
    *,
    settings_path: Path | None = None,
) -> dict[str, Any]:
    target = settings_path or (Path(receipt["path"]) if receipt and receipt.get("path") else claude_settings_path())
    if not target.exists():
        return {"ok": True, "removed": False, "path": str(target), "reason": "not-found"}

    try:
        with target.open("r", encoding="utf-8", newline="") as handle:
            raw = handle.read()
        existing_mode = target.stat().st_mode & 0o777
    except (OSError, UnicodeDecodeError) as err:
        return {"ok": False, "removed": False, "path": str(target), "reason": "read-error", "error": str(err)}

    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError) as err:
        return {"ok": False, "removed": False, "path": str(target), "reason": "invalid-json", "error": str(err)}
    if not isinstance(parsed, dict):
        return {"ok": False, "removed": False, "path": str(target), "reason": "not-object", "error": "settings file is not a JSON object"}

    try:
        root_entries, root_close = _parse_object_spans(raw, 0)
    except (ValueError, RecursionError) as err:
        return {"ok": False, "removed": False, "path": str(target), "reason": "invalid-json", "error": str(err)}

    hooks_idx = next((i for i, e in enumerate(root_entries) if e["key"] == "hooks"), None)
    if hooks_idx is None:
        return {"ok": True, "removed": False, "path": str(target), "reason": "no-hooks"}
    if not isinstance(root_entries[hooks_idx]["value"], dict):
        return {"ok": False, "removed": False, "path": str(target), "reason": "invalid-hooks", "error": "'hooks' is not a JSON object"}

    hooks_entry = root_entries[hooks_idx]
    hooks_children, hooks_close = _parse_object_spans(raw, hooks_entry["val_start"])
    ups_idx = next((i for i, e in enumerate(hooks_children) if e["key"] == "UserPromptSubmit"), None)
    if ups_idx is None:
        return {"ok": True, "removed": False, "path": str(target), "reason": "no-event"}
    if not isinstance(hooks_children[ups_idx]["value"], list):
        return {"ok": False, "removed": False, "path": str(target), "reason": "invalid-event", "error": "'hooks.UserPromptSubmit' is not a JSON list"}

    ups_entry = hooks_children[ups_idx]
    ups_items, ups_close = _parse_array_spans(raw, ups_entry["val_start"])

    # Classify each UserPromptSubmit item: remove whole item, or surgically prune inner hooks list
    full_remove_indices: list[int] = []
    partial_indices: list[int] = []
    for i, item in enumerate(ups_items):
        val = item["value"]
        if not isinstance(val, dict):
            continue
        inner = val.get("hooks")
        if isinstance(inner, list):
            ours = [j for j, h in enumerate(inner) if _is_beehaus_recall_command(h)]
            if not ours:
                continue
            if len(ours) == len(inner):
                full_remove_indices.append(i)
            else:
                partial_indices.append(i)
        elif _is_beehaus_recall_command(val):
            full_remove_indices.append(i)

    if not full_remove_indices and not partial_indices:
        return {"ok": True, "removed": False, "path": str(target), "reason": "entry-absent"}

    only_ours_in_ups = not partial_indices and len(full_remove_indices) == len(ups_items)
    added_event = bool(receipt and receipt.get("added_event"))
    added_hooks = bool(receipt and receipt.get("added_hooks"))
    created_file = bool(receipt and receipt.get("created_file"))

    if created_file and not target.is_symlink() and len(root_entries) == 1 and len(hooks_children) == 1 and only_ours_in_ups:
        try:
            target.unlink()
        except OSError as err:
            return {"ok": False, "removed": False, "path": str(target), "reason": "unlink-error", "error": str(err)}
        return {"ok": True, "removed": True, "path": str(target), "deleted_file": True}

    if only_ours_in_ups and added_hooks and len(hooks_children) == 1:
        obj_items = [{"start": e["key_start"], "end": e["val_end"]} for e in root_entries]
        updated = _remove_span_from_list(raw, obj_items, hooks_idx, root_close)
    elif only_ours_in_ups and added_event:
        obj_items = [{"start": e["key_start"], "end": e["val_end"]} for e in hooks_children]
        updated = _remove_span_from_list(raw, obj_items, ups_idx, hooks_close)
    else:
        updated = raw
        all_touched = sorted(set(full_remove_indices) | set(partial_indices), reverse=True)
        for pos_in_list, idx in enumerate(all_touched):
            if pos_in_list > 0:
                ups_items, ups_close = _reparse_ups(updated)
            if idx in full_remove_indices:
                updated = _remove_span_from_list(updated, ups_items, idx, ups_close)
            else:
                # Surgically remove ONLY our command(s) inside item["hooks"], leaving user hooks untouched
                item_obj = ups_items[idx]
                item_fields, _ = _parse_object_spans(updated, item_obj["start"])
                inner_hooks_field = next(f for f in item_fields if f["key"] == "hooks")
                inner_items, inner_close = _parse_array_spans(updated, inner_hooks_field["val_start"])
                our_inner = [j for j, h in enumerate(inner_items) if _is_beehaus_recall_command(h["value"])]
                for inner_pos, j in enumerate(reversed(our_inner)):
                    if inner_pos > 0:
                        ups_items, _ = _reparse_ups(updated)
                        item_fields, _ = _parse_object_spans(updated, ups_items[idx]["start"])
                        inner_hooks_field = next(f for f in item_fields if f["key"] == "hooks")
                        inner_items, inner_close = _parse_array_spans(updated, inner_hooks_field["val_start"])
                    updated = _remove_span_from_list(updated, inner_items, j, inner_close)

    try:
        json.loads(updated)
        _atomic_write_text(target, updated, mode=existing_mode)
    except (OSError, ValueError) as err:
        return {"ok": False, "removed": False, "path": str(target), "reason": "write-error", "error": str(err)}
    return {"ok": True, "removed": True, "path": str(target), "deleted_file": False}
