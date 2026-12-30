"""Read and change how long Claude Code and Gemini CLI keep their chats."""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Callable, NamedTuple, Sequence

from .config import home_dir
from .register import (
    ConcurrentChangeError,
    _UTF8_BOM,
    _atomic_write_bytes,
    _detect_eol,
    _is_path_writable,
    _parse_object_spans,
    _resolve_write_target,
    claude_config_dir,
)

RETENTION_AGENTS: tuple[str, ...] = ("claude", "gemini-cli")
AGENT_NAMES = {"claude": "Claude Code", "gemini-cli": "Gemini CLI"}
SETTING_NAMES = {"claude": "cleanupPeriodDays", "gemini-cli": "general.sessionRetention.maxAge"}
_KEYS = {"claude": ("cleanupPeriodDays",), "gemini-cli": ("general", "sessionRetention", "maxAge")}
DEFAULT_DAYS, YEAR_DAYS, DEFAULT_MONTHS = 30, 365, 12
MIN_MONTHS, MAX_MONTHS, MAX_MONTH_ATTEMPTS = 1, 120, 3

_GEMINI_AGE_RE = re.compile(r"^(\d+)([dhwm])$")
_GEMINI_UNITS = {"h": 1.0 / 24.0, "d": 1.0, "w": 7.0, "m": 30.0}
_JSONC_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/')


class NotChanged(Exception):
    """Raised when a settings file is left untouched; the message is one finished sentence."""


class RetentionState(NamedTuple):
    agent: str
    path: Path
    days: float | None  # None when ok=True means never deletes (enabled: false)
    ok: bool = True
    keeps_year: bool = False


def months_to_days(months: int) -> int:
    return round(months * 365 / 12)


def parse_months(raw: str) -> int | None:
    text = raw.strip()
    if text and text.isascii() and text.isdigit() and MIN_MONTHS <= int(text) <= MAX_MONTHS:
        return int(text)
    return None


KEEP_UNCHANGED = "no"


def keep_months_arg(raw: str) -> int | str:
    text = raw.strip()
    if text == "MONTHS":
        raise argparse.ArgumentTypeError(
            f"replace MONTHS with a whole number from {MIN_MONTHS} to {MAX_MONTHS}, or '{KEEP_UNCHANGED}'. Nothing was changed."
        )
    if text.lower() == KEEP_UNCHANGED:
        return KEEP_UNCHANGED
    months = parse_months(raw)
    if months is None:
        raise argparse.ArgumentTypeError(
            f"must be a whole number from {MIN_MONTHS} to {MAX_MONTHS}, or '{KEEP_UNCHANGED}'"
        )
    return months


def _plural(count: int, unit: str) -> str:
    return f"1 {unit}" if count == 1 else f"{count} {unit}s"


def days_label(days: float) -> str:
    return _plural(max(1, round(days * 24)), "hour") if days < 1.0 else _plural(round(days), "day")


def settings_path_for(agent: str, *, home: Path | None = None) -> Path:
    if agent == "claude":
        return claude_config_dir(home) / "settings.json"
    if agent == "gemini-cli":
        env_dir = os.environ.get("GEMINI_CLI_HOME", "").strip() if home is None else ""
        base = Path(os.path.expanduser(env_dir)) if env_dir else (home or home_dir())
        return base / ".gemini" / "settings.json"
    raise ValueError(f"unsupported agent for retention: {agent}")


def _nested_member(keys: Sequence[str], value: Any) -> str:
    rendered = json.dumps(value)
    for key in reversed(keys[1:]):
        rendered = f"{{{json.dumps(key)}: {rendered}}}"
    return f"{json.dumps(keys[0])}: {rendered}"


def setting_line_for(agent: str, days: int) -> str:
    return _nested_member(_KEYS[agent], days if agent == "claude" else f"{days}d")


def _strip_comments(text: str) -> str:
    return _JSONC_RE.sub(
        lambda m: m.group(0) if m.group(0).startswith('"') else re.sub(r"[^\r\n]", " ", m.group(0)),
        text,
    )


def _decode_json(raw: bytes, *, allow_comments: bool) -> tuple[bool, str, str, Any]:
    has_bom = raw.startswith(_UTF8_BOM)
    body = (raw[len(_UTF8_BOM) :] if has_bom else raw).decode("utf-8")
    clean = _strip_comments(body) if allow_comments else body
    return has_bom, body, clean, json.loads(clean)


def _parse_gemini_age(value: Any) -> tuple[float | None, bool]:
    match = _GEMINI_AGE_RE.match(value) if isinstance(value, str) else None
    if not match or int(match.group(1)) <= 0:
        return None, False
    amount, unit = int(match.group(1)), match.group(2)
    days = amount * _GEMINI_UNITS[unit]
    return days, (amount >= DEFAULT_MONTHS if unit == "m" else days >= YEAR_DAYS)


def _read_file(target: Path, shown: str) -> tuple[os.stat_result | None, bytes | None]:
    if not target.exists() and not target.is_symlink():
        return None, None
    if target.is_dir():
        raise NotChanged(f"Could not write {shown} because it is a folder; add this line to your agent settings:")
    real = _resolve_write_target(target)
    if not real.exists():
        return None, None
    try:
        with real.open("rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise NotChanged(f"Could not write {shown}; add this line to it:")
            return st, handle.read()
    except OSError as err:
        raise NotChanged(f"Could not write {shown}; add this line to it:") from err


def inspect_retention(agent: str, *, settings_path: Path | None = None, home: Path | None = None) -> RetentionState:
    target = settings_path or settings_path_for(agent, home=home)
    try:
        _st, raw = _read_file(target, str(target))
        if raw is None:
            return RetentionState(agent, target, float(DEFAULT_DAYS))
        _bom, _body, _clean, node = _decode_json(raw, allow_comments=(agent == "gemini-cli"))
    except (NotChanged, UnicodeDecodeError, ValueError, RecursionError):
        return RetentionState(agent, target, None, ok=False)
    if not isinstance(node, dict):
        return RetentionState(agent, target, None, ok=False)

    for key in _KEYS[agent][:-1]:
        if node.get(key) is None:
            return RetentionState(agent, target, float(DEFAULT_DAYS))
        node = node[key]
        if not isinstance(node, dict):
            return RetentionState(agent, target, None, ok=False)
    if agent == "gemini-cli" and node.get("enabled") is False:
        return RetentionState(agent, target, None, keeps_year=True)
    leaf = _KEYS[agent][-1]
    if leaf not in node:
        return RetentionState(agent, target, float(DEFAULT_DAYS))
    val = node[leaf]
    if agent == "claude":
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            return RetentionState(agent, target, None, ok=False)
        return RetentionState(agent, target, float(val), keeps_year=(val >= YEAR_DAYS))
    days, keeps_year = _parse_gemini_age(val)
    return RetentionState(agent, target, days, ok=(days is not None), keeps_year=keeps_year)


def _find_unique(entries: list[dict[str, Any]], key: str, shown: str) -> dict[str, Any] | None:
    matches = [entry for entry in entries if entry["key"] == key]
    if len(matches) > 1:
        raise NotChanged(f"Left {shown} untouched because the setting appears more than once there; add this line to it:")
    return matches[0] if matches else None


def _insert_first(body: str, obj_open: int, entries: list[dict[str, Any]], obj_close: int, member: str, eol: str) -> str:
    if not entries:
        if "\n" not in body[obj_open:obj_close]:
            return body[: obj_open + 1] + member + body[obj_open + 1 :]
        line_start = body.rfind("\n", 0, obj_close) + 1
        unit = "\t" if "\t" in body else "  "
        return body[: obj_open + 1] + f"{eol}{body[line_start:obj_close]}{unit}{member}" + body[obj_open + 1 :]
    first_start = entries[0]["key_start"]
    if "\n" in body[obj_open:first_start]:
        line_start = body.rfind("\n", obj_open, first_start) + 1
        if not body[line_start:first_start].strip():
            return body[: obj_open + 1] + f"{eol}{body[line_start:first_start]}{member}," + body[obj_open + 1 :]
    return body[: obj_open + 1] + f"{member}, " + body[obj_open + 1 :]


def _edit_body(agent: str, body: str, clean: str, value: Any, eol: str, shown: str) -> tuple[str | None, bool]:
    keys = _KEYS[agent]
    obj_open = clean.index("{")
    for idx, key in enumerate(keys):
        entries, obj_close = _parse_object_spans(clean, obj_open)
        if idx == len(keys) - 1 and agent == "gemini-cli":
            en = _find_unique(entries, "enabled", shown)
            if en is not None and en["value"] is False:
                return None, False
        entry = _find_unique(entries, key, shown)
        if entry is None:
            return _insert_first(body, obj_open, entries, obj_close, _nested_member(keys[idx:], value), eol), True
        if idx < len(keys) - 1:
            if not isinstance(entry["value"], dict):
                raise ValueError("parent is not a JSON object")
            obj_open = entry["val_start"]
            continue
        if type(entry["value"]) is type(value) and entry["value"] == value:
            return body, False
        return body[: entry["val_start"]] + json.dumps(value) + body[entry["val_end"] :], True
    return None, False


def _write_checked(target: Path, content: bytes, shown: str, **kwargs: Any) -> None:
    try:
        _atomic_write_bytes(target, content, prefix=".settings.", **kwargs)
    except ConcurrentChangeError as err:
        raise NotChanged(f"Left {shown} untouched because it changed while Beehaus was reading it; add this line to it:") from err
    except OSError as err:
        raise NotChanged(f"Could not write {shown}; add this line to it:") from err


def set_retention(
    agent: str,
    months: int,
    *,
    settings_path: Path | None = None,
    home: Path | None = None,
    short_path: Callable[[str | Path], str] = str,
) -> bool:
    """Let the agent keep its chats for so many months. Every other byte of its settings stays.

    Return True if the file was written.
    """
    if not isinstance(months, int) or isinstance(months, bool) or not (MIN_MONTHS <= months <= MAX_MONTHS):
        raise ValueError(f"months must be a whole number from {MIN_MONTHS} to {MAX_MONTHS}")
    days = months_to_days(months)
    target = settings_path or settings_path_for(agent, home=home)
    shown = short_path(target)
    value: Any = days if agent == "claude" else f"{days}d"

    st, raw = _read_file(target, shown)
    if raw is None:
        payload: dict[str, Any] = (
            {"cleanupPeriodDays": days} if agent == "claude" else {"general": {"sessionRetention": {"maxAge": value}}}
        )
        _write_checked(target, (json.dumps(payload, indent=2) + "\n").encode("utf-8"), shown, mode=0o600, must_not_exist=True)
        return True

    assert st is not None
    allow_comments = agent == "gemini-cli"
    bad_json = f"Left {shown} untouched because it is not valid JSON; add this line to it:"
    try:
        has_bom, body, clean, parsed = _decode_json(raw, allow_comments=allow_comments)
        if not isinstance(parsed, dict):
            raise ValueError("top level is not a JSON object")
        updated_body, changed = _edit_body(agent, body, clean, value, _detect_eol(raw).decode("ascii"), shown)
        if updated_body is None or not changed:
            return False
        after_parsed = json.loads(_strip_comments(updated_body) if allow_comments else updated_body)
    except (UnicodeDecodeError, ValueError, RecursionError) as err:
        raise NotChanged(bad_json) from err

    expected = copy.deepcopy(parsed)
    cur = expected
    for key in _KEYS[agent][:-1]:
        cur = cur.setdefault(key, {})
    cur[_KEYS[agent][-1]] = value
    if after_parsed != expected:
        raise NotChanged(bad_json)

    if not _is_path_writable(_resolve_write_target(target), st):
        raise NotChanged(f"Could not write {shown}; add this line to it:")
    updated_bytes = (_UTF8_BOM if has_bom else b"") + updated_body.encode("utf-8")
    _write_checked(target, updated_bytes, shown, mode=st.st_mode & 0o777, expected_stat=st, expected_bytes=raw)
    return True


def deletion_clause(states: Sequence[RetentionState], *, possessive: bool = False) -> str:
    """Say which agents delete chats after how many days."""
    noun = "your chats" if possessive else "chats"
    # The desktop app keeps its chats, so this is only true for Claude Code in the terminal.
    names = {**AGENT_NAMES, "claude": "Claude Code in the terminal"}
    shown = [(names[s.agent], days_label(DEFAULT_DAYS if s.days is None else s.days)) for s in states]
    if len(shown) == 1:
        return f"{shown[0][0]} deletes {noun} after {shown[0][1]}"
    if len({span for _, span in shown}) == 1:
        return f"{' and '.join(name for name, _ in shown)} delete {noun} after {shown[0][1]}"
    tail = ", ".join(f"{name} after {span}" for name, span in shown[1:])
    return f"{shown[0][0]} deletes {noun} after {shown[0][1]}, {tail}"


def _chosen_agents(sources: Sequence[dict[str, Any]]) -> list[str]:
    kinds = {str(src.get("kind", "")) for src in sources if isinstance(src, dict)}
    return [agent for agent in RETENTION_AGENTS if agent in kinds]


def retention_warnings(registry: dict[str, Any], *, home: Path | None = None) -> list[str]:
    asked = set(registry.get("retention_asked") or ())
    warnings: list[str] = []
    for agent in _chosen_agents(registry.get("sources", [])):
        if agent in asked:
            continue
        state = inspect_retention(agent, home=home)
        if state.ok and not state.keeps_year and state.days is not None:
            warnings.append(f"{deletion_clause([state])}. To keep them longer: beehaus setup")
    return warnings


def _prompt_months() -> int | None:
    for attempt in range(MAX_MONTH_ATTEMPTS):
        try:
            raw = input(f"For how many months? [{DEFAULT_MONTHS}] ").strip()
        except EOFError:
            print()
            return None
        if not raw:
            return DEFAULT_MONTHS
        months = parse_months(raw)
        if months is not None:
            return months
        if attempt + 1 < MAX_MONTH_ATTEMPTS:
            print(f"Please enter a whole number from {MIN_MONTHS} to {MAX_MONTHS}.")
    print("Nothing was changed.")
    return None


def _apply_targets(
    targets: Sequence[RetentionState], months: int, *, interactive: bool, receipts: dict[str, int],
    short_path: Callable[[str | Path], str], prompt_yes_no: Callable[..., bool],
) -> None:
    days = months_to_days(months)
    for state in targets:
        if state.ok and state.days is None:
            continue
        if interactive and state.days is not None and days < state.days:
            q = f"{AGENT_NAMES[state.agent]} will then delete chats that are older than {_plural(months, 'month')}. Go on?"
            if not prompt_yes_no(q, default=False):
                continue
        try:
            changed = set_retention(state.agent, months, short_path=short_path)
        except NotChanged as err:
            print(err)
            print(f"  {setting_line_for(state.agent, days)}")
        else:
            if changed:
                receipts[state.agent] = months
                print(f"This goes into {short_path(state.path)}: {setting_line_for(state.agent, days)}")


def configure_setup_retention(
    selected_sources: Sequence[dict[str, Any]], *, interactive: bool, keep_months: int | str | None, cfg: dict[str, Any],
    registered: dict[str, Any], short_path: Callable[[str | Path], str], prompt_yes_no: Callable[..., bool],
) -> None:
    """Ask how long the agents keep their chats, or take --keep-months, and remember who was asked."""
    agents = _chosen_agents(selected_sources)
    if not agents:
        return
    raw_ret = registered.get("retention")
    receipts = dict(raw_ret) if isinstance(raw_ret, dict) else {}
    asked = list(cfg.get("retention_asked") or ())
    states = [inspect_retention(agent) for agent in agents]

    if keep_months == KEEP_UNCHANGED:
        need = [s for s in states if not s.keeps_year]
        asked.extend(s.agent for s in need if s.agent not in asked)
    elif keep_months is not None:
        assert isinstance(keep_months, int)
        targets = [s for s in states if not (s.ok and s.days is None)]
        _apply_targets(
            targets,
            keep_months,
            interactive=interactive,
            receipts=receipts,
            short_path=short_path,
            prompt_yes_no=prompt_yes_no,
        )
        asked.extend(s.agent for s in targets if s.agent not in asked)
    else:
        need = [s for s in states if not s.keeps_year]
        if not need:
            return
        if not interactive:
            known = [s for s in need if s.ok and s.days is not None]
            if known:
                print(f"{deletion_clause(known)}; run 'beehaus setup --keep-months {DEFAULT_MONTHS}' to keep them longer.")
            return
        print(f"{deletion_clause(need, possessive=True)}. Then nobody finds them any more.")
        try:
            want = prompt_yes_no(f"Shall {'it' if len(need) == 1 else 'they'} keep them longer?", default=True, raise_eof=True)
        except EOFError:
            return
        months = _prompt_months() if want else None
        if not want or months is not None:
            asked.extend(s.agent for s in need if s.agent not in asked)
        if months is not None:
            _apply_targets(
                need,
                months,
                interactive=True,
                receipts=receipts,
                short_path=short_path,
                prompt_yes_no=prompt_yes_no,
            )

    if receipts:
        registered["retention"] = receipts
    if asked:
        cfg["retention_asked"] = asked


def note_uninstall_retention(registered: dict[str, Any], *, short_path: Callable[[str | Path], str]) -> None:
    """Say where to change the number of days that Beehaus set, if it is still there. No file changes."""
    raw_ret = registered.get("retention")
    if not isinstance(raw_ret, dict):
        return
    for agent in RETENTION_AGENTS:
        months = raw_ret.get(agent)
        if not isinstance(months, int) or isinstance(months, bool):
            continue
        if inspect_retention(agent).days == months_to_days(months):
            print(
                f"{AGENT_NAMES[agent]} still keeps your chats for {_plural(months, 'month')}. "
                f"You can change {SETTING_NAMES[agent]} in {short_path(settings_path_for(agent))}."
            )
