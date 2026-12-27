"""Forward-only scanner for named secrets, CLI password flags, SQL, tables, YAML, and XML."""

from __future__ import annotations

import re
from typing import NamedTuple

from .judge import (
    classify_name,
    classify_secret_call,
    decode_base64_ascii,
    has_inner_symbol,
    has_mixed_letters_in_word,
    is_code_value,
    is_command_substitution,
    is_digit_password,
    is_placeholder,
    is_plain_identifier,
    is_plain_relative_path,
    is_safe_code_var_value,
    is_safe_value,
    is_shell_backtick_command,
    looks_like_random_word,
    repeats_own_name,
    skip_ws,
    split_eol,
)
from .readers import (
    clean_table_label,
    find_brace_end,
    read_auth_tuple,
    read_code_expr,
    read_next_line_secret,
    read_pgpass,
    read_quoted,
    read_table_cells,
    read_value,
    read_xml_secret,
    read_yaml_anchor_or_tag,
    read_yaml_multiline,
    skip_key_wrap,
)
from .words import (
    UI_MESSAGE_WORDS,
    NETRC_SKIP_WORDS,
    NON_SECRET_WORDS,
    PROSE_SUFFIXES,
    TABLE_HEADER_WORDS,
    TOO_COMPLEX_MARKER,
    WS_CHARS,
    CommandFlag,
    LineBudget,
    active_command_flags,
    active_secret_names,
    fail_line_if_over,
    secret_names_signature,
)

_MD_SEP_RE = re.compile(r"^:?-{2,}:?$")
_HAS_NAME_SEP_RE = re.compile(r"[=: \t<,>\u2192(]")
_CSV_SKIP_RE = re.compile(r"[=:();{}\[\]]")
_CSV_HDR_RE = re.compile(r"^[^\W\d_][\w '-]{0,39}$")
_YAML_BLK_RE = re.compile(r"^[|>][+-]?\d*[+-]?(?:[ \t]+#[^\r\n]*)?[ \t]*$")
_PROSE_IS_RE = re.compile(
    r"(?i)(?:for[ \t]+(?:[^\s:=,;.!?]{1,40}[ \t]+){1,5})?(?:is|was):?[ \t]+"
)
_PROSE_TO_RE = re.compile(
    r"(?i)(?:for[ \t]+(?:[^\s:=,;.!?]{1,40}[ \t]+){1,5})?to:?[ \t]+"
)
_CHANGE_VERB_RE = re.compile(
    r"(?i)\b(?:change[ds]?|changing|set(?:s|ting)?|update[ds]?|updating|"
    r"reset(?:s|ting)?|rotate[ds]?|rotating|switch(?:ed|es|ing)?|alter(?:ed|s|ing)?)\b"
)
_TYPE_ONE = (
    r"[A-Za-z_][A-Za-z0-9_.]{0,60}"
    r"(?:\[[^\[\]]{0,80}(?:\[[^\[\]]{0,60}\][^\[\]]{0,60})?\]|<[^<>]{0,80}>)?\??"
)
_TYPE_ANNO_RE = re.compile(
    rf"({_TYPE_ONE})(?:[ \t]*\|[ \t]*{_TYPE_ONE}){{0,6}}[ \t]*(?==(?!=))"
)
_TYPE_UNION_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_.\[\]<>?]{0,40})(?:[ \t]*\|[ \t]*([A-Za-z_][A-Za-z0-9_.\[\]<>?]{0,40}))+"
)
_SETX_FL_RE = re.compile(r"(?:[ \t]+/[A-Za-z](?=[ \t]|$))*")
_SET_FL_RE = re.compile(r"(?:[ \t]+-[A-Za-z][^ \t]*)+")
_LOGIN_ARG_RE = re.compile(r"[ \t]+([^ \t]+)")
_FALLBACK_RE = re.compile(
    r"[\])]?[ \t]*(?:(?:\|\||\?\?)[ \t]*(?=[\"'`])|or[ \t]+(?=[\"']))"
)
_CHAIN_NEXT_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)[ \t]*=(?![=>])"
)
_TYPE_HEAD_RE = re.compile(r"[A-Za-z0-9_.]+")
_TUPLE_LHS_MAX = 200
_TUPLE_LHS_RE = re.compile(
    r"[ \t]*(?:[-*>#|]|//)?[ \t]*[\(\[]?(?:[A-Za-z_][A-Za-z0-9_.]*[ \t]*,[ \t]*)+"
)
_MULTI_RHS_RE = re.compile(
    r"[\(\[]?[ \t]*[A-Za-z_][A-Za-z0-9_.]*"
    r"(?:[ \t]*,[ \t]*[A-Za-z_][A-Za-z0-9_.]*)*[ \t]*[\)\]]?(?:[ \t;]|$|#)"
)

_SSHPASS_TARGETS = frozenset({"ssh", "scp", "rsync", "sftp"})
_NETRC_LEAD_WORDS = frozenset(
    {"machine", "login", "account", "default", "password", "passwd"}
)
_BASE_KWORDS = frozenset(
    {
        "ssh",
        "scp",
        "rsync",
        "sftp",
        "setenv",
        "setx",
        "set",
        "env",
        "arg",
        "machine",
        "login",
        "default",
        "auths",
    }
)
_BASE_BWORDS = frozenset({"auth", "key", "name", "value"})

_STRUCTURAL_STEMS: dict[str, tuple[str, ...]] = {
    "a": (r"rn:[A-Za-z0-9:/*._-]{6,256}", r"uths?\b", r"rg\b"),
    "d": (r"efault\b",),
    "e": (r"nv\b",),
    "i": (r"dentified[ \t]+by\b",),
    "l": (r"ogin\b",),
    "m": (r"achine\b",),
    "k": (r"ey\b",),
    "n": (r"ame\b",),
    "r": (r"sync\b",),
    "s": (r"sh\b", r"cp\b", r"ftp\b", r"etenv\b", r"etx\b", r"et\b"),
    "v": (r"alue\b",),
    "_": (r"auth",),
}


class _ScannerTables(NamedTuple):
    """Compiled scanner trigger regexes and lookup maps derived from the tables."""

    cmd_by_head: dict[str, tuple[CommandFlag, ...]]
    scan_kwords: frozenset[str]
    scan_bwords: frozenset[str]
    scan_re: re.Pattern[str]
    scan_xml_re: re.Pattern[str]
    low_re: re.Pattern[str]
    low_flag_re: re.Pattern[str]
    low_xml_re: re.Pattern[str]
    low_xml_flag_re: re.Pattern[str]


def _escape_ci(text: str) -> str:
    """Escape text for an (?ai) regex while keeping non-ASCII case folding intact."""
    parts: list[str] = []
    for ch in text:
        if not ch.isascii() and ch.lower() != ch.upper():
            parts.append("[" + re.escape(ch.lower()) + re.escape(ch.upper()) + "]")
        else:
            parts.append(re.escape(ch))
    return "".join(parts)


def _phrase_pattern(phrase: str, *, allow_glued: bool) -> str:
    """Turn a multi-word secret phrase into a flexible separator regex pattern."""
    sep = r"[ _-]?" if allow_glued else r"[ _-]+"
    chunks: list[str] = []
    for token in phrase.lower().split():
        if "'" in token:
            sub = [_escape_ci(part) for part in token.split("'") if part]
            chunks.append(r"[' _-]+".join(sub))
        else:
            chunks.append(_escape_ci(token))
    return sep.join(chunks)


def _add_group_pat(groups: dict[str, list[str]], pat: str, first: str) -> None:
    """Append a tail pattern under its lowercase first character without duplicates."""
    tail = pat[len(_escape_ci(first)) :]
    bucket = groups.setdefault(first, [])
    if tail not in bucket:
        bucket.append(tail)


def _collect_secret_stems(
    names: dict[str, frozenset[str] | tuple[str, ...]],
) -> tuple[dict[str, list[str]], frozenset[str]]:
    """Derive first-char stem groups and boundary words directly from SECRET_NAMES."""
    groups: dict[str, list[str]] = {k: list(v) for k, v in _STRUCTURAL_STEMS.items()}
    bwords = set(_BASE_BWORDS)
    glued_key_words: set[str] = set()
    for phrase in sorted(names["phrase_pairs"], key=len, reverse=True):
        clean = phrase.strip().lower()
        if clean:
            _add_group_pat(groups, _phrase_pattern(clean, allow_glued=True), clean[0])
    for phrase in sorted(names["multi_pw"], key=len, reverse=True):
        clean = phrase.strip().lower()
        if clean:
            _add_group_pat(groups, _phrase_pattern(clean, allow_glued=False), clean[0])
    for pref in sorted(names["key_prefixes"], key=len, reverse=True):
        low = pref.strip().lower()
        if low:
            glued_key_words.add(low + "key")
            _add_group_pat(groups, _escape_ci(low) + r"[ _-]?key", low[0])
    for aname in sorted(names["aws_names"], key=len, reverse=True):
        low = aname.strip().lower()
        if low:
            pat = r"[ _-]+".join(_escape_ci(p) for p in low.split("_") if p)
            _add_group_pat(groups, pat, low[0])
    all_words = (
        set(names["password_words"])
        | set(names["phrase_words"])
        | set(names["single_words"])
        | set(names["glued_pw"])
        | set(names["glued_extra"])
    )
    unbounded: list[str] = []
    for word in sorted((w.strip().lower() for w in all_words if w.strip()), key=len):
        if len(word) <= 2 or word == "mdp":
            bwords.add(word)
            _add_group_pat(groups, _escape_ci(word) + r"\b", word[0])
        elif word not in glued_key_words and not any(word.startswith(p) for p in unbounded):
            unbounded.append(word)
            _add_group_pat(groups, _escape_ci(word), word[0])
    return groups, frozenset(bwords)


def _build_flag_alt(
    cmd_flags: tuple[CommandFlag, ...],
) -> tuple[dict[str, tuple[CommandFlag, ...]], str, str]:
    """Compile command head lookup and CLI flag regex alternations from COMMAND_FLAGS."""
    by_head: dict[str, list[CommandFlag]] = {}
    flag_modes: dict[str, str] = {}
    for rule in cmd_flags:
        head = rule.command.split()[0].lower()
        by_head.setdefault(head, []).append(rule)
        raw_flag = rule.flag[1:] if rule.flag.startswith("-") else rule.flag
        if rule.user_colon_pass or rule.glued:
            flag_modes[raw_flag] = "glued"
        else:
            flag_modes.setdefault(raw_flag, "spaced")
    flag_pats: list[str] = [r"-user(?:[ \t]*=[ \t]*|[ \t]+)"]
    flag_pats_low: list[str] = [r"-user(?:[ \t]*=[ \t]*|[ \t]+)"]
    for raw_flag, mode in sorted(flag_modes.items(), key=lambda kv: len(kv[0]), reverse=True):
        suffix = "" if mode == "glued" else r"(?=[ \t=])"
        flag_pats.append(re.escape(raw_flag) + suffix)
        low_pat = re.escape(raw_flag.lower()) + suffix
        if low_pat not in flag_pats_low:
            flag_pats_low.append(low_pat)
    flag_alt = r"(?<![A-Za-z0-9_-])-(?:" + "|".join(flag_pats) + ")"
    flag_alt_low = r"(?<![a-z0-9_-])-(?:" + "|".join(flag_pats_low) + ")"
    frozen_map = {k: tuple(v) for k, v in by_head.items()}
    return frozen_map, flag_alt, flag_alt_low


def _compile_scanner_tables(
    names: dict[str, frozenset[str] | tuple[str, ...]],
    cmd_flags: tuple[CommandFlag, ...],
) -> _ScannerTables:
    """Compile lookup maps and trigger regexes from SECRET_NAMES and COMMAND_FLAGS."""
    frozen_map, flag_alt, flag_alt_low = _build_flag_alt(cmd_flags)
    groups, scan_bwords = _collect_secret_stems(names)
    for head in sorted(frozen_map, key=len, reverse=True):
        tail = _escape_ci(head[1:]) + r"\b"
        bucket = groups.setdefault(head[0], [])
        if tail not in bucket:
            bucket.insert(0, tail)
    parts: list[str] = []
    low_parts: list[str] = []
    first_chars: list[str] = []
    low_first: list[str] = []
    for ch in sorted(groups):
        first_chars.append(_escape_ci(ch))
        tails = groups[ch]
        joined_t = tails[0] if len(tails) == 1 else "(?:" + "|".join(tails) + ")"
        parts.append(_escape_ci(ch) + joined_t)
        if ch.isascii():
            ascii_t = [t.replace("A-Za-z", "a-z") for t in tails if t.isascii()]
            if ascii_t:
                low_first.append(re.escape(ch))
                jt = ascii_t[0] if len(ascii_t) == 1 else "(?:" + "|".join(ascii_t) + ")"
                low_parts.append(re.escape(ch) + jt)
    first_cls = "".join(first_chars)
    low_cls = "".join(low_first)
    word_body = "|".join(parts)
    low_body = "|".join(low_parts)
    scan_kwords = _BASE_KWORDS | frozenset(frozen_map)
    scan_re = re.compile(rf"(?ai)(?=[{first_cls}\-])(?:{word_body}|{flag_alt})")
    scan_xml_re = re.compile(
        rf"(?ai)(?=[{first_cls}<\-])(?:<(?=[A-Za-z_])|{word_body}|{flag_alt})"
    )
    low_re = re.compile(rf"(?a)(?=[{low_cls}])(?:{low_body})")
    low_flag_re = re.compile(rf"(?a)(?=[{low_cls}\-])(?:{low_body}|{flag_alt_low})")
    low_xml_re = re.compile(rf"(?a)(?=[{low_cls}<])(?:<(?=[a-z_])|{low_body})")
    low_xml_flag_re = re.compile(
        rf"(?a)(?=[{low_cls}<\-])(?:<(?=[a-z_])|{low_body}|{flag_alt_low})"
    )
    return _ScannerTables(
        frozen_map,
        scan_kwords,
        scan_bwords,
        scan_re,
        scan_xml_re,
        low_re,
        low_flag_re,
        low_xml_re,
        low_xml_flag_re,
    )


_CACHED_KEY: tuple[tuple[tuple[str, int, int], ...], tuple[CommandFlag, ...]] | None = None
_CACHED_TABLES: _ScannerTables | None = None


def _get_scanner_tables() -> _ScannerTables:
    """Return compiled scanner tables, rebuilding whenever SECRET_NAMES or COMMAND_FLAGS change."""
    global _CACHED_KEY, _CACHED_TABLES
    names = active_secret_names()
    cmd_flags = active_command_flags()
    key = (secret_names_signature(names), cmd_flags)
    if _CACHED_TABLES is None or key != _CACHED_KEY:
        _CACHED_TABLES = _compile_scanner_tables(names, cmd_flags)
        _CACHED_KEY = key
    return _CACHED_TABLES


_get_scanner_tables()


def _is_flag_option(body: str, pos: int) -> bool:
    """Return True if body[pos:] starts with a CLI option like --flag or -x."""
    limit = len(body)
    if body.startswith("--", pos):
        return True
    if pos < limit and body[pos] == "-" and pos + 1 < limit and body[pos + 1].isalpha():
        return pos + 2 >= limit or body[pos + 2] in " \t"
    return False


def _followed_by_option(body: str, aft: int) -> bool:
    """Return True if aft is followed by a CLI option directly or after one short word."""
    pos = skip_ws(body, aft)
    limit = len(body)
    if pos >= limit:
        return False
    if _is_flag_option(body, pos):
        return True
    end = pos
    while end < limit and body[end].isalpha():
        end += 1
    if end > pos and end - pos <= 4 and body[pos:end].islower():
        nxt = skip_ws(body, end)
        if nxt < limit and _is_flag_option(body, nxt):
            return True
    return False


def _is_label_at(body: str, end: int) -> bool:
    """Return True if the word that ends here is a label, as in 'x | Env: prod'."""
    if body.startswith("=", end):
        return True
    return body.startswith(":", skip_ws(body, end))


def _match_spaced_type_union(body: str, v0: int) -> int | None:
    """Return end index if body[v0:] starts with a type union like 'MyType | null'."""
    match = _TYPE_UNION_RE.match(body, v0)
    if not match or _is_label_at(body, match.end()):
        return None
    parts = [part.strip() for part in match.group(0).split("|")]
    first = parts[0].lower().rstrip("?[]")
    if any(ch.isdigit() for ch in first) and first not in NON_SECRET_WORDS:
        return None
    if any(part.lower().rstrip("?[]") in NON_SECRET_WORDS for part in parts):
        return match.end()
    return None


def _find_eq_after_type(body: str, v0: int) -> int | None:
    """Return the index of '=' after a type, as in 'password: str | None = x', or None.

    A value before other fields is not a type: 'password: hunter2 user=ann'.
    """
    match = _TYPE_ANNO_RE.match(body, v0)
    if match is None:
        return None
    first = _TYPE_HEAD_RE.match(match.group(1)).group(0).lower()
    if any(ch.isdigit() for ch in first) and first not in NON_SECRET_WORDS:
        return None
    end = match.end()
    if " |" in match.group(0) and body[end - 1] not in " \t":
        return None
    return end


def _has_spaced_eq(body: str, i1: int, v0: int) -> bool:
    """Return True if the '=' between i1 and v0 has a space on both sides."""
    eq_pos = body.find("=", i1, v0)
    if eq_pos <= i1 or eq_pos + 1 >= len(body):
        return False
    return body[eq_pos - 1] in " \t" and body[eq_pos + 1] in " \t"


def _is_tuple_assignment(body: str, i0: int, i1: int, v0: int) -> bool:
    """Return True for 'a, b = x, y': names only on the left and no digit on the right."""
    if i0 > _TUPLE_LHS_MAX or not _has_spaced_eq(body, i1, v0):
        return False
    if _TUPLE_LHS_RE.fullmatch(body[:i0]) is None:
        return False
    rhs = _MULTI_RHS_RE.match(body, v0)
    return rhs is not None and not any(ch.isdigit() for ch in rhs.group(0))


def _is_pipe_sep(body: str) -> bool:
    """Return True if a line is a Markdown table separator row."""
    spans = read_table_cells(body, "|", 1)
    if not spans:
        return False
    has_non_empty = False
    for start, end in spans:
        cell = body[start:end].strip()
        if not cell:
            continue
        has_non_empty = True
        if not _MD_SEP_RE.fullmatch(cell):
            return False
    return has_non_empty


def _cell_wrapper(stripped: str) -> str:
    """Return the surrounding Markdown or quote wrapper of a table cell, or ''."""
    for delim in ("`", '"', "'", "**", "__"):
        width = len(delim)
        if len(stripped) >= 2 * width:
            if stripped.startswith(delim) and stripped.endswith(delim):
                if delim != "`" or stripped.count("`") == 2:
                    return delim
    return ""


def _redact_table_cells(
    body: str,
    spans: list[tuple[int, int]],
    col_map: dict[int, tuple[bool, bool, bool]],
    *,
    kv_col0: bool,
) -> tuple[str, list[tuple[int, int]]]:
    """Redact secret cells in a Markdown pipe or CSV row, returning (body, updated_spans)."""
    targets = dict(col_map)
    if kv_col0 and len(spans) >= 2 and 1 not in targets:
        lbl = clean_table_label(body[spans[0][0] : spans[0][1]])
        cl = classify_name(lbl)
        if cl[0]:
            targets[1] = (cl[1], cl[2], cl[3])
    reps: dict[int, str] = {}
    for ci, (is_pw, is_phr, is_aws) in targets.items():
        if ci >= len(spans):
            continue
        cell = body[spans[ci][0] : spans[ci][1]]
        stripped = cell.strip()
        if not stripped or _MD_SEP_RE.fullmatch(stripped):
            continue
        if stripped.lower() in TABLE_HEADER_WORDS:
            continue
        wrap = _cell_wrapper(stripped)
        inner = stripped[len(wrap) : -len(wrap)] if wrap else stripped
        val = inner.strip()
        min_len = 4 if is_pw else 8
        if not val or is_command_substitution(val) or len(val) < min_len:
            continue
        if val.lower() in TABLE_HEADER_WORDS:
            continue
        is_q = wrap in ("`", '"', "'")
        if is_safe_value(val, quoted=is_q, is_phrase=is_phr, code_q=(wrap == "`")):
            continue
        lbl_kind = "AWS" if is_aws else "SECRET"
        lead = cell[: len(cell) - len(cell.lstrip(WS_CHARS))]
        trail = cell[len(cell.rstrip(WS_CHARS)) :]
        reps[ci] = f"{lead}{wrap}[removed: {lbl_kind}]{wrap}{trail}"
    if not reps:
        return body, spans
    buf: list[str] = []
    new_spans: list[tuple[int, int]] = []
    cur = 0
    out_len = 0
    for ci, (start, end) in enumerate(spans):
        gap = body[cur:start]
        buf.append(gap)
        out_len += len(gap)
        piece = reps[ci] if ci in reps else body[start:end]
        buf.append(piece)
        new_spans.append((out_len, out_len + len(piece)))
        out_len += len(piece)
        cur = end
    buf.append(body[cur:])
    return "".join(buf), new_spans


def _secret_columns(
    body: str, spans: list[tuple[int, int]]
) -> dict[int, tuple[bool, bool, bool]]:
    """Map column indices of a table header row to secret classification flags."""
    cols: dict[int, tuple[bool, bool, bool]] = {}
    for ci, (start, end) in enumerate(spans):
        ok, is_pw, is_phr, is_aws = classify_name(clean_table_label(body[start:end]))
        if ok:
            cols[ci] = (is_pw, is_phr, is_aws)
    return cols


def _try_csv_header(
    lines: list[str], li: int, body: str
) -> tuple[int, dict[int, tuple[bool, bool, bool]]] | None:
    """Detect a CSV header row with secret columns, returning (col_count, col_map)."""
    if "," not in body or li + 1 >= len(lines):
        return None
    nxt_b = split_eol(lines[li + 1])[0]
    stripped = body.lstrip(" \t")
    if not stripped or not nxt_b.strip() or stripped[0] in "{[<#/":
        return None
    if any(ch in body for ch in "=:();{}[]"):
        return None
    csp = read_table_cells(body, ",", 1)
    if not csp or len(csp) > 64:
        return None
    nsp = read_table_cells(nxt_b, ",", 1)
    if not nsp or len(nsp) != len(csp):
        return None
    cols = [clean_table_label(body[start:end]) for start, end in csp]
    for col in cols:
        if not col or not _CSV_HDR_RE.fullmatch(col) or len(col.split()) > 3:
            return None
    sec_cols = _secret_columns(body, csp)
    if not sec_cols:
        return None
    return len(csp), sec_cols


def _scan_table_or_pgpass(
    lines: list[str],
    li: int,
    body: str,
    md_cols: dict[int, tuple[bool, bool, bool]] | None,
    csv_st: tuple[int, dict[int, tuple[bool, bool, bool]]] | None,
) -> tuple[
    str,
    list[tuple[int, int]] | None,
    dict[int, tuple[bool, bool, bool]] | None,
    tuple[int, dict[int, tuple[bool, bool, bool]]] | None,
]:
    """Apply table, CSV, and .pgpass rules without preventing general scanning."""
    if "|" in body:
        nxt_b = split_eol(lines[li + 1])[0] if li + 1 < len(lines) else ""
        if _is_pipe_sep(body):
            return body, None, md_cols, csv_st
        if nxt_b and _is_pipe_sep(nxt_b):
            spans = read_table_cells(body, "|", 1)
            if spans:
                cols = _secret_columns(body, spans)
                return body, spans, cols, None
        s_body = body.strip()
        is_framed = s_body.startswith("|") and s_body.endswith("|")
        if md_cols is not None or is_framed:
            min_hits = 1 if md_cols is not None else 2
            spans = read_table_cells(body, "|", min_hits)
            if spans:
                new_body, new_spans = _redact_table_cells(
                    body, spans, md_cols or {}, kv_col0=True
                )
                return new_body, new_spans, md_cols, None
    if csv_st is not None and body.strip():
        csp = read_table_cells(body, ",", 1)
        if csp and len(csp) == csv_st[0]:
            new_body, new_spans = _redact_table_cells(
                body, csp, csv_st[1], kv_col0=False
            )
            return new_body, new_spans, None, csv_st
    csv_header = _try_csv_header(lines, li, body)
    if csv_header is not None:
        return body, read_table_cells(body, ",", 1), None, csv_header
    if body.count(":") >= 4:
        pg = read_pgpass(body)
        if pg is not None:
            new_body = body[: pg[0]] + "[removed: PGPASS]" + body[pg[1] :]
            return new_body, None, None, None
    return body, None, None, None


def _has_change_verb_before(body: str, i0: int) -> bool:
    """Return True if a change/update verb precedes i0 in the same sentence."""
    window = body[max(0, i0 - 48) : i0]
    for sep in (".", "!", "?", ";"):
        cut = window.rfind(sep)
        if cut != -1:
            window = window[cut + 1 :]
    return _CHANGE_VERB_RE.search(window) is not None


def _is_set_var_position(body: str, i0: int, cmd_var_pos: int) -> bool:
    """Return True if i0 is the variable name immediately following set/setx/setenv."""
    if cmd_var_pos < 0 or cmd_var_pos >= len(body):
        return False
    if i0 == cmd_var_pos:
        return True
    return body[cmd_var_pos] in ('"', "'") and i0 == cmd_var_pos + 1


def _find_space_val_start(
    body: str,
    ident: str,
    i0: int,
    i1: int,
    sp: int,
    is_opt: bool,
    cmd_ctx: str | None,
    cmd_sol: bool,
    set_flags: bool,
    cmd_var_pos: int,
    cmd_title_set: bool,
    netrc_inl: bool,
) -> tuple[int | None, int, str]:
    """Locate a space-separated value after a secret name (SQL, prose, set, netrc)."""
    ch = body[sp]
    if ident.lower() == "password" and ch in ("'", '"', "\\"):
        if ch != "\\" or body[sp:].lstrip("\\").startswith(("'", '"')):
            return sp, sp, "sql_pw"
    if ch in "iIfFwW":
        pm = _PROSE_IS_RE.match(body, sp)
        if pm:
            return pm.end(), pm.end(), "prose"
    if ch in "tTfF" and _has_change_verb_before(body, i0):
        pt = _PROSE_TO_RE.match(body, sp)
        if pt:
            return pt.end(), pt.end(), "prose"
    if cmd_ctx in ("set", "setx", "setenv") and not is_opt:
        if _is_set_var_position(body, i0, cmd_var_pos):
            if cmd_ctx == "set" and (not cmd_sol or cmd_title_set) and not set_flags:
                return sp, sp, "set_i"
            return sp, sp, ""
    elif cmd_ctx in ("env_arg", "netrc") and not is_opt:
        if cmd_ctx == "netrc" and netrc_inl:
            return sp, sp, "netrc_i"
        return sp, sp, ""
    return None, i1, ""


def _find_val_start(
    body: str,
    ident: str,
    i0: int,
    i1: int,
    after_key: int,
    unclosed_em: str,
    sp: int,
    is_flag: bool,
    cmd_ctx: str | None,
    cmd_sol: bool,
    set_flags: bool,
    cmd_var_pos: int,
    cmd_title_set: bool,
    netrc_inl: bool,
) -> tuple[int | None, int, str]:
    """Locate the start index and delimiter kind of a secret value after a name."""
    ch = body[sp]
    is_opt = _is_flag_option(body, sp)
    if ch == "=":
        if body.startswith("==", sp):
            return None, sp + 2, ""
        if body.startswith("=>", sp):
            return sp + 2, sp + 2, "arrow"
        return sp + 1, sp + 1, "eq"
    if body.startswith("->", sp):
        return sp + 2, sp + 2, "arrow"
    if ch == "\u2192":
        return sp + 1, sp + 1, "arrow"
    if ch == ":":
        if body.startswith("::", sp):
            return None, sp + 2, ""
        if body.startswith(":=", sp):
            return sp + 2, sp + 2, ""
        v0 = sp + 1
        if unclosed_em and body.startswith(unclosed_em, v0):
            v0 += len(unclosed_em)
        eq_pos = None if unclosed_em else _find_eq_after_type(body, skip_ws(body, v0))
        if eq_pos is not None:
            return eq_pos + 1, eq_pos + 1, "eq"
        return v0, v0, "colon"
    if is_flag and sp > after_key and not is_opt:
        return sp, sp, ""
    if sp > after_key and after_key == i1 and "." not in ident:
        return _find_space_val_start(
            body, ident, i0, i1, sp, is_opt, cmd_ctx, cmd_sol,
            set_flags, cmd_var_pos, cmd_title_set, netrc_inl,
        )
    return None, i1, ""


def _is_call_kv_open(body: str, i0: int) -> bool:
    """Return True if a quoted key at i0 is a key argument inside a function call."""
    if i0 <= 0 or body[i0 - 1] not in ('"', "'"):
        return False
    open_q = i0 - 1
    while open_q > 0 and body[open_q - 1] == "\\":
        open_q -= 1
    idx = open_q - 1
    while idx >= 0 and body[idx] in " \t":
        idx -= 1
    if idx < 0 or body[idx] not in ("(", ","):
        return False
    if body[idx] == ",":
        prev = idx - 1
        while prev >= 0 and body[prev] in " \t":
            prev -= 1
        if prev < 0 or body[prev] in ('"', "'"):
            return False
    depth = 0
    scan = idx
    stop = max(-1, idx - 120)
    while scan > stop:
        ch = body[scan]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                if ch != "(" or scan == 0:
                    return False
                return body[scan - 1].isalnum() or body[scan - 1] == "_"
            depth -= 1
        scan -= 1
    return False


def _has_third_quoted_arg(body: str, aft: int) -> bool:
    """Return True if another quoted string follows aft after a comma (plain word list)."""
    pos = skip_ws(body, aft)
    if pos >= len(body) or body[pos] != ",":
        return False
    nxt = skip_ws(body, pos + 1)
    if nxt >= len(body):
        return False
    while nxt < len(body) and body[nxt] == "\\":
        nxt += 1
    return nxt < len(body) and body[nxt] in ('"', "'")


def _is_shell_export_or_env(body: str, i0: int, cmd_ctx: str | None) -> bool:
    """Return True if the assignment at i0 is preceded by export, env, ENV, or ARG."""
    if cmd_ctx == "env_arg":
        return True
    floor = max(0, i0 - 256)
    start = i0
    while start > floor and body[start - 1] not in ";|&({#":
        start -= 1
    prefix = body[start:i0].lstrip(" \t")
    if not prefix:
        return False
    end = 0
    limit = len(prefix)
    while end < limit and prefix[end] not in " \t":
        end += 1
    head = prefix[:end].lower()
    if head in ("export", "env"):
        return True
    if head != "sudo":
        return False
    rest = prefix[end:].lstrip(" \t")
    r_end = 0
    r_lim = len(rest)
    while r_end < r_lim and rest[r_end] not in " \t":
        r_end += 1
    return rest[:r_end].lower() in ("export", "env")


def _in_call_brackets(body: str, i0: int) -> bool:
    """Return True if the assignment at i0 is a keyword argument inside call brackets."""
    prev = i0 - 1
    while prev >= 0 and body[prev] in " \t":
        prev -= 1
    if prev < 0 or body[prev] not in ("(", ","):
        return False
    depth = 0
    scan = prev
    stop = max(-1, prev - 256)
    while scan > stop:
        ch = body[scan]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                if ch != "(" or scan == 0:
                    return False
                return body[scan - 1].isalnum() or body[scan - 1] in "_)]"
            depth -= 1
        scan -= 1
    return False


def _is_pair_separator(body: str, sp: int, after_key: int) -> bool:
    """Return True for ':' or for '=' before a quote, as in name="X" value="Y"."""
    if body.startswith(":", sp):
        return not body.startswith("::", sp)
    return sp == after_key and body.startswith(('="', "='"), sp)


def _is_escape_letter(body: str, pos: int) -> bool:
    """Return True for the letter of an escaped line end or tab, as in the text '\\nTOKEN'."""
    return pos >= 1 and body[pos] in "nrt" and body[pos - 1] == "\\"


def _is_secret_name(name: str) -> bool:
    """Return True if a name, with or without leading dashes, belongs to a secret."""
    return classify_name(name.lstrip("-"))[0]


def _drop_glued_prefix(body: str, i0: int, i1: int) -> int:
    """Return where a name starts without a glued escape letter or -D, as in '-Dapi_key'."""
    start = i0
    if _is_escape_letter(body, start) and start + 1 < i1:
        if body[start + 1] == "-" or not _is_secret_name(body[start:i1]):
            start += 1
    if body.startswith("-D", start) and not _is_secret_name(body[start:i1]):
        start += 2
    if start == i0 or not _is_secret_name(body[start:i1]):
        return i0
    return start


def _skip_index_bracket(body: str, i0: int, i1: int, after_key: int) -> int:
    """Skip the ']' of an index, as in config['password'] = x or env[DB_PASSWORD]=x."""
    if not body.startswith("]", after_key):
        return after_key
    open_pos = i0 - 1 - (after_key - i1)
    if open_pos >= 0 and body[open_pos] == "[":
        return after_key + 1
    return after_key


def _is_code_var_assign(
    body: str, i0: int, eq_pos: int, kind: str, is_flag: bool, cmd_ctx: str | None
) -> bool:
    """Return True if '=' assignment sits in code context allowing plain variable values."""
    if kind != "eq" or is_flag:
        return False
    limit = len(body)
    spaced_eq = (
        eq_pos > 0
        and body[eq_pos - 1] in " \t"
        and eq_pos + 1 < limit
        and body[eq_pos + 1] in " \t"
    )
    if not (spaced_eq or _in_call_brackets(body, i0)):
        return False
    return not _is_shell_export_or_env(body, i0, cmd_ctx)


class NameValueScanner:
    """Forward-only scanner holding cross-line and per-line state in named fields."""

    __slots__ = (
        "lines",
        "line_budgets",
        "failed",
        "tables",
        "line_index",
        "md_cols",
        "csv_state",
        "yaml_auths_ind",
        "pending_k8s",
        "json_auths_end",
        "cmd_continue",
        "netrc_multi",
        "allow_multiline",
        "line_budget",
        "body",
        "eol",
        "parts",
        "last",
        "pos",
        "checked_pos",
        "prev_end",
        "no_close",
        "cmd_ctx",
        "cmd_flag_rules",
        "cmd_sol",
        "set_flags",
        "cmd_var_pos",
        "cmd_title_set",
        "netrc_inl",
        "k8s_set",
        "seen_nw",
        "in_chained_assign",
        "yaml_done",
    )

    def __init__(
        self,
        lines: list[str],
        line_budgets: list[LineBudget],
        failed: list[bool],
    ) -> None:
        """Initialize scanner state for all lines and their per-line budgets."""
        self.lines = lines
        self.line_budgets = line_budgets
        self.failed = failed
        self.tables = _get_scanner_tables()
        self.line_index = 0
        self.md_cols: dict[int, tuple[bool, bool, bool]] | None = None
        self.csv_state: tuple[int, dict[int, tuple[bool, bool, bool]]] | None = None
        self.yaml_auths_ind: int | None = None
        self.pending_k8s: tuple[bool, bool, bool] | None = None
        self.json_auths_end: tuple[int, int] = (-1, -1)
        self.cmd_continue: tuple[CommandFlag, ...] = ()
        self.netrc_multi = False
        self.allow_multiline = True
        self.line_budget = line_budgets[0] if line_budgets else None
        self.body = ""
        self.eol = ""
        self.parts: list[str] = []
        self.last = 0
        self.pos = 0
        self.checked_pos = 0
        self.prev_end = 0
        self.no_close: dict[object, object] = {}
        self.cmd_ctx: str | None = None
        self.cmd_flag_rules: tuple[CommandFlag, ...] = ()
        self.cmd_sol = True
        self.set_flags = False
        self.cmd_var_pos = -1
        self.cmd_title_set = False
        self.netrc_inl = False
        self.k8s_set = False
        self.seen_nw = False
        self.in_chained_assign = False
        self.yaml_done: tuple[list[str], int] | None = None

    def _pick_scan_target(
        self, body: str, *, need_flag: bool
    ) -> tuple[re.Pattern[str], re.Pattern[str], str]:
        """Select (initial_re, flag_re, search_text) using fast ASCII case-sensitive regexes."""
        tables = self.tables
        has_xml = "</" in body
        if body.isascii():
            low_body = body.lower()
            flag_re = tables.low_xml_flag_re if has_xml else tables.low_flag_re
            if need_flag or "--user" in low_body:
                return flag_re, flag_re, low_body
            init_re = tables.low_xml_re if has_xml else tables.low_re
            return init_re, flag_re, low_body
        rx = tables.scan_xml_re if has_xml else tables.scan_re
        return rx, rx, body

    def scan(self) -> None:
        """Scan every line in place, failing closed on any per-line budget overrun."""
        lines = self.lines
        n_lines = len(lines)
        if not n_lines:
            return
        failed = self.failed
        line_budgets = self.line_budgets
        parent = line_budgets[0].parent
        sep_search = _HAS_NAME_SEP_RE.search
        csv_skip = _CSV_SKIP_RE.search
        low_re_search = self.tables.low_re.search
        while self.line_index < n_lines:
            idx = self.line_index
            if failed[idx]:
                self.line_index = idx + 1
                continue
            line = lines[idx]
            body = line.rstrip("\r\n")
            budget = line_budgets[idx]
            size = len(line)
            budget.touches += size
            parent.touches += size
            if budget.touches > budget.limit:
                fail_line_if_over(lines, failed, idx, line[len(body) :], budget)
                self.line_index = idx + 1
                continue
            may_table = (
                self.md_cols is not None
                or self.csv_state is not None
                or "|" in body
                or ("," in body and csv_skip(body) is None)
                or (":" in body and body.count(":") >= 4)
            )
            if not may_table and not (
                self.yaml_auths_ind is not None
                or self.netrc_multi
                or self.cmd_continue
                or self.pending_k8s is not None
            ):
                if not body or sep_search(body) is None:
                    self.line_index = idx + 1
                    continue
                if body.isascii() and "</" not in body:
                    low_body = body.lower()
                    if "--user" not in low_body and "auths:" not in low_body:
                        first_m = low_re_search(low_body, 0)
                        if first_m is None:
                            self.line_index = idx + 1
                            continue
                        self.body = body
                        self.eol = line[len(body) :]
                        self.line_budget = budget
                        self._reset_line_state()
                        self._scan_line(
                            self.tables.low_re, self.tables.low_flag_re, low_body, first_m
                        )
                        self._finish_line(body.lstrip(" \t"))
                        continue
            self._scan_slow_line(idx, line, body, budget, may_table)

    def _scan_slow_line(
        self, idx: int, line: str, body: str, budget: LineBudget, may_table: bool
    ) -> None:
        """Handle table, CSV, .pgpass, stateful, XML, or non-ASCII lines."""
        self.body = body
        self.eol = line[len(body) :]
        self.line_budget = budget
        cell_spans: list[tuple[int, int]] | None = None
        if may_table:
            new_body, cell_spans, self.md_cols, self.csv_state = _scan_table_or_pgpass(
                self.lines, idx, body, self.md_cols, self.csv_state
            )
            if new_body != body:
                body = new_body
                self.body = body
                self.lines[idx] = body + self.eol
        stripped = body.lstrip(" \t")
        if cell_spans is not None:
            self._scan_table_cells(idx, body, cell_spans)
            self._advance_after_table(stripped)
            return
        self._scan_regular_line(body, stripped)

    def _advance_after_table(self, stripped: str) -> None:
        """Reset cross-line non-table state and move to the next line after a table row."""
        if self.yaml_auths_ind is not None or self.netrc_multi:
            self._update_block_headers(stripped)
        if stripped and not stripped.startswith("#"):
            self.pending_k8s = None
        self.cmd_continue = ()
        self.line_index += 1

    def _scan_table_cells(
        self, idx: int, body: str, spans: list[tuple[int, int]]
    ) -> None:
        """Run the general line scanner inside each cell of a table or CSV row."""
        if _HAS_NAME_SEP_RE.search(body) is None:
            return
        init_re, flag_re, search_body = self._pick_scan_target(body, need_flag=False)
        if init_re.search(search_body) is None:
            return
        reps: dict[int, str] = {}
        assert self.line_budget is not None
        for ci, (cs, ce) in enumerate(spans):
            cell = body[cs:ce]
            if _HAS_NAME_SEP_RE.search(cell) is None:
                continue
            c_init, c_flag, c_text = self._pick_scan_target(cell, need_flag=False)
            first_m = c_init.search(c_text, 0)
            if first_m is None:
                continue
            new_cell = self._scan_single_cell(cell, c_init, c_flag, c_text, first_m)
            if fail_line_if_over(
                self.lines, self.failed, idx, self.eol, self.line_budget
            ):
                return
            if new_cell != cell:
                reps[ci] = new_cell
        if not reps:
            return
        buf: list[str] = []
        cur = 0
        for ci, (cs, ce) in enumerate(spans):
            if ci in reps:
                buf.append(body[cur:cs])
                buf.append(reps[ci])
                cur = ce
        buf.append(body[cur:])
        self.lines[idx] = "".join(buf) + self.eol

    def _scan_single_cell(
        self,
        cell: str,
        init_re: re.Pattern[str],
        flag_re: re.Pattern[str],
        search_text: str,
        first_m: re.Match[str],
    ) -> str:
        """Scan one table or CSV cell string with multiline constructs disabled."""
        saved_body = self.body
        saved_cont = self.cmd_continue
        saved_netrc = self.netrc_multi
        self.body = cell
        self.cmd_continue = ()
        self.netrc_multi = False
        self.allow_multiline = False
        self._reset_line_state()
        self._scan_line(init_re, flag_re, search_text, first_m)
        if self.parts:
            self.parts.append(cell[self.last :])
            result = "".join(self.parts)
        else:
            result = cell
        self.body = saved_body
        self.cmd_continue = saved_cont
        self.netrc_multi = saved_netrc
        self.allow_multiline = True
        return result

    def _scan_regular_line(self, body: str, stripped: str) -> None:
        """Scan a non-table (or .pgpass) line through headers, triggers, and finish."""
        if (
            self.yaml_auths_ind is not None
            or self.netrc_multi
            or (stripped and stripped[0] in "aA")
        ):
            self._update_block_headers(stripped)
        if _HAS_NAME_SEP_RE.search(body) is None:
            if stripped and not stripped.startswith("#"):
                self.pending_k8s = None
            self.cmd_continue = ()
            self.line_index += 1
            return
        init_re, flag_re, search_text = self._pick_scan_target(
            body, need_flag=bool(self.cmd_continue)
        )
        first_match = init_re.search(search_text, 0)
        if first_match is None:
            if stripped and not stripped.startswith("#"):
                self.pending_k8s = None
            self.cmd_continue = ()
            self.line_index += 1
            return
        self._reset_line_state()
        self._scan_line(init_re, flag_re, search_text, first_match)
        self._finish_line(stripped)

    def _update_block_headers(self, stripped: str) -> None:
        """Update cross-line YAML auths and multiline .netrc flags for the current line."""
        if not stripped:
            return
        ind = len(self.body) - len(stripped)
        if self.yaml_auths_ind is not None and ind <= self.yaml_auths_ind:
            self.yaml_auths_ind = None
        if stripped[0] in "aA" and stripped[:6].lower() == "auths:":
            tail = stripped[6:].strip()
            if not tail or tail.startswith("#"):
                self.yaml_auths_ind = ind
        if self.netrc_multi and ind == 0:
            words = stripped.split(None, 1)
            if words and words[0].lower() not in _NETRC_LEAD_WORDS:
                self.netrc_multi = False

    def _reset_line_state(self) -> None:
        """Reset per-line cursor, output buffer, and command context."""
        self.parts = []
        self.last = 0
        self.pos = 0
        self.checked_pos = 0
        self.prev_end = 0
        self.no_close = {}
        self.cmd_flag_rules = self.cmd_continue
        if self.cmd_continue:
            self.cmd_ctx = self.cmd_continue[0].command
        elif self.netrc_multi:
            self.cmd_ctx = "netrc"
        else:
            self.cmd_ctx = None
        self.cmd_sol = True
        self.set_flags = False
        self.cmd_var_pos = -1
        self.cmd_title_set = False
        self.netrc_inl = False
        self.k8s_set = False
        self.seen_nw = False
        self.in_chained_assign = False
        self.yaml_done = None

    def _finish_line(self, stripped: str) -> None:
        """Write back the redacted line, apply YAML multiline results, and advance by 1."""
        if self.parts:
            self.parts.append(self.body[self.last :])
            self.lines[self.line_index] = "".join(self.parts) + self.eol
        if stripped and not stripped.startswith("#") and not self.k8s_set:
            self.pending_k8s = None
        cont = tuple(r for r in self.cmd_flag_rules if r.line_continue)
        if cont and self.body.rstrip(" \t").endswith("\\"):
            self.cmd_continue = cont
        else:
            self.cmd_continue = ()
        if self.yaml_done is not None:
            rep_lines, _ = self.yaml_done
            start_y = self.line_index + 1
            for offset, yline in enumerate(rep_lines):
                self.lines[start_y + offset] = yline
        self.line_index += 1

    def _classify_trigger(self, tok: str) -> str:
        """Map one scanner regex match text to its trigger handler kind."""
        if tok == "<":
            return "xml"
        if tok[0] == "-":
            return "cflag"
        tl = tok.lower()
        if tl.startswith("arn:"):
            return "arn"
        if tl.startswith("identified"):
            return "sql_idby"
        if tl in self.tables.scan_kwords:
            return "kword"
        return "stem"

    def _valid_left_boundary(self, kind: str, tok_low: str, ms: int) -> bool:
        """Return False if a trigger match sits immediately inside a larger word."""
        if ms == 0:
            return True
        prev = self.body[ms - 1]
        if _is_escape_letter(self.body, ms - 1):
            return True
        if kind == "cflag":
            return not (prev.isalnum() or prev in "_-")
        if kind in ("arn", "kword", "sql_idby") or tok_low in self.tables.scan_bwords:
            return not (prev.isalnum() or prev == "_")
        return True

    def _fail_rest_of_line(self) -> None:
        """Replace the unchecked tail of the current line with [removed: TOO_COMPLEX]."""
        if self.last >= len(self.body):
            return
        safe_end = min(max(self.last, self.checked_pos), len(self.body))
        self.parts.append(self.body[self.last : safe_end])
        self.parts.append(TOO_COMPLEX_MARKER)
        self.last = len(self.body)
        self.failed[self.line_index] = True

    def _scan_line(
        self,
        scan_re: re.Pattern[str],
        flag_re: re.Pattern[str],
        search_text: str,
        first_match: re.Match[str] | None,
    ) -> None:
        """Walk forward through triggers on the current line, failing closed on overrun."""
        body = self.body
        limit = len(body)
        spos = 0
        active_re = scan_re
        match = first_match
        assert self.line_budget is not None
        while match is not None:
            tok = match.group(0)
            ms = match.start()
            kind = self._classify_trigger(tok)
            if not self._valid_left_boundary(kind, tok.lower(), ms):
                spos = ms + 1
                match = active_re.search(search_text, spos) if spos < limit else None
                continue
            if self.pos > self.checked_pos:
                self.checked_pos = self.pos
            if self.in_chained_assign and ";" in body[self.prev_end : ms]:
                self.in_chained_assign = False
            if self.cmd_ctx is not None:
                gap = body[self.prev_end : ms]
                if any(ch in gap for ch in ";|(&#"):
                    self._clear_cmd_ctx()
            at_sol = False
            sol_here = False
            if kind == "kword":
                gap_s = body[self.prev_end : ms].strip()
                at_sol = not self.seen_nw and not gap_s
                sol_here = at_sol or gap_s.endswith((";", "&&", "||", "(", "$", ">", "#"))
            self.seen_nw = True
            self.prev_end = match.end()
            stop = self._dispatch_trigger(kind, match, at_sol, sol_here)
            if self.line_budget.is_exhausted():
                self._fail_rest_of_line()
                break
            if self.pos > self.checked_pos:
                self.checked_pos = self.pos
            if stop:
                break
            if self.cmd_flag_rules and active_re is not flag_re:
                active_re = flag_re
            if self.pos > spos:
                spos = self.pos
            match = active_re.search(search_text, spos) if spos < limit else None

    def _clear_cmd_ctx(self) -> None:
        """Reset active command context after a shell separator."""
        self.cmd_ctx = None
        self.cmd_flag_rules = ()
        self.cmd_sol = True
        self.set_flags = False
        self.cmd_var_pos = -1
        self.cmd_title_set = False
        self.netrc_inl = False

    def _dispatch_trigger(
        self, kind: str, match: re.Match[str], at_sol: bool, sol_here: bool
    ) -> bool:
        """Call the dedicated handler for one trigger kind; return True to end line."""
        if kind == "arn":
            self._handle_arn(match)
            return False
        if kind == "xml":
            self._handle_xml(match)
            return False
        if kind == "sql_idby":
            self._handle_identified_by(match)
            return False
        if kind == "cflag":
            self._handle_cmd_flag(match)
            return False
        if kind == "kword":
            self._handle_keyword(match, at_sol, sol_here)
            return False
        return self._handle_stem(match)

    def _record_replacement(self, start: int, end: int, label: str) -> None:
        """Append a redacted replacement span to the current line output."""
        self.parts.append(self.body[self.last : start])
        self.parts.append(f"[removed: {label}]")
        self.last = end

    def _handle_arn(self, match: re.Match[str]) -> None:
        """Skip past an AWS ARN token so embedded words are not misread."""
        self.pos = match.end()

    def _handle_xml(self, match: re.Match[str]) -> None:
        """Handle an opening XML tag trigger."""
        assert self.line_budget is not None
        res = read_xml_secret(self.body, match.start(), self.no_close, self.line_budget)
        if res is not None:
            self._record_replacement(res[0], res[1], res[2])
            self.pos = res[3]
        else:
            self.pos = match.end()

    def _handle_identified_by(self, match: re.Match[str]) -> None:
        """Handle SQL IDENTIFIED BY 'VALUE' clauses in any letter case."""
        assert self.line_budget is not None
        self.pos = match.end()
        v0 = skip_ws(self.body, self.pos)
        quoted = read_quoted(
            self.body, v0, allow_bt=False, no_close=self.no_close, budget=self.line_budget
        )
        if quoted is None:
            return
        c0, c1, aft = quoted
        self.pos = aft
        val = self.body[c0:c1]
        if len(val) >= 4 and not is_command_substitution(val):
            if not is_safe_value(val, quoted=True):
                self._record_replacement(c0, c1, "SECRET")

    def _handle_user_colon_pass(self, v0: int, *, allow_glued: bool) -> None:
        """Redact the password part of a user:pass CLI argument starting at v0."""
        assert self.line_budget is not None
        body = self.body
        limit = len(body)
        if v0 < limit and body[v0] in " \t":
            k = skip_ws(body, v0)
            if k >= limit or _is_flag_option(body, k):
                self.pos = v0
                return
        elif allow_glued:
            k = v0
        else:
            self.pos = v0
            return
        self.pos = k
        if k >= limit or body[k] == "`" or body.startswith("$(", k):
            return
        c0, c1, next_pos, _ = read_value(body, k, self.no_close, self.line_budget)
        self.pos = next_pos
        val = body[c0:c1]
        if ":" in val:
            col = val.find(":")
            sec = val[col + 1 :]
            if sec and not sec.startswith("//"):
                if not is_command_substitution(sec) and not is_placeholder(sec):
                    self._record_replacement(c0 + col + 1, c1, "SECRET")

    def _find_matching_flag_rule(self, flag_text: str) -> CommandFlag | None:
        """Return the active CommandFlag rule matching flag_text, or None."""
        stripped = flag_text.rstrip(" \t")
        for rule in self.cmd_flag_rules:
            if rule.flag == flag_text:
                return rule
            if rule.user_colon_pass and rule.flag == stripped:
                return rule
        return None

    def _handle_cmd_flag(self, match: re.Match[str]) -> None:
        """Handle --user and table-driven CLI password flags."""
        assert self.line_budget is not None
        body = self.body
        limit = len(body)
        flag_text = body[match.start() : match.end()]
        v0 = match.end()
        if flag_text.startswith("--user"):
            self._handle_user_colon_pass(v0, allow_glued=True)
            return
        rule = self._find_matching_flag_rule(flag_text)
        if rule is None:
            self.pos = match.start() + 1
            return
        if rule.user_colon_pass:
            self._handle_user_colon_pass(v0, allow_glued=True)
            return
        self.pos = v0
        if rule.glued:
            k = v0
            if k >= limit or body[k] in " \t" or body.startswith("$(", k):
                return
        else:
            if v0 < limit and body[v0] == "=":
                k = v0 + 1
            else:
                k = skip_ws(body, v0)
            if k >= limit or body.startswith("$(", k):
                return
            if k > v0 and _is_flag_option(body, k):
                return
        c0, c1, next_pos, is_q = read_value(body, k, self.no_close, self.line_budget)
        self.pos = next_pos
        val = body[c0:c1]
        if len(val) >= 4 and not is_command_substitution(val):
            if not is_safe_value(val, quoted=is_q):
                self._record_replacement(c0, c1, "SECRET")
        if rule.one_shot:
            self._clear_cmd_ctx()

    def _match_command_rules(self, kwl: str) -> tuple[CommandFlag, ...]:
        """Match a command keyword against all matching COMMAND_FLAGS rules."""
        rules = self.tables.cmd_by_head.get(kwl)
        if not rules:
            return ()
        rest = self.body[self.pos :]
        sub_m = re.match(r"[ \t]+([A-Za-z0-9_-]+)\b", rest)
        if sub_m:
            sub_low = sub_m.group(1).lower()
            multi = [
                r
                for r in rules
                if len(r.command.split()) >= 2 and r.command.split()[1].lower() == sub_low
            ]
            if multi:
                self.pos += sub_m.end()
                return tuple(multi)
        return tuple(r for r in rules if len(r.command.split()) == 1)

    def _handle_keyword(
        self, match: re.Match[str], at_sol: bool, sol_here: bool
    ) -> None:
        """Handle shell command, Dockerfile, .netrc, and Docker auths keywords."""
        body = self.body
        kw = body[match.start() : match.end()]
        kwl = kw.lower()
        self.pos = match.end()
        bef_ok = match.start() == 0 or body[match.start() - 1] in " \t;(|&`\"'>$#"
        if kwl == "auths":
            self._handle_json_auths()
            return
        if kwl in _SSHPASS_TARGETS and self.cmd_ctx == "sshpass":
            self._clear_cmd_ctx()
            return
        if not bef_ok:
            return
        cmd_rules = self._match_command_rules(kwl)
        if cmd_rules:
            self.cmd_ctx = cmd_rules[0].command
            self.cmd_flag_rules = cmd_rules
            return
        if kwl == "setenv":
            self.cmd_ctx = "setenv"
            self.cmd_flag_rules = ()
            self.cmd_var_pos = skip_ws(body, self.pos)
        elif kw in ("ENV", "ARG"):
            self.cmd_ctx = "env_arg"
            self.cmd_flag_rules = ()
        elif kwl in ("setx", "set"):
            fl_re = _SETX_FL_RE if kwl == "setx" else _SET_FL_RE
            fm = fl_re.match(body, self.pos)
            self.cmd_ctx = kwl
            self.cmd_flag_rules = ()
            self.cmd_sol = sol_here
            self.set_flags = bool(kwl == "set" and fm)
            if fm:
                self.pos = fm.end()
            self.cmd_var_pos = skip_ws(body, self.pos)
            self.cmd_title_set = kw == "Set" and not self.set_flags
        elif kwl in ("machine", "default") and at_sol:
            self.cmd_ctx = "netrc"
            self.cmd_flag_rules = ()
            self.netrc_multi = True
            self.netrc_inl = False
        elif kwl == "login":
            lm = _LOGIN_ARG_RE.match(body, self.pos)
            if lm and lm.group(1).lower() not in NETRC_SKIP_WORDS:
                self.cmd_ctx = "netrc"
                self.cmd_flag_rules = ()
                self.netrc_inl = not at_sol and not self.netrc_multi
                self.netrc_multi = self.netrc_multi or at_sol
                self.pos = lm.end()

    def _handle_json_auths(self) -> None:
        """Track the closing brace of a JSON Docker auths object at any escape depth."""
        assert self.line_budget is not None
        body = self.body
        limit = len(body)
        offset = self.pos
        while offset < limit and body[offset] == "\\":
            offset += 1
        if offset < limit and body[offset] in ('"', "'"):
            offset += 1
        k = skip_ws(body, offset)
        if k >= limit or body[k] != ":":
            return
        k = skip_ws(body, k + 1)
        if k < limit and body[k] == "{" and (self.line_index, k) >= self.json_auths_end:
            self.json_auths_end = find_brace_end(
                self.lines, self.line_index, k, self.line_budget
            )

    def _handle_stem(self, match: re.Match[str]) -> bool:
        """Expand a secret-name trigger and dispatch name/auth/value/secret handlers."""
        body = self.body
        limit = len(body)
        i0 = match.start()
        i1 = match.end()
        if " " not in match.group(0) and "'" not in match.group(0):
            lo = max(self.pos, i0 - 128)
            hi = min(limit, i0 + 129)
            while i0 > lo and (body[i0 - 1].isalnum() or body[i0 - 1] in "_.-"):
                i0 -= 1
            while i1 < hi and (body[i1].isalnum() or body[i1] in "_.-"):
                if body[i1] == "-" and i1 + 1 < limit and body[i1 + 1] == ">":
                    break
                i1 += 1
            if i1 - i0 > 128:
                self.pos = i1
                return False
        name_start = _drop_glued_prefix(body, i0, i1)
        was_glued = name_start != i0
        i0 = name_start
        ident = body[i0:i1]
        is_flag = ident.startswith("--") and (
            i0 == 0 or was_glued or body[i0 - 1] in " \t\"'(`;={[\\&|,>"
        )
        clean_id = ident.lstrip("-") if ident.startswith("-") else ident
        low_id = clean_id.lower()
        after_key, unclosed_em = skip_key_wrap(body, i0, i1)
        after_key = _skip_index_bracket(body, i0, i1, after_key)
        sp = skip_ws(body, after_key)
        if sp >= limit:
            self.pos = i1
            return False
        if self._handle_fallback(clean_id, i1, after_key):
            return False
        has_arrow = body.startswith("->", sp) or body[sp] == "\u2192"
        if not is_flag and self.cmd_ctx is None and not has_arrow:
            if body[sp] not in "=:,'\"\\iIfFwWtT(":
                self.pos = i1
                return False
        if low_id in ("name", "key") and _is_pair_separator(body, sp, after_key):
            self._handle_k8s_name(sp, i1)
            return False
        if low_id == "auth":
            self._handle_auth_field(i0, i1, sp)
            return False
        return self._handle_secret_name(
            ident, clean_id, low_id, i0, i1, after_key, unclosed_em, sp, is_flag
        )

    def _handle_fallback(self, clean_id: str, i1: int, after_key: int) -> bool:
        """Handle a default after a name, as in process.env.DB_PASSWORD || 'VALUE'."""
        assert self.line_budget is not None
        match = _FALLBACK_RE.match(self.body, after_key)
        if match is None:
            return False
        is_sec, is_pw, is_phr, is_aws = classify_name(clean_id)
        if not is_sec:
            return False
        quoted = read_quoted(
            self.body, match.end(), allow_bt=True, no_close=self.no_close,
            budget=self.line_budget,
        )
        if quoted is None:
            return False
        c0, c1, aft = quoted
        val = self.body[c0:c1]
        self.pos = max(aft, i1)
        if len(val) < (4 if is_pw else 8) or " " in val:
            return True
        if not is_safe_value(val, quoted=True, is_phrase=is_phr):
            self._record_replacement(c0, c1, "AWS" if is_aws else "SECRET")
        return True

    def _handle_k8s_name(self, sp: int, i1: int) -> None:
        """Record pending Kubernetes env secret metadata when seeing name: SECRET."""
        assert self.line_budget is not None
        body = self.body
        c0, c1, aft, _ = read_value(
            body, skip_ws(body, sp + 1), self.no_close, self.line_budget, stop_semi=True
        )
        kok, kpw, kphr, kaws = classify_name(body[c0:c1])
        if kok:
            self.pending_k8s = (kpw, kphr, kaws)
            self.k8s_set = True
        else:
            self.pending_k8s = None
            self.k8s_set = False
        self.pos = max(aft, i1)

    def _handle_auth_field(self, i0: int, i1: int, sp: int) -> None:
        """Handle auth=(user, pass) tuples and Docker config auth base64 fields."""
        assert self.line_budget is not None
        body = self.body
        limit = len(body)
        self.pos = i1
        if sp >= limit or body[sp] not in ("=", ":"):
            return
        if body.startswith(("==", "::"), sp):
            return
        v0 = skip_ws(body, sp + 1)
        if v0 >= limit:
            return
        if body[v0] in "([":
            at = read_auth_tuple(body, v0, self.no_close, self.line_budget)
            if at is not None:
                self._record_replacement(at[0], at[1], "SECRET")
                self.pos = at[2]
            else:
                self.pos = v0 + 1
            return
        if body[sp] != ":" or body[v0] == "`" or body.startswith("$(", v0):
            return
        c0, c1, aft, is_q = read_value(body, v0, self.no_close, self.line_budget)
        val = body[c0:c1]
        self.pos = max(aft, i1)
        if len(val) < 4 or is_command_substitution(val) or is_placeholder(val):
            return
        if val.lower() in NON_SECRET_WORDS:
            return
        if not is_q and is_code_value(val):
            return
        in_auths = (
            self.yaml_auths_ind is not None
            or (self.line_index, i0) < self.json_auths_end
        )
        if in_auths or _is_docker_b64_auth(val):
            self._record_replacement(c0, c1, "SECRET")

    def _handle_call_kv_pair(
        self, low_id: str, i0: int, i1: int, sp: int, info: tuple[bool, bool, bool]
    ) -> bool:
        """Handle quoted key-value pairs in calls like put('db_password', 'VALUE')."""
        assert self.line_budget is not None
        body = self.body
        if sp >= len(body) or body[sp] != "," or not _is_call_kv_open(body, i0):
            return False
        v0 = skip_ws(body, sp + 1)
        quoted = read_quoted(
            body, v0, allow_bt=False, no_close=self.no_close, budget=self.line_budget
        )
        if quoted is None:
            return False
        c0, c1, aft = quoted
        val = body[c0:c1]
        if any(ch in val for ch in " \t"):
            return False
        if low_id == "pass" and not looks_like_random_word(val):
            return False
        if _has_third_quoted_arg(body, aft):
            self.pos = max(aft, i1)
            return True
        self.pos = max(aft, i1)
        is_pw, is_phr, is_aws = info
        min_len = 4 if is_pw else 8
        if len(val) < min_len or is_command_substitution(val):
            return True
        if is_safe_value(val, quoted=True, is_phrase=is_phr):
            return True
        self._record_replacement(c0, c1, "AWS" if is_aws else "SECRET")
        return True

    def _skip_env_unset_command(self, sp: int, after_key: int, i1: int, v0: int) -> bool:
        """Skip NAME= ./cmd or NAME= dir/cmd empty-env prefixes; return True if skipped."""
        body = self.body
        limit = len(body)
        if sp != after_key or after_key != i1 or v0 >= limit or body[v0] not in " \t":
            return False
        ws = skip_ws(body, v0)
        end = ws
        while end < limit and body[end] not in " \t":
            end += 1
        token = body[ws:end]
        if not token:
            return False
        if not (token.startswith(("./", "../", "/", "~/")) or is_plain_relative_path(token)):
            return False
        self.pos = end
        return True

    def _skip_code_or_multi_assign(
        self, kind: str, is_flag: bool, i0: int, i1: int, v0: int
    ) -> bool:
        """Skip harmless code expressions and chained/tuple assignments as RHS values."""
        assert self.line_budget is not None
        body = self.body
        if kind == "eq":
            if _is_tuple_assignment(body, i0, i1, v0):
                self.pos = max(v0, i1)
                return True
            ch_m = _CHAIN_NEXT_RE.match(body, v0) if _has_spaced_eq(body, i1, v0) else None
            if ch_m and not any(ch.isdigit() for ch in ch_m.group(1)):
                self.in_chained_assign = True
                self.pos = max(v0, i1)
                return True
        if not is_flag and kind in ("eq", "colon", "arrow", ""):
            code_res = read_code_expr(body, v0, self.line_budget)
            if code_res is not None:
                self.pos = max(code_res[0], i1)
                return True
        return False

    def _handle_secret_call(self, clean_id: str, i1: int, sp: int) -> bool:
        """Handle single-quoted-arg secret setter calls like .setPassword('VALUE')."""
        assert self.line_budget is not None
        body = self.body
        limit = len(body)
        if sp >= limit or body[sp] != "(":
            return False
        is_sec, is_pw, is_phr, is_aws = classify_secret_call(clean_id)
        if not is_sec:
            return False
        v0 = skip_ws(body, sp + 1)
        quoted = read_quoted(
            body, v0, allow_bt=False, no_close=self.no_close, budget=self.line_budget
        )
        if quoted is None:
            return False
        c0, c1, aft = quoted
        close_p = skip_ws(body, aft)
        if close_p >= limit or body[close_p] != ")":
            return False
        self.pos = close_p + 1
        val = body[c0:c1]
        min_len = 4 if is_pw else 8
        if len(val) < min_len or is_command_substitution(val):
            return True
        if is_safe_value(val, quoted=True, is_phrase=is_phr):
            return True
        self._record_replacement(c0, c1, "AWS" if is_aws else "SECRET")
        return True

    def _classify_secret_entry(
        self, clean_id: str, low_id: str, sp: int
    ) -> tuple[bool, bool, bool] | None:
        """Resolve (is_pw, is_phr, is_aws) for a regular secret name or pending k8s value."""
        if low_id == "value":
            if self.pending_k8s is None or not _is_pair_separator(self.body, sp, sp):
                return None
            info = self.pending_k8s
            self.pending_k8s = None
            return info
        is_sec, is_pw, is_phr, is_aws = classify_name(clean_id)
        if not is_sec or sp >= len(self.body):
            return None
        return is_pw, is_phr, is_aws

    def _skip_rhs_before_extract(
        self, kind: str, is_flag: bool, unclosed_em: str, i0: int, i1: int, v0: int
    ) -> bool:
        """Skip command substitutions, code expressions, and spaced type unions at v0."""
        body = self.body
        if body.startswith(("$(", '"$(', "'$(", '"`', "'`"), v0):
            self.pos = v0 + (3 if body.startswith(('"$(', "'$("), v0) else 2)
            return True
        if self._skip_code_or_multi_assign(kind, is_flag, i0, i1, v0):
            return True
        if kind == "colon" and not unclosed_em:
            union_end = _match_spaced_type_union(body, v0)
            if union_end is not None:
                self.pos = union_end
                return True
        return False

    def _handle_secret_name(
        self,
        ident: str,
        clean_id: str,
        low_id: str,
        i0: int,
        i1: int,
        after_key: int,
        unclosed_em: str,
        sp: int,
        is_flag: bool,
    ) -> bool:
        """Read and redact the value assigned to a classified secret name."""
        body = self.body
        limit = len(body)
        if after_key == i1 and sp < limit and body[sp] == "(":
            self._handle_secret_call(clean_id, i1, sp)
            if self.pos < i1:
                self.pos = i1
            return False
        info = self._classify_secret_entry(clean_id, low_id, sp)
        if info is None:
            self.pos = i1
            return False
        is_pw, is_phr, is_aws = info
        if after_key > i1 and self._handle_call_kv_pair(low_id, i0, i1, sp, info):
            return False
        v0, next_pos, kind = _find_val_start(
            body, ident, i0, i1, after_key, unclosed_em, sp, is_flag,
            self.cmd_ctx, self.cmd_sol, self.set_flags, self.cmd_var_pos,
            self.cmd_title_set, self.netrc_inl,
        )
        if v0 is None:
            self.pos = next_pos
            return False
        eq_pos = v0 - 1
        if kind == "eq" and self._skip_env_unset_command(sp, after_key, i1, v0):
            return False
        v0 = skip_ws(body, v0)
        if kind == "colon":
            v0, handled = self._resolve_yaml_value(i0, v0, info)
            if handled:
                return False
        if v0 >= limit:
            self.pos = limit
            return False
        if self._skip_rhs_before_extract(kind, is_flag, unclosed_em, i0, i1, v0):
            return False
        key_quoted = after_key > i1 and i0 > 0 and body[i0 - 1] in ('"', "'")
        code_assign = _is_code_var_assign(body, i0, eq_pos, kind, is_flag, self.cmd_ctx)
        self._redact_assigned_value(
            clean_id, low_id, i1, v0, kind, is_pw, is_phr, is_aws,
            is_flag, key_quoted, code_assign,
        )
        return False

    def _resolve_yaml_value(
        self, i0: int, v0: int, info: tuple[bool, bool, bool]
    ) -> tuple[int, bool]:
        """Handle YAML anchors, tags, comments, and multiline values; never abort line."""
        body = self.body
        limit = len(body)
        if v0 < limit and body[v0] in "&!":
            after_tag = read_yaml_anchor_or_tag(body, v0)
            if after_tag > v0:
                is_trig, is_blk = _is_yaml_comment_or_block(body[after_tag:])
                if is_trig:
                    if self._try_yaml_multiline(i0, after_tag, info, is_blk) and self.yaml_done:
                        self.pos = _after_yaml_head(body, after_tag)
                        return after_tag, True
                    return v0, False
                v0 = after_tag
        is_trig, is_blk = _is_yaml_comment_or_block(body[v0:])
        if is_trig:
            if self._try_yaml_multiline(i0, v0, info, is_blk):
                self.pos = _after_yaml_head(body, v0)
                return v0, True
        return v0, False

    def _try_yaml_multiline(
        self, i0: int, v0: int, info: tuple[bool, bool, bool], is_blk: bool
    ) -> bool:
        """Attempt multiline YAML or next-line value redaction; return True if YAML head."""
        if not self.allow_multiline:
            return False
        sy = self.body[:i0].lstrip(" \t")
        wraps = ("", '"', "'", "*", "**", "_", "__", "`")
        valid_prefix = (
            sy in wraps
            or (sy.startswith("-") and sy[1:].strip() in wraps)
        )
        if i0 <= 128 and valid_prefix:
            rl = self.body[v0:].strip()
            if self.line_index + 1 < len(self.lines):
                key_ind = i0 - len(sy)
                self.yaml_done = read_yaml_multiline(
                    self.lines,
                    self.line_index + 1,
                    key_ind,
                    is_blk,
                    info,
                    self.line_budgets,
                    self.failed,
                )
                if self.yaml_done is None and not rl:
                    self.yaml_done = read_next_line_secret(
                        self.lines,
                        self.line_index + 1,
                        key_ind,
                        info,
                        self.line_budgets,
                        self.failed,
                    )
            return True
        return False

    def _extract_assigned_value(
        self, low_id: str, v0: int, kind: str, is_phr: bool, *, stop_json: bool = False
    ) -> tuple[int, int, int, bool, bool] | None:
        """Read the backtick, quoted, or bare value span at v0, or return None."""
        assert self.line_budget is not None
        body = self.body
        if body[v0] == "`":
            bt = read_quoted(
                body, v0, allow_bt=True, no_close=self.no_close, budget=self.line_budget
            )
            if bt is None:
                self.pos = v0 + 1
                return None
            if kind != "colon" and not is_phr:
                if is_shell_backtick_command(body[bt[0] : bt[1]]):
                    self.pos = v0 + 1
                    return None
            return bt[0], bt[1], bt[2], True, True
        stop_semi = low_id in (
            "accountkey",
            "sharedaccesskey",
            "sharedaccesssignature",
        )
        c0, c1, aft, quoted = read_value(
            body,
            v0,
            self.no_close,
            self.line_budget,
            is_prose=(kind == "prose"),
            stop_semi=stop_semi,
            stop_json=stop_json,
        )
        return c0, c1, aft, quoted, False

    def _redact_assigned_value(
        self,
        clean_id: str,
        low_id: str,
        i1: int,
        v0: int,
        kind: str,
        is_pw: bool,
        is_phr: bool,
        is_aws: bool,
        is_flag: bool,
        key_quoted: bool,
        code_assign: bool,
    ) -> None:
        """Extract and conditionally redact the value at v0 for a matched secret name."""
        extracted = self._extract_assigned_value(
            low_id, v0, kind, is_phr, stop_json=key_quoted
        )
        if extracted is None:
            return
        c0, c1, aft, quoted, used_bt = extracted
        val = self.body[c0:c1]
        self.pos = max(aft, i1)
        if self.in_chained_assign:
            self.in_chained_assign = False
            if not quoted and is_plain_identifier(val):
                return
        min_len = 4 if is_pw else 8
        if is_command_substitution(val) or len(val) < min_len:
            return
        if is_pw and is_digit_password(clean_id, val):
            self._record_replacement(c0, c1, "SECRET")
            return
        if is_safe_value(
            val,
            quoted=quoted,
            is_prose=(kind == "prose"),
            is_phrase=is_phr,
            code_q=used_bt,
        ):
            return
        if repeats_own_name(clean_id, val):
            return
        if not quoted:
            if self._skip_bare_value(
                kind, clean_id, low_id, val, is_pw, is_flag, code_assign, aft
            ):
                return
        self._record_replacement(c0, c1, "AWS" if is_aws else "SECRET")

    def _skip_bare_value(
        self,
        kind: str,
        clean_id: str,
        low_id: str,
        val: str,
        is_pw: bool,
        is_flag: bool,
        code_assign: bool,
        aft: int,
    ) -> bool:
        """Return True if an unquoted value is harmless in its assignment or prose context."""
        key_leaf = clean_id.rsplit(".", 1)[-1].lstrip("_").lower()
        if key_leaf and val.lstrip("_").lower() == key_leaf:
            return True
        if low_id == "pass" and not any(ch.isdigit() for ch in val):
            return not has_inner_symbol(val)
        if kind == "prose" and not any(ch.isdigit() for ch in val):
            if not is_pw:
                return True
            if not has_mixed_letters_in_word(val) and not has_inner_symbol(val):
                return True
        if code_assign and is_safe_code_var_value(val, is_pw=is_pw):
            return True
        if is_flag and kind == "" and val.isascii() and val.isalpha() and val.islower():
            if not is_pw or val in UI_MESSAGE_WORDS:
                if _followed_by_option(self.body, aft):
                    return True
        return _skip_unquoted_context(kind, clean_id, low_id, val)


def _is_yaml_comment_or_block(rest: str) -> tuple[bool, bool]:
    """Return (is_yaml_head, is_block_scalar) for text after a YAML colon."""
    rl = rest.strip()
    if not rl:
        return True, False
    if rl == "#" or rl.startswith(("# ", "#\t")):
        return True, False
    if _YAML_BLK_RE.fullmatch(rl) is not None:
        return True, True
    return False, False


def _after_yaml_head(body: str, v0: int) -> int:
    """Advance past a YAML block indicator or '#' comment marker so rest of line scans."""
    limit = len(body)
    if v0 >= limit:
        return limit
    if body[v0] == "#":
        return v0 + 1
    pos = v0
    while pos < limit and body[pos] not in " \t#":
        pos += 1
    return pos


def _is_docker_b64_auth(val: str) -> bool:
    """Return True if val is a base64-encoded user:pass Docker auth string."""
    if len(val) < 8:
        return False
    dec = decode_base64_ascii(val)
    if not dec or ":" not in dec:
        return False
    user, password = dec.split(":", 1)
    return bool(password) and not is_placeholder(password) and " " not in user


def _skip_unquoted_context(
    kind: str, clean_id: str, low_id: str, val: str
) -> bool:
    """Return True if an unquoted arrow, inline set, or inline netrc value is harmless."""
    if kind == "arrow":
        names = active_secret_names()
        vlow = val.lower()
        return (
            vlow == low_id
            or vlow in names["single_words"]
            or vlow in names["password_words"]
            or vlow == "passphrase"
            or (vlow.endswith("key") and vlow[:-3] in names["key_prefixes"])
        )
    if kind == "set_i":
        return (
            clean_id.islower()
            and clean_id.isalpha()
            and val.isascii()
            and val.isalpha()
            and val.islower()
        )
    if kind == "netrc_i":
        return (
            val.isascii()
            and val.isalpha()
            and val.islower()
            and (val in NON_SECRET_WORDS or val.endswith(PROSE_SUFFIXES))
        )
    return False


def pass_names_and_values(
    lines: list[str], line_budgets: list[LineBudget], failed: list[bool]
) -> None:
    """Run the forward-only scanner for named secrets, CLI flags, SQL, YAML, and XML."""
    NameValueScanner(lines, line_budgets, failed).scan()
