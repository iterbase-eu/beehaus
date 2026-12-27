"""Small value readers that return value spans (start, end) or None."""

from __future__ import annotations

import bisect
import re

from .judge import (
    case_transitions,
    classify_name,
    has_digit_or_mixed_letters,
    is_command_substitution,
    is_placeholder,
    is_safe_value,
    skip_ws,
    split_eol,
    trim_value_end,
)
from .words import NON_SECRET_WORDS, TOO_COMPLEX_MARKER, WS_CHARS, LineBudget

_CONN_NEXT_RE = re.compile(r";[ \t]*[A-Za-z][A-Za-z0-9_ ]{0,40}=")
_CSV_CELL_RE = re.compile(r'(?:"(?:""|[^"])*"|[^,"]*)(?=,|$)')
_PIPE_RE = re.compile(r"(?<!\\)(?:\\\\)*\|")
_PGPASS_RE = re.compile(
    r"^[ \t]*((?:\\[:\\]|[^:\\ \t]){1,255}):(\*|\d{1,5})"
    r":((?:\\[:\\]|[^:\\ \t]){1,128}):((?:\\[:\\]|[^:\\ \t]){1,128})"
    r":([^\r\n]+)$"
)
_PG_HOST_RE = re.compile(r"^(?:\*|[A-Za-z0-9_.-]{1,255})$")
_PG_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_PG_DB_RE = re.compile(r"^(?:\*|[A-Za-z0-9_.*+-]{1,128})$")
_PG_USER_RE = re.compile(r"^(?:\*|[A-Za-z0-9_.@*+-]{1,128})$")
_XML_OPEN_RE = re.compile(
    r"<([A-Za-z_][A-Za-z0-9_.:-]{0,119})(?:[ \t][^<>]{0,200})?>"
)
_YAML_MAP_RE = re.compile(r"^[A-Za-z0-9_.\"'/-]{1,120}:(?:[ \t]|$)")
_YAML_ANCHOR_TAG_RE = re.compile(
    r"(?:&[A-Za-z0-9_.-]+|!(?:![A-Za-z0-9_.:/-]+|<[^<>\s]+>|[A-Za-z0-9_.:/-]*))(?=[ \t]|$)"
)
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CODE_END_BOUNDARY = frozenset(" \t\r\n,;)]}:+*/%&|^!=<>?#")


def _quote_delim_at(text: str, start: int, *, allow_bt: bool) -> tuple[int, str] | None:
    """Return (backslash_count, quote_char) for an opening quote at start, or None.

    Example: _quote_delim_at('\\\\\\"hi\\\\\\"', 0, allow_bt=False) -> (3, '"')
    """
    limit = len(text)
    if start >= limit:
        return None
    bs = 0
    while start + bs < limit and text[start + bs] == "\\":
        bs += 1
    if start + bs >= limit:
        return None
    qch = text[start + bs]
    if qch in ('"', "'"):
        return bs, qch
    if allow_bt and bs == 0 and qch == "`":
        return 0, "`"
    return None


def _build_escaped_quote_index(
    text: str, qch: str, budget: LineBudget
) -> dict[int, list[int]]:
    """Index all positions of qch on a line grouped by preceding backslash count.

    Example: _build_escaped_quote_index('\\"a\\"', '"', b) -> {1: [1, 4]}
    """
    budget.touch(len(text))
    by_bs: dict[int, list[int]] = {}
    idx = 0
    limit = len(text)
    while idx < limit:
        found = text.find(qch, idx)
        if found == -1:
            break
        back = found - 1
        while back >= 0 and text[back] == "\\":
            back -= 1
        bs_count = found - 1 - back
        by_bs.setdefault(bs_count, []).append(found)
        idx = found + 1
    return by_bs


def _find_escaped_close_indexed(
    text: str,
    start: int,
    c0: int,
    exp_bs: int,
    qch: str,
    no_close: dict[object, object],
    budget: LineBudget,
) -> tuple[int, int, int] | None:
    """Find a closing escaped quote using a lazy per-line index in O(log N) time.

    Example: _find_escaped_close_indexed('\\"a\\"', 0, 2, 1, '"', {}, b) -> (2, 3, 5)
    """
    idx_key = ("esc_idx", qch)
    by_bs = no_close.get(idx_key)
    if not isinstance(by_bs, dict):
        by_bs = _build_escaped_quote_index(text, qch, budget)
        no_close[idx_key] = by_bs
    positions = by_bs.get(exp_bs)
    if not positions:
        return None
    pos_idx = bisect.bisect_left(positions, c0 + exp_bs)
    if pos_idx >= len(positions):
        return None
    close_at = positions[pos_idx]
    return c0, close_at - exp_bs, close_at + 1


def read_quoted(
    text: str,
    start: int,
    *,
    allow_bt: bool,
    no_close: dict[object, object],
    budget: LineBudget,
) -> tuple[int, int, int] | None:
    """Read a quoted or escaped-quoted span at any backslash depth.

    Example: read_quoted('k="secret"', 2, allow_bt=False, no_close={}, budget=b) -> (3, 9, 10)
    """
    info = _quote_delim_at(text, start, allow_bt=allow_bt)
    if info is None:
        return None
    exp_bs, qch = info
    key = (exp_bs, qch)
    prev_fail = no_close.get(key, -1)
    if isinstance(prev_fail, int) and start < prev_fail:
        return None
    c0 = start + exp_bs + 1
    if exp_bs > 0 and isinstance(no_close.get(("esc_idx", qch)), dict):
        return _find_escaped_close_indexed(text, start, c0, exp_bs, qch, no_close, budget)
    idx = c0
    limit = len(text)
    max_scan = min(limit, start + budget.remaining() + 1)
    while idx < max_scan and text[idx] not in "\r\n":
        if exp_bs > 0 and idx - c0 > 256:
            budget.touch(idx - start)
            return _find_escaped_close_indexed(
                text, start, c0, exp_bs, qch, no_close, budget
            )
        if exp_bs == 0 and qch != "`" and text[idx] == "\\":
            if idx + 1 < limit and text[idx + 1] not in "\r\n":
                idx += 2
                continue
        if text[idx] == qch:
            if exp_bs == 0:
                budget.touch(idx - start + 1)
                return c0, idx, idx + 1
            back = idx - 1
            while back >= c0 and text[back] == "\\":
                back -= 1
            if idx - 1 - back == exp_bs:
                budget.touch(idx - start + 1)
                return c0, idx - exp_bs, idx + 1
        idx += 1
    budget.touch(idx - start)
    if idx >= limit or text[idx] in "\r\n":
        no_close[key] = idx
    return None


def _read_template_span(
    body: str, v0: int, no_close: dict[object, object], budget: LineBudget
) -> tuple[int, int, int, bool] | None:
    """Read an unquoted {{ ... }} or <% ... %> template span if closed on this line.

    Example: _read_template_span("password: {{ name }}", 10, {}, b) -> (10, 20, 20, False)
    """
    if body.startswith("{{", v0):
        close_tok = "}}"
    elif body.startswith("<%", v0):
        close_tok = "%>"
    else:
        return None
    prev_fail = no_close.get(close_tok, -1)
    if isinstance(prev_fail, int) and v0 < prev_fail:
        return None
    scan_end = min(len(body), v0 + 128)
    found = body.find(close_tok, v0 + 2, scan_end)
    if found == -1:
        budget.touch(scan_end - v0)
        if scan_end == len(body):
            no_close[close_tok] = scan_end
        return None
    end = found + 2
    budget.touch(end - v0)
    return v0, end, end, False


_HTML_TAG_RE = re.compile(
    r"</?(?:br|p|div|span|li|ul|td|tr|th|b|i|u|em|strong|code|pre)\b[^<>]{0,80}>",
    re.IGNORECASE,
)


def _is_bare_value_stop(
    body: str, idx: int, *, stop_semi: bool, stop_json: bool = False
) -> bool:
    """Return True if body[idx] ends a bare (unquoted) value token.

    Example: _is_bare_value_stop("abc;User=x", 3, stop_semi=False) -> True
    """
    ch = body[idx]
    if ch in " \t\r\n":
        return True
    if stop_json and ch in ",}]":
        return True
    if ch == "<" and _HTML_TAG_RE.match(body, idx):
        return True
    if ch == ";" and (stop_semi or _CONN_NEXT_RE.match(body, idx)):
        return True
    if stop_semi:
        if ch in "\"'<>":
            return True
        if ch == "\\" and idx + 1 < len(body) and body[idx + 1] in ('"', "'"):
            return True
    return False


def read_value(
    body: str,
    v0: int,
    no_close: dict[object, object],
    budget: LineBudget,
    *,
    is_prose: bool = False,
    stop_semi: bool = False,
    stop_json: bool = False,
) -> tuple[int, int, int, bool]:
    """Read a quoted, template, or bare value at v0, returning (start, end, next, quoted).

    Example: read_value("password=Secret99,", 9, {}, budget) -> (9, 17, 18, False)
    """
    quoted = read_quoted(
        body, v0, allow_bt=False, no_close=no_close, budget=budget
    )
    if quoted is not None:
        return quoted[0], quoted[1], quoted[2], True
    tmpl = _read_template_span(body, v0, no_close, budget)
    if tmpl is not None:
        return tmpl
    idx = v0
    limit = min(len(body), v0 + budget.remaining() + 1)
    while idx < limit and not _is_bare_value_stop(
        body, idx, stop_semi=stop_semi, stop_json=stop_json
    ):
        idx += 1
    budget.touch(idx - v0)
    end = trim_value_end(body, v0, idx, is_prose=is_prose)
    return v0, end, idx, False


def _scan_balanced_group(
    body: str, start: int, open_ch: str, budget: LineBudget
) -> tuple[int, bool] | None:
    """Scan balanced (...) or [...] with quote awareness; return (after_pos, closed).

    Example: _scan_balanced_group('f("a", "b")', 1, '(', b) -> (11, True)
    """
    close_ch = ")" if open_ch == "(" else "]"
    depth = 1
    in_q: str | None = None
    idx = start + 1
    limit = min(len(body), start + budget.remaining() + 1)
    while idx < limit and depth > 0:
        ch = body[idx]
        if in_q is not None:
            if ch == "\\" and idx + 1 < limit:
                idx += 2
                continue
            if ch == in_q:
                in_q = None
            idx += 1
            continue
        if ch in ('"', "'", "`"):
            in_q = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
        idx += 1
    budget.touch(idx - start)
    if in_q is not None:
        return None
    if depth == 0:
        return idx, True
    if open_ch == "(" and idx == len(body):
        inner = body[start + 1 : idx].strip()
        if not inner or inner.endswith(",") or "=" in inner or '"' in inner or "'" in inner:
            return idx, False
    return None


def _is_code_ident(name: str) -> bool:
    """Return True if name looks like a code identifier (snake_case or CamelCase).

    Example: _is_code_ident("AuthenticationString") -> True
    """
    if case_transitions(name) <= 2:
        return True
    if not name.isascii():
        return False
    if any(ch.isdigit() for ch in name):
        return False
    return all(ch.isalpha() or ch == "_" for ch in name)


def read_code_expr(
    body: str, v0: int, budget: LineBudget
) -> tuple[int, int] | None:
    """Read a code call, index, or dotted chain at v0; return (resume_pos, end_pos).

    Example: read_code_expr('password = get_pw("a", "b")', 11, b) -> (18, 27)
    """
    head_m = _IDENT_RE.match(body, v0)
    if not head_m or not _is_code_ident(head_m.group(0)):
        return None
    idx = head_m.end()
    limit = len(body)
    first_open: int | None = None
    links = 0
    while idx < limit:
        if body[idx] in "([":
            if first_open is None:
                first_open = idx + 1
            res = _scan_balanced_group(body, idx, body[idx], budget)
            if res is None:
                return None
            idx, closed = res
            links += 1
            if not closed:
                return first_open, idx
        elif body.startswith(("?.", "::", "->"), idx):
            seg_m = _IDENT_RE.match(body, idx + 2)
            if not seg_m or not _is_code_ident(seg_m.group(0)):
                return None
            idx = seg_m.end()
            links += 1
        elif body[idx] == ".":
            seg_m = _IDENT_RE.match(body, idx + 1)
            if not seg_m or not _is_code_ident(seg_m.group(0)):
                return None
            idx = seg_m.end()
            links += 1
        else:
            break
    if links == 0:
        return None
    if first_open is None and idx - v0 > 100:
        return None
    if idx < limit and body[idx] not in _CODE_END_BOUNDARY:
        return None
    return (first_open if first_open is not None else idx), idx


def read_yaml_anchor_or_tag(body: str, v0: int) -> int:
    """Advance v0 past up to two YAML &anchor or !tag prefixes, returning new index.

    Example: read_yaml_anchor_or_tag("password: &pw !secret val", 10) -> 22
    """
    pos = v0
    for _ in range(2):
        match = _YAML_ANCHOR_TAG_RE.match(body, pos)
        if not match:
            break
        pos = skip_ws(body, match.end())
    return pos


def read_pgpass(body: str) -> tuple[int, int] | None:
    """Return the password (start, end) span of a .pgpass line, or None.

    Example: read_pgpass("localhost:5432:db:usr:hunter2") -> (22, 29)
    """
    if body.lstrip(" \t").startswith("#") or "://" in body:
        return None
    trimmed = body.rstrip(" \t")
    match = _PGPASS_RE.match(trimmed)
    if not match:
        return None
    host = match.group(1).replace(r"\:", ":").replace(r"\\", "\\")
    port = match.group(2).replace(r"\:", ":").replace(r"\\", "\\")
    db_name = match.group(3).replace(r"\:", ":").replace(r"\\", "\\")
    user = match.group(4).replace(r"\:", ":").replace(r"\\", "\\")
    password = match.group(5)
    if not _PG_HOST_RE.fullmatch(host):
        return None
    if not _PG_DB_RE.fullmatch(db_name) or not _PG_USER_RE.fullmatch(user):
        return None
    if host != "*" and not _PG_IPV4_RE.fullmatch(host):
        if not any(ch.isalpha() for ch in host):
            return None
    if port != "*" and not 1 <= int(port) <= 65535:
        return None
    if not password or is_placeholder(password):
        return None
    if password.lower() in NON_SECRET_WORDS:
        return None
    return match.span(5)


def read_table_cells(
    body: str, delim: str, min_hits: int
) -> list[tuple[int, int]] | None:
    """Split a CSV or Markdown pipe row into cell (start, end) spans, or None.

    Example: read_table_cells("| a | b |", "|", 2) -> [(1, 4), (5, 8)]
    """
    if delim not in body:
        return None
    if delim == ",":
        spans: list[tuple[int, int]] = []
        pos = 0
        limit = len(body)
        while True:
            match = _CSV_CELL_RE.match(body, pos)
            if not match:
                return None
            spans.append(match.span())
            if match.end() == limit:
                return spans if len(spans) >= 2 else None
            pos = match.end() + 1
    pipes = [match.end() - 1 for match in _PIPE_RE.finditer(body)]
    if len(pipes) < min_hits:
        return None
    spans = []
    if body[: pipes[0]].strip():
        spans.append((0, pipes[0]))
    for idx in range(len(pipes) - 1):
        spans.append((pipes[idx] + 1, pipes[idx + 1]))
    if body[pipes[-1] + 1 :].strip():
        spans.append((pipes[-1] + 1, len(body)))
    return spans if len(spans) >= 2 else None


def clean_table_label(raw: str) -> str:
    """Strip Markdown emphasis, quotes, and trailing colon from a table label.

    Example: clean_table_label("**Password:**") -> "Password"
    """
    text = raw.strip()
    for wrap in ("**", "__", "*", "_", "`", '"', "'"):
        width = len(wrap)
        while len(text) >= 2 * width and text.startswith(wrap) and text.endswith(wrap):
            text = text[width:-width].strip()
    return text.rstrip(":").strip()


def _find_xml_content_end(
    body: str,
    c0: int,
    token: str,
    no_close: dict[object, object],
    budget: LineBudget,
) -> int:
    """Find the closing '<' or ']]>' of XML content, counting only real chars read.

    Example: _find_xml_content_end("<p>abc</p>", 3, "<", {}, b) -> 6
    """
    cache_key = ("xml_next", token)
    cached = no_close.get(cache_key)
    if isinstance(cached, tuple) and cached[0] <= c0 <= cached[1]:
        return cached[1] if cached[1] < len(body) else -1
    limit = min(len(body), c0 + budget.remaining() + 1)
    found = body.find(token, c0, limit)
    if found == -1:
        budget.touch(limit - c0)
        if limit == len(body):
            no_close[cache_key] = (c0, limit)
        return -1
    budget.touch(found - c0 + len(token))
    no_close[cache_key] = (c0, found)
    return found


def read_xml_secret(
    body: str,
    lt: int,
    no_close: dict[object, object],
    budget: LineBudget,
) -> tuple[int, int, str, int] | None:
    """Read an inline XML secret tag at lt, counting only characters really read.

    Example: read_xml_secret("<password>Secret99</password>", 0, {}, b) -> (10, 18, "SECRET", 29)
    """
    match = _XML_OPEN_RE.match(body, lt)
    if not match:
        budget.touch(1)
        return None
    tag = match.group(1)
    v0 = match.end()
    limit = len(body)
    budget.touch(v0 - lt)
    ok, is_pw, is_phr, is_aws = classify_name(tag.split(":", 1)[-1])
    if not ok:
        return None
    if body.startswith("<![CDATA[", v0):
        c0 = v0 + 9
        budget.touch(9)
        c1 = _find_xml_content_end(body, c0, "]]>", no_close, budget)
        aft = 3
    else:
        c0 = v0
        c1 = _find_xml_content_end(body, c0, "<", no_close, budget)
        aft = 0
    if c1 == -1:
        return None
    close_tag = f"</{tag}"
    if not body.startswith(close_tag, c1 + aft):
        budget.touch(min(len(close_tag), limit - (c1 + aft)))
        return None
    close_pos = skip_ws(body, c1 + aft + len(close_tag))
    budget.touch(min(limit, close_pos + 1) - (c1 + aft))
    if close_pos >= limit or body[close_pos] != ">":
        return None
    raw = body[c0:c1]
    val = raw.strip()
    min_len = 4 if is_pw else 8
    if not val or is_command_substitution(val) or len(val) < min_len:
        return None
    if is_safe_value(val, quoted=False, is_phrase=is_phr):
        return None
    start = c0 + len(raw) - len(raw.lstrip(" \t"))
    end = c0 + len(raw.rstrip(" \t"))
    kind = "AWS" if is_aws else "SECRET"
    return start, end, kind, close_pos + 1


def read_auth_tuple(
    body: str, start: int, no_close: dict[object, object], budget: LineBudget
) -> tuple[int, int, int] | None:
    """Read an auth=(user, 'password') tuple at start, returning (start, end, after) or None.

    Example: read_auth_tuple("auth=('bob', 'Pass99')", 5, {}, b) -> (14, 20, 22)
    """
    limit = len(body)
    close_ch = ")" if body[start] == "(" else "]"
    idx = skip_ws(body, start + 1)
    first_q = read_quoted(
        body, idx, allow_bt=False, no_close=no_close, budget=budget
    )
    if first_q is not None:
        idx = skip_ws(body, first_q[2])
    else:
        while idx < limit and body[idx] not in ", \t\r\n)]":
            idx += 1
        idx = skip_ws(body, idx)
    if idx >= limit or body[idx] != ",":
        return None
    second_q = read_quoted(
        body, skip_ws(body, idx + 1), allow_bt=False, no_close=no_close, budget=budget
    )
    if second_q is None:
        return None
    val = body[second_q[0] : second_q[1]]
    if len(val) < 4 or is_command_substitution(val) or is_safe_value(val, quoted=True):
        return None
    aft = skip_ws(body, second_q[2])
    next_pos = aft + 1 if aft < limit and body[aft] == close_ch else second_q[2]
    return second_q[0], second_q[1], next_pos


def find_brace_end(
    lines: list[str], line_idx: int, col: int, budget: LineBudget
) -> tuple[int, int]:
    """Find the (line_index, column) matching an opening '{' within the line budget.

    Example: find_brace_end(['{"a": 1}'], 0, 0, b) -> (0, 8)
    """
    depth = 1
    in_str: str | None = None
    col += 1
    while line_idx < len(lines) and depth > 0:
        line = lines[line_idx]
        start_col = col
        limit = min(len(line), start_col + budget.remaining() + 1)
        while col < limit and depth > 0:
            ch = line[col]
            if in_str is not None:
                if ch == "\\" and col + 1 < limit:
                    col += 2
                else:
                    if ch == in_str:
                        in_str = None
                    col += 1
            else:
                if ch in ('"', "'"):
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                col += 1
        if not budget.touch(col - start_col):
            return len(lines), 0
        if depth == 0:
            return line_idx, col
        line_idx += 1
        col = 0
    return len(lines), 0


def skip_key_wrap(body: str, start: int, end: int) -> tuple[int, str]:
    """Skip matching quotes at any backslash depth or Markdown emphasis around a key.

    Example: skip_key_wrap('**Password:** x', 2, 10) -> (10, '**')
    """
    if start == 0 or body[start - 1] not in "\"'`*_":
        return end, ""
    if body[start - 1] in ('"', "'"):
        qch = body[start - 1]
        back = start - 2
        while back >= 0 and body[back] == "\\":
            back -= 1
        bs = start - 2 - back
        delim = ("\\" * bs) + qch
        if body.startswith(delim, end):
            return end + len(delim), ""
    if body[start - 1] == "`" and body.startswith("`", end):
        return end + 1, ""
    for emph in ("**", "__", "*", "_"):
        width = len(emph)
        if start >= width and body[start - width : start] == emph:
            if body.startswith(emph, end):
                return end + width, ""
            return end, emph
    return end, ""


def _read_yaml_list(
    lines: list[str],
    j: int,
    key_ind: int,
    info: tuple[bool, bool, bool],
    line_budgets: list[LineBudget],
    failed: list[bool],
) -> tuple[list[str], int] | None:
    """Read a YAML dash-list under a secret key, returning (redacted_lines, next_index).

    Example: _read_yaml_list(['password:\\n', '- Secret99\\n'], 1, 0, info, budgets, [False, False])
    """
    is_pw, is_phr, is_aws = info
    min_len = 4 if is_pw else 8
    lbl = "AWS" if is_aws else "SECRET"
    n_lines = len(lines)
    if j >= n_lines:
        return None
    b0, _ = split_eol(lines[j])
    s0 = b0.lstrip(" \t")
    ind0 = len(b0) - len(s0)
    if ind0 < key_ind or not s0.startswith("- ") or _YAML_MAP_RE.match(s0[2:].lstrip(" \t")):
        return None
    items: list[str] = []
    while j < n_lines:
        bj, ej = split_eol(lines[j])
        sj = bj.lstrip(" \t")
        if not sj or len(bj) - len(sj) != ind0 or not sj.startswith("- "):
            break
        if _YAML_MAP_RE.match(sj[2:].lstrip(" \t")):
            break
        if failed[j] or not line_budgets[j].touch(len(bj)):
            items.append(TOO_COMPLEX_MARKER + ej)
            failed[j] = True
            j += 1
            continue
        raw = sj[2:]
        lead_len = len(raw) - len(raw.lstrip(WS_CHARS))
        val_start = read_yaml_anchor_or_tag(raw, lead_len)
        if val_start >= len(raw.rstrip(WS_CHARS)):
            val_start = lead_len
        prefix_part = raw[:val_start]
        vr = raw[val_start:].strip()
        if len(vr) >= 2 and vr[0] == vr[-1] and vr[0] in ('"', "'"):
            quote = vr[0]
            inner = vr[1:-1]
        else:
            quote = ""
            inner = vr
        ok = (
            len(inner) >= min_len
            and not is_command_substitution(inner)
            and not is_safe_value(inner, quoted=bool(quote), is_phrase=is_phr)
        )
        if ok:
            items.append(f"{bj[:ind0]}- {prefix_part}{quote}[removed: {lbl}]{quote}{ej}")
        else:
            items.append(lines[j])
        j += 1
    return (items, j) if items else None


def _yaml_block_stops(
    ind: int, key_ind: int, blk_ind: int | None, is_blk: bool, trimmed: str
) -> bool:
    """Return True if a YAML continuation line ends the current scalar block.

    Example: _yaml_block_stops(0, 0, None, False, "host: db") -> True
    """
    if blk_ind is None:
        if ind <= key_ind:
            return True
        if not is_blk:
            if trimmed.startswith("#") or _YAML_MAP_RE.match(trimmed):
                return True
            if trimmed.startswith("- ") and ":" in trimmed:
                return True
        return False
    if ind < blk_ind:
        return True
    if not is_blk and (_YAML_MAP_RE.match(trimmed) or trimmed.startswith("#")):
        return True
    return False


def _collect_yaml_block_lines(
    lines: list[str],
    j: int,
    key_ind: int,
    is_blk: bool,
    line_budgets: list[LineBudget],
) -> tuple[list[tuple[str, str, int, int, bool]], int]:
    """Collect indented YAML continuation lines under a key and return (rows, next_idx).

    Example: _collect_yaml_block_lines(['k:\\n', '  v\\n'], 1, 0, False, budgets)
    """
    n_lines = len(lines)
    collected: list[tuple[str, str, int, int, bool]] = []
    blk_ind: int | None = None
    while j < n_lines:
        bj, ej = split_eol(lines[j])
        sj = bj.lstrip(" \t")
        if not sj:
            if not is_blk:
                break
            collected.append((bj, ej, -1, -1, False))
            j += 1
            continue
        ind = len(bj) - len(sj)
        trimmed = sj.rstrip(" \t")
        if _yaml_block_stops(ind, key_ind, blk_ind, is_blk, trimmed):
            break
        if blk_ind is None:
            blk_ind = ind
        exhausted = not line_budgets[j].touch(len(bj))
        collected.append((bj, ej, ind, len(bj.rstrip(" \t")), exhausted))
        j += 1
        if not is_blk and len(trimmed) >= 2 and trimmed[0] == trimmed[-1]:
            if trimmed[0] in ('"', "'"):
                break
    while collected and collected[-1][2] == -1:
        collected.pop()
        j -= 1
    return collected, j


def read_yaml_multiline(
    lines: list[str],
    j: int,
    key_ind: int,
    is_blk: bool,
    info: tuple[bool, bool, bool],
    line_budgets: list[LineBudget],
    failed: list[bool],
) -> tuple[list[str], int] | None:
    """Read a YAML list, next-line scalar, or block scalar under a secret key.

    Example: read_yaml_multiline(['password:\\n', '  hunter2\\n'], 1, 0, False, info, b, f)
    """
    if not is_blk:
        list_res = _read_yaml_list(lines, j, key_ind, info, line_budgets, failed)
        if list_res is not None:
            return list_res
    is_pw, is_phr, is_aws = info
    min_len = 4 if is_pw else 8
    lbl = "AWS" if is_aws else "SECRET"
    collected, next_j = _collect_yaml_block_lines(lines, j, key_ind, is_blk, line_budgets)
    non_empty = [item for item in collected if item[2] != -1]
    if not non_empty:
        return None
    joined = "\n".join(item[0][item[2] : item[3]] for item in non_empty).strip()
    is_q = (
        len(non_empty) == 1
        and len(joined) >= 2
        and joined[0] == joined[-1]
        and joined[0] in ('"', "'")
    )
    unwrapped = joined[1:-1] if is_q else joined
    if is_command_substitution(unwrapped) or len(unwrapped) < min_len:
        return None
    if is_safe_value(unwrapped, quoted=is_q, is_phrase=is_phr):
        return None
    out: list[str] = []
    for offset, (bj, ej, v0, v1, exhausted) in enumerate(collected):
        if exhausted or failed[j + offset]:
            failed[j + offset] = True
            out.append(TOO_COMPLEX_MARKER + ej)
        elif v0 == -1:
            out.append(bj + ej)
        elif len(non_empty) == 1 and is_q:
            out.append(f"{bj[: v0 + 1]}[removed: {lbl}]{bj[v1 - 1 :]}{ej}")
        else:
            out.append(f"{bj[:v0]}[removed: {lbl}]{bj[v1:]}{ej}")
    return out, next_j


def _is_bare_assignment(text: str) -> bool:
    """Return True if text looks like an unquoted key=value assignment.

    Example: _is_bare_assignment("DB_HOST=db1") -> True
    """
    eq_pos = text.find("=")
    if eq_pos <= 0:
        return False
    lhs = text[:eq_pos]
    rhs = text[eq_pos + 1 :]
    if not rhs or all(ch == "=" for ch in rhs):
        return False
    return _IDENT_RE.fullmatch(lhs) is not None


def read_next_line_secret(
    lines: list[str],
    j: int,
    key_ind: int,
    info: tuple[bool, bool, bool],
    line_budgets: list[LineBudget],
    failed: list[bool],
) -> tuple[list[str], int] | None:
    """Read a standalone secret value on the line immediately after 'Name:'.

    Example: read_next_line_secret(['Password:\\n', 'Secret99\\n'], 1, 0, info, b, f)
    """
    if j >= len(lines) or failed[j]:
        return None
    bj, ej = split_eol(lines[j])
    sj = bj.lstrip(" \t")
    if not sj:
        return None
    ind = len(bj) - len(sj)
    if ind != key_ind:
        return None
    trimmed = sj.rstrip(" \t")
    if trimmed.startswith(("#", "- ", "```", "---", "|")) or _YAML_MAP_RE.match(trimmed):
        return None
    if len(trimmed) >= 2 and trimmed[0] == trimmed[-1] and trimmed[0] in ('"', "'", "`"):
        wrap = trimmed[0]
        unwrapped = trimmed[1:-1]
    else:
        wrap = ""
        unwrapped = trimmed
    if not unwrapped or any(ch.isspace() for ch in unwrapped):
        return None
    if not wrap and _is_bare_assignment(unwrapped):
        return None
    is_pw, is_phr, is_aws = info
    min_len = 4 if is_pw else 8
    if len(unwrapped) < min_len or not has_digit_or_mixed_letters(unwrapped):
        return None
    if is_command_substitution(unwrapped):
        return None
    if is_safe_value(unwrapped, quoted=bool(wrap), is_phrase=is_phr, code_q=(wrap == "`")):
        return None
    if not line_budgets[j].touch(len(bj)):
        failed[j] = True
        return [TOO_COMPLEX_MARKER + ej], j + 1
    lbl = "AWS" if is_aws else "SECRET"
    trail = bj[ind + len(trimmed) :]
    return [f"{bj[:ind]}{wrap}[removed: {lbl}]{wrap}{trail}{ej}"], j + 1
