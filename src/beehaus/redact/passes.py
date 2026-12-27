"""Redaction passes for private key blocks, web addresses, auth headers, and cookies."""

from __future__ import annotations

import re

from .judge import (
    decode_base64_ascii,
    has_digit_or_mixed_letters,
    is_command_substitution,
    is_placeholder,
    split_eol,
    trim_value_end,
)
from .words import (
    AUTH_PROSE_SCHEMES,
    KNOWN_AUTH_SCHEMES,
    NON_SECRET_WORDS,
    WS_CHARS,
    LineBudget,
    fail_line_if_over,
)

# Pass 1: Private key blocks (forward-only, handles inline and > quoted cut-offs).
_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 -]{0,40} )?PRIVATE KEY(?: [A-Z0-9]{1,20})?-----"
)
_PEM_END_RE = re.compile(
    r"-----END (?:[A-Z0-9 -]{0,40} )?PRIVATE KEY(?: [A-Z0-9]{1,20})?-----"
)
_PEM_HDR_RE = re.compile(
    r"^(?:Proc-Type|DEK-Info|Encryption|Comment|Version|Armor|Hash|"
    r"Charset|MessageID):[ \t]+\S",
    re.IGNORECASE,
)
_PEM_B64_L = re.compile(r"^[A-Za-z0-9+/]{16,128}={0,2}$")
_PEM_B64_S = re.compile(r"^[A-Za-z0-9+/]{4,15}={0,2}$")
_PEM_CRC = re.compile(r"^=[A-Za-z0-9+/]{4}$")
_PEM_IEOL = re.compile(r"(?:\\\\r\\\\n|\\\\n|\\r\\n|\\n)")
_QPREF_RE = re.compile(r"^[ \t]*(?:>[ \t]*)+")

# Pass 2: Web addresses (secret webhooks, bot URLs, and scheme://creds@host).
_SLACK_WH_RE = re.compile(
    r"(?i)((?:https?://)?hooks\.slack(?:-gov)?\.com/services/)([A-Za-z0-9/_-]{10,})"
)
_DISCORD_WH_RE = re.compile(
    r"(?i)((?:https?://)?(?:(?:canary|ptb)\.)?discord(?:app)?\.com"
    r"/api(?:/v\d+)?/webhooks/)(\d{10,30}/[A-Za-z0-9_-]{16,})"
)
_TG_URL_RE = re.compile(
    r"(?i)((?:https?://)?api\.telegram\.org/(?:file/)?bot)([^/\s\"'<>?#]{12,})"
)
_SCHEME_CH = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
)

# Pass 4: Auth headers (Bearer/Basic and any Authorization scheme) and Cookie headers.
_AUTH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<scheme>Bearer|Basic)[ \t]+"
    r"(?P<val>[A-Za-z0-9._~+/=-]{4,})"
)
_AUTH_PRE_RE = re.compile(
    r"(?i)authorization(?:\\*[\"'])?[ \t]*[:=](?:[ \t]*\\*[\"'])?[ \t]*$"
)
_AUTH_HDR_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<hdr>(?:Proxy-)?Authorization)"
    r"(?P<sep>(?:\\*[\"'])?[ \t]*[:=](?:[ \t]*\\*[\"'])?[ \t]*)"
    r"(?P<scheme>[A-Za-z][A-Za-z0-9_.-]{0,31})[ \t]+"
)
_PORT_SLASH_RE = re.compile(r"\d{1,5}/")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_~-]+$")
_COOKIE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<hdr>(?:Set-)?Cookie)"
    r"(?P<sep>(?:\\*[\"'])?[ \t]*:[ \t]*(?:\\*[\"'])?)"
)


def is_key_data_line(text: str) -> bool:
    """Return True if a line looks like PEM header, base64 key body, or PGP CRC."""
    stripped = text.strip()
    if not stripped:
        return False
    if _PEM_HDR_RE.match(stripped) or _PEM_CRC.fullmatch(stripped):
        return True
    if _PEM_B64_L.fullmatch(stripped):
        if len(stripped) >= 24:
            return True
        return any(ch.isupper() or ch.isdigit() or ch in "+/=" for ch in stripped)
    if not _PEM_B64_S.fullmatch(stripped):
        return False
    if "=" in stripped:
        return True
    has_upper = any(ch.isupper() for ch in stripped)
    has_other = any(ch.islower() or ch.isdigit() for ch in stripped)
    return has_upper and has_other


def _redact_inline_pems(body: str) -> tuple[str, bool]:
    """Redact one or more PEM key blocks on a single line, returning (text, open_block)."""
    if "PRIVATE KEY" not in body:
        return body, False
    out: list[str] = []
    col = 0
    limit = len(body)
    while col < limit:
        begin = _PEM_BEGIN_RE.search(body, col)
        if not begin:
            break
        out.append(body[col : begin.start()])
        out.append("[removed: PRIVATE_KEY]")
        next_begin = _PEM_BEGIN_RE.search(body, begin.end())
        lim = next_begin.start() if next_begin else limit
        end_match = _PEM_END_RE.search(body, begin.end(), lim)
        if end_match:
            col = end_match.end()
            continue
        pos = begin.end()
        end_pos = -1
        blanks = 0
        while pos < lim:
            ieol = _PEM_IEOL.match(body, pos, lim)
            if not ieol:
                break
            s0 = ieol.end()
            s1 = s0
            while s1 < lim and body[s1] not in ('"', "'", "\\"):
                s1 += 1
            chunk = body[s0:s1]
            if is_key_data_line(chunk):
                pos = s1
                end_pos = s1
                blanks = 0
            elif not chunk.strip() and blanks == 0:
                pos = s1
                blanks = 1
            else:
                break
        if end_pos == -1 and next_begin is None:
            return "".join(out), True
        col = end_pos if end_pos != -1 else begin.end()
    out.append(body[col:])
    return "".join(out), False


def pass_private_keys(
    lines: list[str], line_budgets: list[LineBudget], failed: list[bool]
) -> None:
    """Redact multi-line, inline, and quote-prefixed private key blocks in place."""
    if "PRIVATE KEY" not in "".join(lines):
        return
    in_block = False
    blank: tuple[int, str, str] | None = None
    for idx, line in enumerate(lines):
        if failed[idx]:
            continue
        body, eol = split_eol(line)
        if fail_line_if_over(lines, failed, idx, eol, line_budgets[idx], len(line)):
            blank = None
            continue
        if not in_block:
            if "PRIVATE KEY" in body:
                redacted, in_block = _redact_inline_pems(body)
                lines[idx] = redacted + eol
            continue
        qm = _QPREF_RE.match(body)
        qpref = qm.group(0) if qm else ""
        inner = body[qm.end() :] if qm else body
        end_match = _PEM_END_RE.search(body) if "PRIVATE KEY" in body else None
        if end_match or is_key_data_line(inner):
            if blank is not None:
                lines[blank[0]] = blank[1] + "[removed: PRIVATE_KEY]" + blank[2]
            if end_match:
                red_after, in_block = _redact_inline_pems(body[end_match.end() :])
            else:
                red_after = ""
                in_block = True
            blank = None
            lines[idx] = qpref + "[removed: PRIVATE_KEY]" + red_after + eol
        elif "PRIVATE KEY" in body and _PEM_BEGIN_RE.search(body):
            redacted, in_block = _redact_inline_pems(body)
            blank = None
            lines[idx] = redacted + eol
        elif not inner.strip() and blank is None:
            blank = (idx, qpref, eol)
        else:
            in_block = False
            blank = None


def _sub_slack_webhook(match: re.Match[str]) -> str:
    """Replace the secret path suffix of a Slack webhook URL."""
    segs = [seg for seg in match.group(2).split("/") if seg]
    if not segs or is_placeholder(segs[-1]):
        return match.group(0)
    return f"{match.group(1)}[removed: SLACK_WEBHOOK]"


def _sub_discord_webhook(match: re.Match[str]) -> str:
    """Replace the secret token of a Discord webhook URL."""
    token_part = match.group(2).split("/", 1)[-1]
    if is_placeholder(token_part):
        return match.group(0)
    return f"{match.group(1)}[removed: DISCORD_WEBHOOK]"


def _sub_telegram_url(match: re.Match[str]) -> str:
    """Replace the bot token inside a Telegram Bot API URL."""
    raw = match.group(2)
    val = raw.rstrip(",;)]}")
    if not val or is_placeholder(val):
        return match.group(0)
    if ":" in val:
        token = val.split(":", 1)[1]
        ok = bool(token) and not is_placeholder(token)
    else:
        ok = len(val) >= 16 and any(ch.isdigit() for ch in val)
    if not ok:
        return match.group(0)
    return f"{match.group(1)}[removed: TELEGRAM]{raw[len(val) :]}"


def _first_char_index(text: str, limit: int, chars: str) -> int:
    """Return the lowest index below limit of any character in chars, or limit."""
    best = limit
    for ch in chars:
        found = text.find(ch, 0, best)
        if found != -1:
            best = found
    return best


def _find_userpass_at(
    scheme: str,
    region: str,
    rest: str,
    first_colon: int,
    scan_end: int,
    budget: LineBudget,
) -> tuple[bool, int | None]:
    """Find rightmost '@' for user:pass URL creds in O(N); return (decided, at_pos)."""
    user = region[:first_colon]
    if any(ch in user for ch in "/?#@"):
        return False, None
    check_port = scheme.lower() in ("http", "https") and "." in user
    if check_port and _PORT_SLASH_RE.match(region, first_colon + 1):
        return False, None
    cur = scan_end
    lo = first_colon + 2
    while cur > lo:
        at_pos = region.rfind("@", lo, cur)
        if at_pos == -1:
            break
        cur = at_pos
        if region[at_pos - 1] == "/" or at_pos + 1 >= len(rest):
            if not budget.touch(1):
                return True, None
            continue
        if rest[at_pos + 1] in "/?#":
            if not budget.touch(1):
                return True, None
            continue
        if check_port and at_pos - (first_colon + 1) <= 5:
            if region[first_colon + 1 : at_pos].isdigit():
                continue
        password = region[first_colon + 1 : at_pos]
        if is_placeholder(password) and (not user or is_placeholder(user)):
            return True, None
        return True, at_pos
    return False, None


def _find_token_only_at(
    region: str, rest: str, tok_end: int, budget: LineBudget
) -> int | None:
    """Find rightmost '@' for token-only URL credentials in strictly O(N) time."""
    tok_end = _first_char_index(region, tok_end, "/?#")
    if tok_end < 21:
        return None
    first_alpha = -1
    first_digit = -1
    for idx in range(tok_end):
        ch = region[idx]
        if first_alpha == -1 and ch.isalpha():
            first_alpha = idx
        elif first_digit == -1 and ch.isdigit():
            first_digit = idx
        if first_alpha != -1 and first_digit != -1:
            break
    if first_alpha == -1 or first_digit == -1:
        return None
    min_at = max(20, first_alpha + 1, first_digit + 1)
    cur = tok_end
    while cur > min_at:
        at_pos = region.rfind("@", min_at, cur)
        if at_pos == -1:
            break
        cur = at_pos
        if region[at_pos - 1] == "/" or at_pos + 1 >= len(rest):
            if not budget.touch(1):
                return None
            continue
        if rest[at_pos + 1] in "/?#":
            if not budget.touch(1):
                return None
            continue
        if at_pos <= 128 and is_placeholder(region[:at_pos]):
            continue
        return at_pos
    return None


def _find_url_cred_end(scheme: str, rest: str, budget: LineBudget) -> int | None:
    """Return the index of '@' ending user:pass or token-only URL credentials."""
    if "@" not in rest:
        return None
    first_at = rest.find("@")
    slash_after = rest.find("/", first_at + 1)
    q_start = (slash_after if slash_after != -1 else first_at) + 1
    qmark = rest.find("?", q_start)
    if qmark != -1 and (slash_after != -1 or "=" in rest[qmark + 1 :]):
        region = rest[:qmark]
    else:
        region = rest
    first_rem = region.find("[removed:")
    scan_end = len(region) if first_rem == -1 else min(len(region), first_rem + 8)
    first_colon = region.find(":", 0, scan_end)
    if first_colon != -1:
        decided, found = _find_userpass_at(
            scheme, region, rest, first_colon, scan_end, budget
        )
        if decided or budget.is_exhausted():
            return found
        tok_end = first_colon
    else:
        tok_end = scan_end
    return _find_token_only_at(region, rest, tok_end, budget)


def _redact_url_creds(text: str, budget: LineBudget) -> str:
    """Redact user:password and token-only credentials inside scheme://...@host URLs."""
    parts: list[str] = []
    last = 0
    pos = 0
    limit = len(text)
    while pos < limit:
        sep = text.find("://", pos)
        if sep == -1:
            break
        s0 = sep
        while s0 > pos and text[s0 - 1] in _SCHEME_CH and sep - s0 < 16:
            s0 -= 1
        scheme = text[s0:sep]
        a0 = sep + 3
        if len(scheme) < 2 or not scheme[0].isalpha():
            pos = a0
            continue
        if s0 > 0 and text[s0 - 1] in _SCHEME_CH:
            pos = a0
            continue
        idx = a0
        while idx < limit and text[idx] not in " \t\r\n\"'<>":
            if text[idx] == "\\" and idx + 1 < limit and text[idx + 1] in ('"', "'"):
                break
            idx += 1
        rest = text[a0 : trim_value_end(text, a0, idx)]
        pos = idx
        at_pos = _find_url_cred_end(scheme, rest, budget)
        if budget.is_exhausted():
            return text
        if at_pos is not None:
            parts.append(text[last:a0])
            parts.append("[removed: URL_CRED]")
            last = a0 + at_pos
    if not parts:
        return text
    parts.append(text[last:])
    return "".join(parts)


def pass_urls(
    lines: list[str], line_budgets: list[LineBudget], failed: list[bool]
) -> None:
    """Redact webhook URLs, Telegram bot URLs, and URL credentials line by line."""
    joined = "".join(lines)
    low_all = joined.lower()
    has_slack = "hooks.slack" in low_all
    has_discord = "discord" in low_all and "webhooks/" in low_all
    has_tg = "api.telegram.org" in low_all
    has_creds = "://" in joined and "@" in joined
    if not (has_slack or has_discord or has_tg or has_creds):
        return
    for idx, line in enumerate(lines):
        if failed[idx]:
            continue
        body, eol = split_eol(line)
        if not body:
            continue
        budget = line_budgets[idx]
        out = body
        low = body.lower() if (has_slack or has_discord or has_tg) else ""
        if has_slack and "hooks.slack" in low:
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _SLACK_WH_RE.sub(_sub_slack_webhook, out)
        if has_discord and "discord" in low and "webhooks/" in low:
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _DISCORD_WH_RE.sub(_sub_discord_webhook, out)
        if has_tg and "api.telegram.org" in low:
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _TG_URL_RE.sub(_sub_telegram_url, out)
        if has_creds and "://" in out and "@" in out:
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _redact_url_creds(out, budget)
            if fail_line_if_over(lines, failed, idx, eol, budget):
                continue
        if out != body:
            lines[idx] = out + eol


def _is_valid_auth_secret(scheme: str, val: str, after_auth: bool) -> bool:
    """Return True if a Bearer or Basic token value should be redacted."""
    if scheme == "BASIC":
        dec = decode_base64_ascii(val)
        if not dec:
            return False
        if ":" in dec:
            return True
        if not after_auth or len(val) < 12:
            return False
        if any(ch.isdigit() for ch in val) or "=" in val:
            return True
        has_upper = any(ch.isupper() for ch in val)
        has_lower = any(ch.islower() for ch in val)
        return has_upper and has_lower
    if val.lower() in NON_SECRET_WORDS:
        return False
    if after_auth and len(val) >= 8:
        return True
    return len(val) >= 16 and any(ch.isdigit() for ch in val)


def _redact_auth_headers(text: str) -> str:
    """Redact Bearer and Basic authentication tokens."""
    parts: list[str] = []
    last = 0
    pos = 0
    while True:
        match = _AUTH_RE.search(text, pos)
        if not match:
            break
        pos = match.end()
        scheme = match.group("scheme").upper()
        val = match.group("val").rstrip(",;)]}")
        if not val or is_placeholder(val):
            continue
        window = text[max(last, match.start() - 32) : match.start()]
        after_auth = _AUTH_PRE_RE.search(window) is not None
        if _is_valid_auth_secret(scheme, val, after_auth):
            parts.append(text[last : match.start("val")])
            parts.append(f"[removed: {scheme}]")
            last = match.start("val") + len(val)
    if not parts:
        return text
    parts.append(text[last:])
    return "".join(parts)


def _find_header_delim(text: str, start: int, sep: str) -> str | None:
    """Return the enclosing quote delimiter (at any backslash depth) around a header."""
    stripped = sep.rstrip(WS_CHARS)
    if stripped and stripped[-1] in ('"', "'"):
        qch = stripped[-1]
        back = len(stripped) - 2
        while back >= 0 and stripped[back] == "\\":
            back -= 1
        return ("\\" * (len(stripped) - 2 - back)) + qch
    if start > 0 and text[start - 1] in ('"', "'"):
        qch = text[start - 1]
        back = start - 2
        while back >= 0 and text[back] == "\\":
            back -= 1
        return ("\\" * (start - 2 - back)) + qch
    return None


def _scan_to_delim(
    text: str,
    v0: int,
    qd: str | None,
    no_close: dict[str, int],
    budget: LineBudget,
) -> int:
    """Scan forward from v0 to EOL or closing quote delimiter qd with linear caching."""
    limit = len(text)
    if qd is None:
        return limit
    if v0 < no_close.get(qd, -1):
        return limit
    idx = v0
    bs_len = len(qd) - 1
    qch = qd[-1]
    max_scan = min(limit, v0 + budget.remaining() + 1)
    while idx < max_scan and text[idx] not in "\r\n":
        if bs_len == 0 and text[idx] == "\\" and idx + 1 < limit:
            idx += 2
            continue
        if bs_len == 0 and text[idx] == qch:
            budget.touch(idx - v0 + 1)
            return idx
        if bs_len > 0 and text[idx] == qch:
            back = idx - 1
            while back >= v0 and text[back] == "\\":
                back -= 1
            if idx - 1 - back == bs_len:
                budget.touch(idx - v0 + 1)
                return idx - bs_len
        idx += 1
    budget.touch(idx - v0)
    if idx >= limit:
        no_close[qd] = limit
    return idx


def _is_generic_auth_val(val: str) -> bool:
    """Return True if a known-scheme Authorization credential should be redacted."""
    if not val or is_placeholder(val) or is_command_substitution(val):
        return False
    if val.lower() in NON_SECRET_WORDS:
        return False
    if len(val) < 4:
        return False
    if len(val) < 8 and val.isascii() and val.isalpha() and val.islower():
        return False
    return True


def _is_unknown_auth_val(val: str, *, is_proxy: bool) -> bool:
    """Return True if an unknown-scheme Authorization value looks like a real token."""
    if not _is_generic_auth_val(val):
        return False
    if any(ch.isspace() for ch in val):
        return False
    if not is_proxy and len(val) < 16:
        return False
    return has_digit_or_mixed_letters(val)


def _redact_any_auth_headers(text: str, budget: LineBudget) -> str:
    """Redact Authorization headers using known or high-signal unknown schemes."""
    parts: list[str] = []
    last = 0
    pos = 0
    limit = len(text)
    no_close: dict[str, int] = {}
    while pos < limit:
        match = _AUTH_HDR_RE.search(text, pos)
        if not match:
            break
        scheme_low = match.group("scheme").lower()
        is_proxy = match.group("hdr").lower() == "proxy-authorization"
        v0 = match.end()
        pos = v0
        if scheme_low in ("bearer", "basic") or scheme_low in AUTH_PROSE_SCHEMES:
            continue
        qd = _find_header_delim(text, match.start(), match.group("sep"))
        end_bound = _scan_to_delim(text, v0, qd, no_close, budget)
        if budget.is_exhausted():
            return text
        if v0 >= end_bound or text.startswith(("{{", "<%"), v0):
            continue
        tok_end = v0
        while tok_end < end_bound and text[tok_end] not in " \t":
            tok_end += 1
        known = scheme_low in KNOWN_AUTH_SCHEMES
        first_tok = text[v0:tok_end]
        eq_pos = first_tok.find("=")
        has_kv = (
            known
            and eq_pos > 0
            and eq_pos + 1 < len(first_tok)
            and first_tok[eq_pos + 1] != "="
        )
        val_end = end_bound if has_kv else tok_end
        val = text[v0:val_end].rstrip(",;)]}") if qd is None else text[v0:val_end].strip()
        ok = _is_generic_auth_val(val) if known else _is_unknown_auth_val(val, is_proxy=is_proxy)
        if not ok:
            pos = val_end
            continue
        parts.append(text[last:v0])
        parts.append("[removed: AUTH]")
        last = v0 + len(val) if qd is None else val_end
        pos = last
    if not parts:
        return text
    parts.append(text[last:])
    return "".join(parts)


def _redact_cookie_segment(seg: str) -> str:
    """Redact the value of a single name=value cookie segment."""
    if "=" not in seg:
        return seg
    name_part, val_part = seg.split("=", 1)
    cname = name_part.strip()
    if not cname or not _COOKIE_NAME_RE.fullmatch(cname):
        return seg
    if name_part.endswith((" ", "\t")) and val_part.startswith((" ", "\t")):
        if cname.lower() in NON_SECRET_WORDS:
            return seg
    stripped = val_part.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ('"', "'"):
        quote = stripped[0]
        inner = stripped[1:-1]
    else:
        quote = ""
        inner = stripped
    if not inner:
        return seg
    if len(inner) > 1 and is_placeholder(inner):
        return seg
    if len(inner) == 1 and inner in "*xX":
        return seg
    lead = val_part[: len(val_part) - len(val_part.lstrip(WS_CHARS))]
    trail = val_part[len(val_part.rstrip(WS_CHARS)) :]
    return f"{name_part}={lead}{quote}[removed: COOKIE]{quote}{trail}"


def _redact_cookie_headers(text: str, budget: LineBudget) -> str:
    """Redact Cookie and Set-Cookie header values while preserving attributes."""
    parts: list[str] = []
    last = 0
    pos = 0
    limit = len(text)
    no_close: dict[str, int] = {}
    while pos < limit:
        match = _COOKIE_RE.search(text, pos)
        if not match:
            break
        hdr = match.group("hdr").lower()
        v0 = match.end()
        qd = _find_header_delim(text, match.start(), match.group("sep"))
        idx = _scan_to_delim(text, v0, qd, no_close, budget)
        if budget.is_exhausted():
            return text
        raw_val = text[v0:idx]
        pos = idx
        if "=" not in raw_val:
            continue
        segs = raw_val.split(";")
        if hdr == "set-cookie":
            rep = ";".join([_redact_cookie_segment(segs[0]), *segs[1:]])
        else:
            rep = ";".join(_redact_cookie_segment(seg) for seg in segs)
        if rep != raw_val:
            parts.append(text[last:v0])
            parts.append(rep)
            last = idx
    if not parts:
        return text
    parts.append(text[last:])
    return "".join(parts)


def pass_headers_cookies(
    lines: list[str], line_budgets: list[LineBudget], failed: list[bool]
) -> None:
    """Redact Authorization (any scheme) and Cookie/Set-Cookie headers line by line."""
    low_all = "".join(lines).lower()
    has_bb = "bearer" in low_all or "basic" in low_all
    has_auth = "authorization" in low_all
    has_cookie = "cookie" in low_all
    if not (has_bb or has_auth or has_cookie):
        return
    for idx, line in enumerate(lines):
        if failed[idx]:
            continue
        body, eol = split_eol(line)
        if not body:
            continue
        low = body.lower()
        budget = line_budgets[idx]
        out = body
        if has_bb and ("bearer" in low or "basic" in low):
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _redact_auth_headers(out)
        if has_auth and "authorization" in low:
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _redact_any_auth_headers(out, budget)
            if fail_line_if_over(lines, failed, idx, eol, budget):
                continue
        if has_cookie and "cookie" in (out.lower() if out != body else low):
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _redact_cookie_headers(out, budget)
            if fail_line_if_over(lines, failed, idx, eol, budget):
                continue
        if out != body:
            lines[idx] = out + eol
