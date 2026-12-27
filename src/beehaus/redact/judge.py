"""Classifiers that judge secret names, harmless values, templates, and paths."""

from __future__ import annotations

import base64
import functools
import re

from .words import (
    NON_SECRET_WORDS,
    PLACEHOLDER_ALLOWED_WORDS,
    PLACEHOLDER_LITERALS,
    PLACEHOLDER_SECRET_WORDS,
    PROSE_SUFFIXES,
    UI_MESSAGE_STARTERS,
    UI_MESSAGE_WORDS,
    active_secret_names,
    secret_names_signature,
)

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_DIGIT_PASSWORD_RE = re.compile(r"[0-9]{6,}")
_NAME_SPLIT_RE = re.compile(r"[_.\s'-]+|(?<=[a-z0-9])(?=[A-Z])")
_INNER_SYMBOL_RE = re.compile(r"[A-Za-z][!$%^&*#][A-Za-z]")
_PLAIN_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_CSS_VAR_RE = re.compile(r"^--[A-Za-z][A-Za-z0-9_-]{1,80}$")
_SELF_REF_RE = re.compile(r"^[a-z_#./:-]+$")
_SEMVER_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?$")
_PATH_RE = re.compile(r"^(?:/|\./|\.\./|~/)[A-Za-z0-9_./~-]+$")
_REL_PATH_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+$")
_PLAIN_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_SHELL_DEFAULT_RE = re.compile(
    r"\$\{[A-Za-z_][A-Za-z0-9_]{0,80}:?[-=]([^{}\r\n]{0,200})\}"
)
_PH_WRAP_RE = re.compile(
    r"^(?:<[^<>\r\n]{1,120}>"
    r"|\$\{[^}\r\n]{1,120}\}"
    r"|\$(?:[A-Z_][A-Z0-9_]{0,120}|[a-z_][a-z0-9_]{0,120}))$"
)
_TMPL_MUSTACHE_RE = re.compile(r"^\{\{[^}\r\n]{1,120}\}\}$")
_TMPL_ERB_RE = re.compile(r"^<%[=-]?[^%\r\n]{1,120}%>$")
_TMPL_PRINTF_RE = re.compile(
    r"^%\([A-Za-z_][A-Za-z0-9_.-]{0,80}\)[#0 +-]*\d*(?:\.\d+)?[a-zA-Z]$"
)
_TMPL_BRACE_RE = re.compile(
    r"^\{([A-Za-z0-9_][A-Za-z0-9_.\[\]-]{0,80})(?::[^}\r\n]{1,20})?\}$"
)
_TMPL_WIN_RE = re.compile(r"^%([A-Za-z_][A-Za-z0-9_]{0,80})%$")
_YOUR_MY_RE = re.compile(r"^(?:your|my)(?:[_-][A-Za-z]+)+$", re.IGNORECASE)
_CODE_EXPR_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_.]*"
    r"(?:\([^)\r\n]{0,200}\)?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\([^)\r\n]{0,120}\))?)*"
    r"|\[[^\]\r\n]{1,120}\](?:\.[A-Za-z_][A-Za-z0-9_]*|\[[^\]\r\n]{1,120}\])*)"
    r"|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)$"
)
_GTYPE_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_.]*\[[A-Za-z0-9_., |?\[\]]{1,120}\]"
    r"|[A-Za-z_][A-Za-z0-9_.:]*<[A-Za-z0-9_., |?<>]{1,120}>)$"
)
_SHELL_HEAD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,40}")
_B64_CHARS_RE = re.compile(r"[A-Za-z0-9+/=_-]+")
_TOKEN_PREFIX_RE = re.compile(r"[A-Za-z0-9]{1,12}[_.-]")
_CALL_NON_SETTERS = frozenset(
    (
        "get read load fetch find prompt ask hash check verify validate "
        "delete remove clear revoke has is parse format encode decode "
        "gen generate create make new test show print log"
    ).split()
)


def split_eol(line: str) -> tuple[str, str]:
    """Split a line into its body without newline characters and its line ending."""
    body = line.rstrip("\r\n")
    return body, line[len(body) :]


def skip_ws(text: str, index: int) -> int:
    """Advance index past ASCII spaces and tabs in text."""
    limit = len(text)
    while index < limit and text[index] in " \t":
        index += 1
    return index


def is_hex40(value: str) -> bool:
    """Return True if value is a lowercase 40-character hexadecimal git hash."""
    return _HEX40_RE.fullmatch(value) is not None


def _char_class(ch: str) -> int:
    """Map one character to an uppercase, lowercase, digit, or other class."""
    if ch.isupper():
        return 0
    if ch.islower():
        return 1
    if ch.isdigit():
        return 2
    return 3


def case_transitions(segment: str) -> int:
    """Return the highest character-class transition count among underscore parts."""
    worst = 0
    for part in segment.split("_"):
        prev = -1
        transitions = 0
        for ch in part:
            cls = _char_class(ch)
            if prev != -1 and cls != prev:
                transitions += 1
            prev = cls
        if transitions > worst:
            worst = transitions
    return worst


def is_template(value: str) -> bool:
    """Return True if value is a template placeholder like {{ name }} or %NAME%."""
    text = value.strip()
    if not text or len(text) > 128:
        return False
    if _TMPL_MUSTACHE_RE.fullmatch(text) or _TMPL_ERB_RE.fullmatch(text):
        return True
    if _TMPL_PRINTF_RE.fullmatch(text):
        return True
    bm = _TMPL_BRACE_RE.fullmatch(text)
    if bm:
        parts = [p for p in re.split(r"[.\[\]-]+", bm.group(1)) if p]
        return all(case_transitions(p) <= 2 for p in parts)
    wm = _TMPL_WIN_RE.fullmatch(text)
    if wm:
        return case_transitions(wm.group(1)) <= 2
    return False


def _is_harmless_default(default: str) -> bool:
    """Return True if the default in '${NAME:-default}' is empty, a word or another variable."""
    bare = default.strip("\"' \t")
    if len(bare) < 4 or bare.startswith("$") or bare.lower() in NON_SECRET_WORDS:
        return True
    return is_placeholder(bare)


def is_placeholder(value: str) -> bool:
    """Return True if value is empty, redacted, repeated, template, or placeholder."""
    text = value.strip()
    if not text or "[removed:" in text:
        return True
    first = text[0].lower()
    if all(ch.lower() == first for ch in text[:64]):
        if all(ch.lower() == first for ch in text):
            return True
    default = _SHELL_DEFAULT_RE.fullmatch(text)
    if default is not None:
        return _is_harmless_default(default.group(1))
    if _PH_WRAP_RE.fullmatch(text) or is_template(text):
        return True
    if text.lower() in PLACEHOLDER_LITERALS:
        return True
    if _YOUR_MY_RE.fullmatch(text):
        tail = [part.lower() for part in re.split(r"[_-]+", text)][1:]
        if tail and all(word in PLACEHOLDER_ALLOWED_WORDS for word in tail):
            return any(word in PLACEHOLDER_SECRET_WORDS for word in tail)
    return False


def token_is_placeholder(raw: str) -> bool:
    """Return True if a provider-prefixed token body is actually a placeholder."""
    if is_placeholder(raw):
        return True
    for sep in (":", " "):
        if sep in raw and is_placeholder(raw.split(sep, 1)[1]):
            return True
    idx = 0
    for _ in range(3):
        match = _TOKEN_PREFIX_RE.match(raw[idx:])
        if not match:
            break
        idx += match.end()
        tail = raw[idx:]
        if not tail:
            continue
        if is_placeholder(tail):
            return True
        if "." in tail and all(is_placeholder(part) for part in tail.split(".")):
            return True
    return False


def is_plain_identifier(value: str) -> bool:
    """Return True if value is a low-entropy variable or dotted attribute name."""
    text = value.strip()
    if not text or len(text) > 100 or not _PLAIN_IDENT_RE.fullmatch(text):
        return False
    return all(case_transitions(seg) <= 2 for seg in text.split("."))


def is_plain_relative_path(value: str) -> bool:
    """Return True if value is a relative path made of plain words (e.g. bin/run.sh)."""
    if "/" not in value or len(value) > 256 or not _REL_PATH_RE.fullmatch(value):
        return False
    parts = [part for part in re.split(r"[/.-]+", value) if part]
    if not parts:
        return False
    for part in parts:
        if case_transitions(part) > 2:
            return False
        has_u = any(ch.isupper() for ch in part)
        has_l = any(ch.islower() for ch in part)
        has_d = any(ch.isdigit() for ch in part)
        if has_u and has_l and has_d:
            return False
    return True


def _is_css_custom_prop(text: str) -> bool:
    """Return True if text is a CSS custom property name like --bg-color."""
    if not _CSS_VAR_RE.fullmatch(text):
        return False
    parts = [part for part in text[2:].split("-") if part]
    if not parts:
        return False
    for part in parts:
        if case_transitions(part) > 2:
            return False
        has_u = any(ch.isupper() for ch in part)
        has_l = any(ch.islower() for ch in part)
        has_d = any(ch.isdigit() for ch in part)
        if has_u and has_l and has_d:
            return False
    return True


def _is_compact_type_union(text: str) -> bool:
    """Return True if text is a compact type union like string|null or str|None."""
    if "|" not in text or len(text) > 120:
        return False
    parts = text.split("|")
    if len(parts) < 2 or any(not p for p in parts):
        return False
    has_known = False
    for part in parts:
        low = part.lower().rstrip("?[]")
        if low in NON_SECRET_WORDS:
            has_known = True
        elif not (_GTYPE_RE.fullmatch(part) or is_plain_identifier(part)):
            return False
    return has_known


def is_code_value(value: str) -> bool:
    """Return True if value looks like a keyword, number, type hint, or code lookup."""
    text = value.strip()
    if not text:
        return True
    if len(text) > 256:
        return False
    low = text.lower()
    if low in NON_SECRET_WORDS or low.rstrip("?[]*.") in NON_SECRET_WORDS:
        return True
    bare = text[:-1] if text.endswith(".") and not text.endswith("..") else text
    if _PLAIN_NUMBER_RE.fullmatch(bare):
        return True
    if _GTYPE_RE.fullmatch(bare) or _is_compact_type_union(bare):
        return True
    if not _CODE_EXPR_RE.fullmatch(text):
        return False
    if "(" not in text and "[" not in text and len(text) > 100:
        return False
    head = text.split("(", 1)[0].split("[", 1)[0]
    return all(case_transitions(seg) <= 2 for seg in head.split("."))


def is_shell_backtick_command(inner: str) -> bool:
    """Return True if backtick-wrapped text looks like a shell command invocation."""
    text = inner.strip()
    if not text:
        return False
    for operator in ("$(", "|", "&&", "||", ";"):
        if operator in text:
            return True
    if text.startswith(("/", "./", "../", "~/")):
        return True
    parts = text.split(None, 1)
    if len(parts) <= 1 or not parts[0].isascii():
        return False
    head = parts[0]
    if head.startswith(("/", "./", "../", "~/")):
        return True
    return _SHELL_HEAD_RE.fullmatch(head) is not None


def is_command_substitution(value: str) -> bool:
    """Return True if value starts with a shell command substitution."""
    text = value.lstrip()
    if text.startswith("$("):
        return True
    if not text.startswith("`"):
        return False
    if len(text) >= 2 and text.endswith("`"):
        inner = text[1:-1]
    else:
        inner = text[1:]
    return is_shell_backtick_command(inner)


def _is_ui_validation_message(text: str) -> bool:
    """Return True if text is a lowercase multi-word UI validation message."""
    words = text.split()
    if len(words) < 3:
        return False
    if not all(word.islower() or word.isdigit() for word in words):
        return False
    msg_hits = sum(1 for word in words if word in UI_MESSAGE_WORDS)
    return msg_hits >= 2 or words[0] in UI_MESSAGE_STARTERS


def _is_plain_path(text: str) -> bool:
    """Return True if text is a normal filesystem path with low-entropy segments."""
    if len(text) > 512 or not _PATH_RE.fullmatch(text):
        return False
    parts = [part for part in re.split(r"[/.-]+", text.lstrip("~")) if part]
    return all(case_transitions(part) <= 2 for part in parts)


def has_mixed_letters_in_word(value: str) -> bool:
    """Return True if value has mixed uppercase and lowercase inside a single word."""
    has_u = any(ch.isupper() for ch in value)
    has_l = any(ch.islower() for ch in value)
    if not (has_u and has_l):
        return False
    for raw_part in re.split(r"[-_./:]+", value):
        part = raw_part.rstrip("?!,;:")
        if not part:
            continue
        pu = any(ch.isupper() for ch in part)
        pl = any(ch.islower() for ch in part)
        if pu and pl:
            if not (part.isalpha() and part[0].isupper() and part[1:].islower()):
                return True
    return False


def has_digit_or_mixed_letters(value: str) -> bool:
    """Return True if value holds a digit or mixed letter case inside a word."""
    if any(ch.isdigit() for ch in value):
        return True
    return has_mixed_letters_in_word(value)


def _has_long_mixed_run(value: str) -> bool:
    """Return True if value has a contiguous run of 20 or more mixed-case letters."""
    for run in value.split("_"):
        if len(run) >= 20:
            if any(ch.isupper() for ch in run) and any(ch.islower() for ch in run):
                return True
    return False


def _value_holds_secret_word(value: str) -> bool:
    """Return True if a variable-name value contains a whole secret word."""
    names = active_secret_names()
    words = [
        part.lower()
        for chunk in value.split("_")
        if chunk
        for part in _CAMEL_RE.split(chunk)
        if part
    ]
    if not words:
        return False
    exact = (
        set(names["password_words"])
        | set(names["phrase_words"])
        | set(names["single_words"])
    )
    key_prefixes = names["key_prefixes"]
    for idx, word in enumerate(words):
        if word in exact or word == "getpass":
            return True
        if word.endswith("key") and word[:-3] in key_prefixes:
            return True
        if idx + 1 < len(words) and word in key_prefixes and words[idx + 1] == "key":
            return True
    return False


def _is_code_identifier_name(value: str) -> bool:
    """Return True if value looks like snake_case or camelCase with >= 3-letter parts."""
    if not value or not value.isascii() or not all(ch.isalpha() or ch == "_" for ch in value):
        return False
    stripped = value.strip("_")
    if not stripped or "__" in stripped:
        return False
    if "_" in stripped:
        parts = stripped.split("_")
        if any(len(part) < 3 for part in parts):
            return False
        return (
            all(part.islower() for part in parts)
            or all(part.isupper() for part in parts)
            or all(part[0].isupper() and part[1:].islower() for part in parts)
        )
    if len(stripped) < 3:
        return False
    if stripped.islower() or stripped.isupper():
        return True
    if stripped[0].isupper() and stripped[1:].islower():
        return True
    parts = _CAMEL_RE.split(stripped)
    if len(parts) < 2 or any(len(part) < 3 for part in parts):
        return False
    first = parts[0]
    if not (first.islower() or (first[0].isupper() and first[1:].islower())):
        return False
    return all(part[0].isupper() and part[1:].islower() for part in parts[1:])


def is_safe_code_var_value(value: str, *, is_pw: bool) -> bool:
    """Return True if an unquoted letters/underscores RHS after '=' is a variable name."""
    if not _is_code_identifier_name(value):
        return False
    if _has_long_mixed_run(value):
        return False
    if not is_pw:
        return True
    return _value_holds_secret_word(value)


def repeats_own_name(clean_id: str, val: str) -> bool:
    """Return True if val harmlessly repeats its own field name (e.g. doc anchors)."""
    key_leaf = clean_id.rsplit(".", 1)[-1].lstrip("_").lower()
    if len(key_leaf) < 3:
        return False
    if any(ch.isdigit() for ch in val) or has_mixed_letters_in_word(val):
        return False
    vlow = val.strip().lower()
    if not _SELF_REF_RE.fullmatch(vlow):
        return False
    if vlow.lstrip("_") == key_leaf or vlow.startswith(key_leaf + "#"):
        return True
    parts = [p for p in re.split(r"[#./:-]+", vlow) if p]
    if parts.count(key_leaf) >= 2:
        return True
    sub_parts = [p for p in re.split(r"[#./:_-]+", vlow) if p]
    return sub_parts.count(key_leaf) >= 2 and "#" in vlow


def is_safe_value(
    value: str,
    *,
    quoted: bool,
    is_prose: bool = False,
    is_phrase: bool = False,
    code_q: bool = False,
) -> bool:
    """Return True if a candidate value is harmless and should not be redacted."""
    text = value.strip()
    if is_placeholder(text):
        return True
    if not quoted and text.endswith(".") and not text.endswith(".."):
        if is_placeholder(text[:-1]):
            return True
    if (not quoted or code_q) and is_code_value(text):
        return True
    if quoted and text.lower() in NON_SECRET_WORDS:
        return True
    if not is_phrase and _is_css_custom_prop(text):
        return True
    if _SEMVER_RE.fullmatch(text):
        return True
    if text.startswith(("http://", "https://")) and "@" not in text:
        return True
    if _is_plain_path(text):
        return True
    if not is_phrase and _is_ui_validation_message(text):
        return True
    if is_prose and not quoted and text.isascii() and text.isalpha() and text.islower():
        return text in NON_SECRET_WORDS or text.endswith(PROSE_SUFFIXES)
    return False


def decode_base64_ascii(value: str) -> str | None:
    """Decode base64 or urlsafe base64 to printable ASCII text, or return None."""
    if len(value) > 4096 or len(value) % 4 == 1:
        return None
    if not _B64_CHARS_RE.fullmatch(value):
        return None
    padded = (value + "=" * ((4 - len(value) % 4) % 4)).encode("ascii")
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8")
        except Exception:
            continue
        if decoded and all(32 <= ord(ch) <= 126 or ch == "\t" for ch in decoded):
            return decoded
    return None


def is_digit_password(clean_id: str, value: str) -> bool:
    """Return True for six or more digits after a name that ends with a password word."""
    if not _DIGIT_PASSWORD_RE.fullmatch(value):
        return False
    words = [part.lower() for part in _NAME_SPLIT_RE.split(clean_id) if part]
    return bool(words) and _has_password_word(words[-1:], words[-1], active_secret_names())


def has_inner_symbol(value: str) -> bool:
    """Return True if a symbol stands between two letters, as in 'p@ss!word'."""
    return _INNER_SYMBOL_RE.search(value) is not None


def looks_like_random_word(value: str) -> bool:
    """Return True for one word of eight or more characters with a digit and mixed letters."""
    if len(value) < 8 or not any(ch.isdigit() for ch in value):
        return False
    return has_mixed_letters_in_word(value)


def _has_password_word(
    base: list[str],
    spaced: str,
    names: dict[str, frozenset[str] | tuple[str, ...]],
) -> bool:
    """Return True if normalized name words indicate a password or passphrase."""
    for phrase in names["multi_pw"]:
        if phrase in spaced:
            return True
    for word in base:
        if word in names["password_words"]:
            return True
        if word.startswith("pwd") or word.endswith("pwd"):
            return True
        if any(sub in word for sub in names["glued_pw"]):
            return True
    return False


def _has_secret_word(
    base: list[str],
    names: dict[str, frozenset[str] | tuple[str, ...]],
) -> bool:
    """Return True if normalized name words indicate a non-password secret."""
    key_prefixes = names["key_prefixes"]
    for word in base:
        if word in names["single_words"]:
            return True
        if any(sub in word for sub in names["glued_extra"]):
            return True
        if word.endswith("key") and word[:-3] in key_prefixes:
            return True
        if "token" in word and not word.endswith("tokens") and "tokeniz" not in word:
            return True
        if word.endswith("pass") and word not in names["non_pass"]:
            return True
    for idx in range(len(base) - 1):
        if base[idx] in key_prefixes and base[idx + 1] == "key":
            return True
    return False


_LAST_SECRET_SIG: tuple[tuple[str, int, int], ...] = ()


@functools.lru_cache(maxsize=2048)
def _classify_name_cached(raw_name: str) -> tuple[bool, bool, bool, bool]:
    """Classify a field name against the active SECRET_NAMES table."""
    text = raw_name.strip()
    if not text:
        return False, False, False, False
    if text.lower() == "_auth":
        return True, False, False, False
    names = active_secret_names()
    words = [
        part.lower()
        for chunk in re.split(r"[_.\s'-]+", text)
        if chunk
        for part in _CAMEL_RE.split(chunk)
        if part
    ]
    base = [word.rstrip("0123456789") or word for word in words]
    if not base:
        return False, False, False, False
    joined = "".join(base)
    if any(sub in joined for sub in names["counting"]):
        return False, False, False, False
    if any(word in names["non_mods"] for word in base):
        return False, False, False, False
    if base[-1] in names["non_last"]:
        return False, False, False, False
    is_aws = text.lower() in names["aws_names"]
    spaced = " ".join(base)
    is_phr = any(w in names["phrase_words"] for w in base) or any(
        pair in spaced for pair in names["phrase_pairs"]
    )
    is_pw = is_phr or _has_password_word(base, spaced, names)
    if is_pw or _has_secret_word(base, names):
        return True, is_pw, is_phr, is_aws
    return False, False, False, False


def classify_name(raw_name: str) -> tuple[bool, bool, bool, bool]:
    """Classify a field name as (is_secret, is_password, is_phrase, is_aws)."""
    global _LAST_SECRET_SIG
    sig = secret_names_signature(active_secret_names())
    if sig != _LAST_SECRET_SIG:
        _classify_name_cached.cache_clear()
        _LAST_SECRET_SIG = sig
    return _classify_name_cached(raw_name)


def classify_secret_call(clean_id: str) -> tuple[bool, bool, bool, bool]:
    """Classify a setter or dotted secret method call name (e.g. set_password, .password)."""
    has_dot = "." in clean_id
    leaf = clean_id.rsplit(".", 1)[-1].lstrip("_")
    if not leaf:
        return False, False, False, False
    words = [
        part.lower()
        for chunk in re.split(r"[_-]+", leaf)
        if chunk
        for part in _CAMEL_RE.split(chunk)
        if part
    ]
    if not words:
        return False, False, False, False
    if words[0] in ("set", "with") and len(words) >= 2:
        return classify_name("_".join(words[1:]))
    if has_dot and not leaf.lower().startswith("get") and words[0] not in _CALL_NON_SETTERS:
        return classify_name(leaf)
    return False, False, False, False


def trim_value_end(text: str, start: int, end: int, *, is_prose: bool = False) -> int:
    """Trim unbalanced trailing punctuation, quotes, and delimiters from a value span."""
    if end <= start or text[end - 1] not in ",;:)]}\"'`.":
        return end
    bal = {
        close_ch: text.count(close_ch, start, end) - text.count(open_ch, start, end)
        for open_ch, close_ch in ("()", "[]", "{}")
    }
    qct = {quote: text.count(quote, start, end) for quote in ('"', "'", "`")}
    ect = {quote: text.count("\\" + quote, start, end) for quote in ('"', "'")}
    while end > start:
        ch = text[end - 1]
        if ch in ",;":
            end -= 1
        elif ch == ":" and end - start >= 2 and text[end - 2] in ")]}":
            end -= 1
        elif ch == "." and (
            is_prose or (end - start >= 2 and text[end - 2] in "`\"')]} ")
        ):
            end -= 1
        elif bal.get(ch, 0) > 0:
            bal[ch] -= 1
            end -= 1
        elif end - start >= 2 and ect.get(ch, 0) == 1 and text[end - 2] == "\\":
            ect[ch] = 0
            qct[ch] -= 1
            end -= 2
        elif qct.get(ch, 0) % 2 == 1:
            qct[ch] -= 1
            end -= 1
        else:
            break
    return end
