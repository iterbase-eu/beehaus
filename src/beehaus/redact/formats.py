"""Table of provider key formats and linear unbounded-length key scanner."""

from __future__ import annotations

import re
import sys
from typing import NamedTuple

from .judge import is_hex40, is_placeholder, split_eol, token_is_placeholder
from .words import LineBudget, fail_line_if_over

_ALNUM = "[A-Za-z0-9]"
_ALNUM_ = "[A-Za-z0-9_]"
_ALNUM_DASH = "[0-9A-Za-z-]"
_UPPER_ALNUM = "[0-9A-Z]"
_HEX = "[0-9a-fA-F]"
_URL64 = "[A-Za-z0-9_-]"
_URL64_EQ = "[A-Za-z0-9_=-]"
_B64_URL = "[A-Za-z0-9+/=_-]"

_CHAR_RUN_RES: dict[str, re.Pattern[str]] = {
    cls: re.compile(cls + "+")
    for cls in (_ALNUM, _ALNUM_, _ALNUM_DASH, _UPPER_ALNUM, _HEX, _URL64, _URL64_EQ, _B64_URL)
}


class KeySpec(NamedTuple):
    """Describe one provider key format by prefix, charset, length, or plain pattern."""

    kind: str
    prefixes: tuple[str, ...]
    chars: str
    min_len: int
    example: str
    fixed_len: int | None = None
    pattern: str = ""
    prefix_is_re: bool = False


# Declarative provider key formats; only AWS and Google AIza keys have fixed lengths.
KEY_SPECS: tuple[KeySpec, ...] = (
    KeySpec(
        "ANTHROPIC",
        ("sk-ant-",),
        _URL64,
        16,
        "sk-ant-api03-" "AbCdEfGhIjKlMnOpQrStUvWx012345",
        pattern=r"(?:api\d{2}|admin\d{2}|oat\d{2}|sid\d{2}|[A-Za-z0-9]{1,20})-[A-Za-z0-9_-]{16,}",
    ),
    KeySpec(
        "OPENROUTER",
        ("sk-or-v1-",),
        _URL64,
        20,
        "sk-or-v1-" "0123456789abcdef0123456789abcdef01234567",
    ),
    KeySpec(
        "OPENAI",
        ("sk-proj-", "sk-svcacct-", "sk-admin-", "sk-live-", "sk-test-", "sk-none-"),
        _URL64,
        20,
        "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx01234567",
    ),
    KeySpec("OPENAI", ("sk-",), _ALNUM, 20, "sk-AbCdEfGhIjKlMnOpQrStUvWx012345"),
    KeySpec(
        "GITHUB",
        ("ghs_",),
        _URL64,
        1,
        "ghs_AbCdEf.01234567.AbCdEfGhIjKl",
        pattern=r"[A-Za-z0-9_-]{1,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}",
    ),
    KeySpec(
        "GITHUB",
        ("ghs_", "ghp_", "gho_", "ghu_", "ghr_"),
        _ALNUM,
        20,
        "ghp_1234567890AbCdEfGhIjKlMnOpQrStUv",
    ),
    KeySpec(
        "GITHUB",
        ("github_pat_",),
        _ALNUM_,
        22,
        "github_pat_11ABCDEFG0123456789_AbCdEfGhIjKlMn",
    ),
    KeySpec(
        "GITLAB",
        ("glpat-", "gloas-", "glrt-", "glptt-"),
        _URL64,
        20,
        "glpat-" "AbCdEfGhIjKlMnOpQrStUvWx01",
    ),
    KeySpec(
        "SLACK",
        ("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxo-"),
        _ALNUM_DASH,
        10,
        "xoxb-" "123456789012-123456789012-AbCdEfGhIjKlMnOp",
    ),
    KeySpec(
        "SLACK",
        ("xapp-",),
        _ALNUM,
        10,
        "xapp-" "1-A0123456789-1234567890-AbCdEfGhIjKl",
        pattern=r"\d-[A-Za-z0-9]{1,}-\d{1,}-[A-Za-z0-9]{10,}",
    ),
    KeySpec(
        "STRIPE",
        ("sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_"),
        _ALNUM,
        16,
        "sk_live_" "1234567890AbCdEfGhIjKlMnOp",
    ),
    KeySpec(
        "AWS",
        ("AKIA", "ASIA", "ABIA", "ACCA"),
        _UPPER_ALNUM,
        16,
        "AKIAIOSFODNN7EXAMPLE",
        fixed_len=16,
    ),
    KeySpec(
        "GOOGLE_API",
        ("AIza",),
        _URL64,
        35,
        "AIza" "SyAbCdEfGhIjKlMnOpQrStUvWxYz0123456",
        fixed_len=35,
    ),
    KeySpec("GOOGLE_API", ("AQ.",), _URL64, 20, "AQ.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
    KeySpec(
        "GOOGLE_OAUTH",
        ("GOCSPX-", "1//0"),
        _URL64,
        16,
        "GOCSPX-" "AbCdEfGhIjKlMnOpQrStUvWx0123",
    ),
    KeySpec(
        "SENDGRID",
        ("SG.",),
        _URL64,
        8,
        "SG." "AbCdEfGhIjKlMnOpQrStUv.0123456789AbCdEfGhIjKlMnOpQrStUvWxYz",
        pattern=r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{12,}",
    ),
    KeySpec(
        "DIGITALOCEAN",
        ("dop_v1_", "doo_v1_", "dor_v1_"),
        _ALNUM,
        20,
        "dop_v1_0123456789abcdef0123456789abcdef01234567",
    ),
    KeySpec("GROQ", ("gsk_",), _ALNUM, 20, "gsk_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEf"),
    KeySpec(
        "LINEAR",
        ("lin_api_", "lin_oauth_"),
        _ALNUM,
        20,
        "lin_api_" "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    ),
    KeySpec("NOTION", ("ntn_",), _ALNUM, 20, "ntn_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd"),
    KeySpec(
        "NOTION",
        ("secret_",),
        _ALNUM,
        40,
        "secret_" "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh",
    ),
    KeySpec("SUPABASE", ("sbp_",), _ALNUM, 20, "sbp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd"),
    KeySpec(
        "SUPABASE",
        ("sb_secret_",),
        _URL64,
        20,
        "sb_secret_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    ),
    KeySpec(
        "VERCEL",
        ("vcp_", "vci_", "vca_"),
        _URL64,
        20,
        "vcp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd",
    ),
    KeySpec(
        "CLOUDFLARE",
        ("cfut_", "cfat_", "cfk_"),
        _URL64,
        20,
        "cfut_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab",
    ),
    KeySpec(
        "TAILSCALE",
        ("tskey-",),
        _URL64,
        20,
        "tskey-auth-" "kAbCdEf0123-456789AbCdEfGhIjKlMnOp",
    ),
    KeySpec(
        "DOPPLER",
        ("dp.pt.", "dp.st."),
        _URL64,
        20,
        "dp.pt.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab",
        pattern=r"(?:[A-Za-z0-9_-]{1,}\.)?[A-Za-z0-9_-]{20,}",
    ),
    KeySpec(
        "SHOPIFY",
        ("shpat_", "shpss_", "shpca_", "shppa_"),
        _ALNUM,
        20,
        "shpat_" "0123456789abcdef0123456789abcdef",
    ),
    KeySpec(
        "SQUARE",
        ("sq0atp-", "sq0csp-"),
        _URL64,
        20,
        "sq0atp-" "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    ),
    KeySpec("MAILGUN", ("key-",), _HEX, 32, "key-" "0123456789abcdef0123456789abcdef"),
    KeySpec(
        "SENTRY",
        ("sntrys_", "sntryu_"),
        _B64_URL,
        20,
        "sntrys_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    ),
    KeySpec(
        "GRAFANA",
        ("glsa_", "glc_"),
        _B64_URL,
        20,
        "glsa_" "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab",
    ),
    KeySpec(
        "DATABRICKS",
        ("dapi",),
        _HEX,
        32,
        "dapi" "0123456789abcdef0123456789abcdef-2",
        pattern=r"[0-9a-fA-F]{32,}(?:-\d{1,})?",
    ),
    KeySpec(
        "ATLASSIAN",
        ("ATATT3",),
        _URL64_EQ,
        20,
        "ATATT3AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd",
    ),
    KeySpec("FIGMA", ("figd_",), _URL64, 20, "figd_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab"),
    KeySpec("FLY", ("fm2_",), _B64_URL, 20, "fm2_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd"),
    KeySpec(
        "FLY",
        ("FlyV1 ",),
        _B64_URL,
        16,
        "FlyV1 AbCdEfGhIjKlMnOpQrStUvWx",
        pattern=r"[A-Za-z0-9+/=_-]{16,}(?:,[A-Za-z0-9+/=_-]{16,}){0,}",
    ),
    KeySpec("REPLICATE", ("r8_",), _ALNUM, 20, "r8_" "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab"),
    KeySpec("XAI", ("xai-",), _URL64, 20, "xai-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd"),
    KeySpec("PERPLEXITY", ("pplx-",), _URL64, 20, "pplx-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab"),
    KeySpec(
        "AGE",
        ("AGE-SECRET-KEY-1",),
        _ALNUM,
        30,
        "AGE-SECRET-KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2T",
    ),
    KeySpec("NPM", ("npm_",), _ALNUM, 20, "npm_AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
    KeySpec("PYPI", ("pypi-",), _URL64, 20, "pypi-AgEIcHlwaS5vcmcCsyntheticTokenValue12345"),
    KeySpec("HUGGINGFACE", ("hf_",), _ALNUM, 20, "hf_AbCdEfGhIjKlMnOpQrStUvWxYz0123456"),
    KeySpec(
        "TELEGRAM",
        (r"\d{8,11}:",),
        _URL64,
        30,
        "123456789:" "AAH_AbCdEfGhIjKlMnOpQrStUvWxYz01234",
        prefix_is_re=True,
    ),
    KeySpec(
        "JWT",
        ("eyJ",),
        _URL64,
        4,
        "eyJhbGciOiJIUzI1NiJ9." "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
        pattern=r"[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{10,}",
    ),
    KeySpec("DOCKER", ("dckr_pat_",), _URL64, 20, "dckr_pat_" "AbCdEfGhIjKlMnOpQrStUvWxYz01"),
    KeySpec("RESEND", ("re_",), _URL64, 20, "re_Ab12Cd34Ef56Gh78Ij90Kl12"),
    KeySpec("NVIDIA", ("nvapi-",), _URL64, 20, "nvapi-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
)


def _spec_to_regex(spec: KeySpec) -> str:
    """Build a display/validation regex string from a declarative KeySpec row."""
    if spec.prefix_is_re:
        head = spec.prefixes[0]
    elif len(spec.prefixes) == 1:
        head = re.escape(spec.prefixes[0])
    else:
        head = "(?:" + "|".join(re.escape(p) for p in spec.prefixes) + ")"
    if spec.pattern:
        return head + spec.pattern
    quant = f"{{{spec.fixed_len}}}" if spec.fixed_len is not None else f"{{{spec.min_len},}}"
    return head + spec.chars + quant


KEY_FORMATS: tuple[tuple[str, str, str], ...] = tuple(
    (spec.kind, _spec_to_regex(spec), spec.example) for spec in KEY_SPECS
)

_TOKEN_CONT = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_ANSI_ESC_PREFIXES = ("\\x1b", "\\X1b", "\\033", "\\u001b", "\\u001B", "\\e")
_AWS_PAIR_RE = re.compile(
    r"(\[removed: AWS\][^\r\n]{0,40}?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
)
_GENERIC_PRE_RE = re.compile(r"[_-][A-Za-z0-9]{28}")
_GENERIC_HEAD_RE = re.compile(
    r"\b(?P<prefix>[A-Za-z][A-Za-z0-9]{0,11}(?:[_-][A-Za-z0-9]{1,8}){0,2})[_-]"
)
_ALNUM_RUN_RE = re.compile(r"[A-Za-z0-9]+")
_GENERIC_EXCL = frozenset(
    (
        "sha1 sha224 sha256 sha384 sha512 md5 blake2 blake2b blake2s blake3 "
        "crc32 toolu msg req call chatcmpl resp run thread file"
    ).split()
)


class _CompiledBranch(NamedTuple):
    """One compiled prefix branch ready for linear-time body matching."""

    branch_id: int
    kind: str
    run_re: re.Pattern[str]
    min_len: int
    fixed_len: int | None
    tail_re: re.Pattern[str] | None
    full_re: re.Pattern[str] | None = None


class _CompiledKeys(NamedTuple):
    """Compiled key prefix regex, lookup maps, and fast file-level prefilters."""

    prefix_re: re.Pattern[str]
    specs_by_prefix: dict[str, tuple[_CompiledBranch, ...]]
    regex_branches: tuple[tuple[re.Pattern[str], tuple[_CompiledBranch, ...]], ...]
    stem_groups: tuple[
        tuple[str, tuple[tuple[str, tuple[re.Pattern[str] | None, ...]], ...]], ...
    ]
    re_prefilters: tuple[tuple[str, re.Pattern[str]], ...]
    extra_re: re.Pattern[str] | None


def _branch_prefilter_re(pref: str, spec: KeySpec) -> re.Pattern[str] | None:
    """Build a fixed-length single-prefix regex so file prefilter stays strictly O(N)."""
    head = pref if spec.prefix_is_re else re.escape(pref)
    if spec.pattern and not spec.pattern.startswith(spec.chars + "{"):
        return None
    width = spec.fixed_len if spec.fixed_len is not None else spec.min_len
    return re.compile(head + f"{spec.chars}{{{width}}}")


def _build_stem_groups(
    lit_checks: dict[str, list[re.Pattern[str] | None]],
) -> tuple[tuple[str, tuple[tuple[str, tuple[re.Pattern[str] | None, ...]], ...]], ...]:
    """Group literal prefixes sharing a 3-char stem so file prefilter scans less text."""
    stem_counts: dict[str, int] = {}
    for pref in lit_checks:
        if len(pref) >= 3:
            stem = pref[:3]
            stem_counts[stem] = stem_counts.get(stem, 0) + 1
    grouped: dict[str, list[tuple[str, tuple[re.Pattern[str] | None, ...]]]] = {}
    for pref, checks in lit_checks.items():
        stem = pref[:3] if len(pref) >= 3 and stem_counts.get(pref[:3], 0) >= 2 else pref
        grouped.setdefault(stem, []).append((pref, tuple(checks)))
    return tuple((stem, tuple(items)) for stem, items in grouped.items())


def _build_prefix_regex(
    lit_branches: dict[str, list[_CompiledBranch]],
    lit_specs: dict[str, list[KeySpec]],
    re_prefixes: list[tuple[str, KeySpec]],
    extra_pats: list[str],
) -> re.Pattern[str]:
    """Build a first-char grouped prefix regex with fixed-length lookaheads."""
    by_ch: dict[str, list[tuple[int, str]]] = {}
    first_chars: set[str] = set()
    for pref, branches in lit_branches.items():
        first_chars.add(pref[0])
        la = ""
        if len(branches) == 1 and branches[0].tail_re is None and branches[0].full_re is None:
            sp = lit_specs[pref][0]
            width = sp.fixed_len if sp.fixed_len is not None else sp.min_len
            la = f"(?={sp.chars}{{{width}}})"
        by_ch.setdefault(pref[0], []).append((len(pref), re.escape(pref[1:]) + la))
    parts: list[str] = []
    for ch in sorted(by_ch):
        tails = [pat for _, pat in sorted(by_ch[ch], key=lambda item: item[0], reverse=True)]
        if len(tails) == 1:
            parts.append(re.escape(ch) + tails[0])
        else:
            parts.append(re.escape(ch) + "(?:" + "|".join(tails) + ")")
    for pref_re, sp in re_prefixes:
        first_chars |= set("0123456789")
        la = ""
        if not sp.pattern:
            width = sp.fixed_len if sp.fixed_len is not None else sp.min_len
            la = f"(?={sp.chars}{{{width}}})"
        parts.append(pref_re + la)
    if extra_pats:
        return re.compile("(?:" + "|".join(extra_pats + parts) + ")")
    escaped = "".join(re.escape(ch) for ch in sorted(first_chars - set("-^\\")))
    return re.compile(r"(?=[" + escaped + "])(?:" + "|".join(parts) + ")")


def _compile_key_specs(
    specs: tuple[KeySpec, ...],
    extra_rows: tuple[tuple[str, str, str], ...] = (),
) -> _CompiledKeys:
    """Compile KeySpec rows and any custom KEY_FORMATS rows into fast lookup tables."""
    lit_branches: dict[str, list[_CompiledBranch]] = {}
    lit_specs: dict[str, list[KeySpec]] = {}
    lit_checks: dict[str, list[re.Pattern[str] | None]] = {}
    re_prefixes: list[tuple[str, KeySpec]] = []
    regex_map: dict[str, list[_CompiledBranch]] = {}
    re_prefilters: list[tuple[str, re.Pattern[str]]] = []
    bid = 0
    for spec in specs:
        run_re = _CHAR_RUN_RES.get(spec.chars) or re.compile(spec.chars + "+")
        tail_re = re.compile(spec.pattern) if spec.pattern else None
        branch = _CompiledBranch(bid, spec.kind, run_re, spec.min_len, spec.fixed_len, tail_re)
        bid += 1
        for pref in spec.prefixes:
            if spec.prefix_is_re:
                re_prefixes.append((pref, spec))
                regex_map.setdefault(pref, []).append(branch)
                if ":" in pref and not spec.pattern:
                    width = spec.fixed_len if spec.fixed_len is not None else spec.min_len
                    re_prefilters.append((":", re.compile(f":{spec.chars}{{{width}}}")))
                else:
                    pf = _branch_prefilter_re(pref, spec) or re.compile(pref)
                    re_prefilters.append(("", pf))
            else:
                lit_branches.setdefault(pref, []).append(branch)
                lit_specs.setdefault(pref, []).append(spec)
                lit_checks.setdefault(pref, []).append(_branch_prefilter_re(pref, spec))
    extra_pats: list[str] = []
    for kind, pattern, _example in extra_rows:
        branch = _CompiledBranch(bid, kind, _ALNUM_RUN_RE, 0, None, None, re.compile(pattern))
        bid += 1
        extra_pats.append(pattern)
        regex_map.setdefault(pattern, []).append(branch)
    prefix_re = _build_prefix_regex(lit_branches, lit_specs, re_prefixes, extra_pats)
    specs_by_prefix = {k: tuple(v) for k, v in lit_branches.items()}
    regex_branches = tuple((re.compile(pat), tuple(v)) for pat, v in regex_map.items())
    extra_re = re.compile("(?:" + "|".join(extra_pats) + ")") if extra_pats else None
    return _CompiledKeys(
        prefix_re,
        specs_by_prefix,
        regex_branches,
        _build_stem_groups(lit_checks),
        tuple(re_prefilters),
        extra_re,
    )


_INIT_KEY_SPECS = KEY_SPECS
_INIT_KEY_FORMATS = KEY_FORMATS
_COMPILED_KEYS = _compile_key_specs(KEY_SPECS)
_CACHED_SPEC_PAIR: tuple[tuple[KeySpec, ...], tuple[tuple[str, str, str], ...]] = (
    KEY_SPECS,
    KEY_FORMATS,
)


def _active_key_tables() -> tuple[tuple[KeySpec, ...], tuple[tuple[str, str, str], ...]]:
    """Return active (KEY_SPECS, KEY_FORMATS), honoring monkeypatches on either module."""
    pkg = sys.modules.get("beehaus.redact")
    specs = KEY_SPECS
    fmts = KEY_FORMATS
    if pkg is not None:
        pkg_fmts = getattr(pkg, "KEY_FORMATS", _INIT_KEY_FORMATS)
        if pkg_fmts is not _INIT_KEY_FORMATS:
            fmts = pkg_fmts
        pkg_specs = getattr(pkg, "KEY_SPECS", _INIT_KEY_SPECS)
        if pkg_specs is not _INIT_KEY_SPECS:
            specs = pkg_specs
    return specs, fmts


def _get_key_specs() -> _CompiledKeys:
    """Return compiled key lookup tables, recompiling whenever KEY_SPECS/KEY_FORMATS change."""
    global _CACHED_SPEC_PAIR, _COMPILED_KEYS
    specs, fmts = _active_key_tables()
    if (specs, fmts) != _CACHED_SPEC_PAIR:
        base_set = set(_INIT_KEY_FORMATS)
        extra = tuple(row for row in fmts if row not in base_set)
        _COMPILED_KEYS = _compile_key_specs(specs, extra)
        _CACHED_SPEC_PAIR = (specs, fmts)
    return _COMPILED_KEYS


def _file_has_key_prefix(joined: str, keys: _CompiledKeys) -> bool:
    """Return True if joined text contains any candidate provider key prefix and tail."""
    for stem, entries in keys.stem_groups:
        if stem not in joined:
            continue
        for pref, checks in entries:
            if pref != stem and pref not in joined:
                continue
            for rx in checks:
                if rx is None or rx.search(joined) is not None:
                    return True
    for anchor, rx in keys.re_prefilters:
        if (not anchor or anchor in joined) and rx.search(joined) is not None:
            return True
    if keys.extra_re is not None and keys.extra_re.search(joined) is not None:
        return True
    return False


def _ends_with_ansi_color(body: str, start: int) -> bool:
    """Return True if an ANSI terminal SGR colour code ends immediately before start."""
    scan = start - 2
    floor = max(0, start - 36)
    while scan >= floor and body[scan] in "0123456789;:":
        scan -= 1
    if scan >= 0 and body[scan] == "\x9b":
        return True
    if scan >= 1 and body[scan] == "[":
        if body[scan - 1] == "\x1b":
            return True
        if body.endswith(_ANSI_ESC_PREFIXES, 0, scan):
            return True
    return False


def _valid_key_left_boundary(body: str, start: int) -> bool:
    """Return True if start is not glued to a letter/digit, allowing escapes and ANSI codes."""
    if start == 0:
        return True
    prev = body[start - 1]
    if not prev.isalnum():
        return True
    if prev in "nrt" and start >= 2 and body[start - 2] == "\\":
        return True
    if start >= 3 and body[start - 3] == "%":
        if body[start - 2] in _HEX_CHARS and body[start - 1] in _HEX_CHARS:
            return True
    if prev == "m" and _ends_with_ansi_color(body, start):
        return True
    return False


def _has_digit_and_mixed(payload: str) -> bool:
    """Return True if payload contains a digit, an uppercase letter, and a lowercase letter."""
    has_d = any(ch.isdigit() for ch in payload)
    has_u = any(ch.isupper() for ch in payload)
    has_l = any(ch.islower() for ch in payload)
    return has_d and has_u and has_l


def _exec_branch(
    body: str, prefix_end: int, branch: _CompiledBranch
) -> tuple[int | None, int]:
    """Execute one compiled key format branch, returning (end_or_None, first_run_end)."""
    if branch.full_re is not None:
        return prefix_end, prefix_end
    if branch.tail_re is not None:
        m_tail = branch.tail_re.match(body, prefix_end)
        if m_tail is not None:
            return m_tail.end(), m_tail.end()
        m_run = branch.run_re.match(body, prefix_end)
        return None, (m_run.end() if m_run else prefix_end)
    m_run = branch.run_re.match(body, prefix_end)
    if not m_run:
        return None, prefix_end
    run_end = m_run.end()
    run_len = run_end - prefix_end
    if branch.fixed_len is not None:
        if run_len < branch.fixed_len:
            return None, run_end
        return prefix_end + branch.fixed_len, run_end
    if run_len < branch.min_len:
        return None, run_end
    return run_end, run_end


def _match_key_branch(
    body: str,
    start: int,
    prefix_end: int,
    specs: tuple[_CompiledBranch, ...],
    fail_until: dict[int, int],
) -> tuple[int, int, str] | None:
    """Try each candidate branch at prefix_end and return (base_end, end, kind) or None."""
    limit = len(body)
    for spec in specs:
        if start < fail_until.get(spec.branch_id, -1):
            continue
        end, first_end = _exec_branch(body, prefix_end, spec)
        if end is not None:
            base_end = end
            if spec.fixed_len is None and end < limit and body[end] in "_-":
                while end < limit and body[end] in _TOKEN_CONT:
                    end += 1
            if end == limit or not body[end].isalnum():
                if spec.kind != "RESEND" or _has_digit_and_mixed(body[prefix_end:base_end]):
                    return base_end, end, spec.kind
        if first_end > fail_until.get(spec.branch_id, -1):
            fail_until[spec.branch_id] = first_end
    return None


def _lookup_matched_branches(
    tok: str, keys: _CompiledKeys
) -> tuple[_CompiledBranch, ...] | None:
    """Resolve the compiled branches for a matched prefix token."""
    specs = keys.specs_by_prefix.get(tok)
    if specs is not None:
        return specs
    for rx, branches in keys.regex_branches:
        if rx.fullmatch(tok) is not None:
            return branches
    return None


def _redact_key_formats_line(body: str, keys: _CompiledKeys) -> str:
    """Redact all provider key formats on a single line in strictly linear time."""
    parts: list[str] = []
    last = 0
    pos = 0
    limit = len(body)
    fail_until: dict[int, int] = {}
    search = keys.prefix_re.search
    while pos < limit:
        match = search(body, pos)
        if not match:
            break
        start = match.start()
        if not _valid_key_left_boundary(body, start):
            pos = start + 1
            continue
        specs = _lookup_matched_branches(match.group(0), keys)
        if specs is None:
            pos = start + 1
            continue
        res = _match_key_branch(body, start, match.end(), specs, fail_until)
        if res is None:
            pos = start + 1
            continue
        base_end, matched_end, matched_kind = res
        if not token_is_placeholder(body[start:base_end]):
            if not token_is_placeholder(body[start:matched_end]):
                parts.append(body[last:start])
                parts.append(f"[removed: {matched_kind}]")
                last = matched_end
        pos = matched_end
    if not parts:
        return body
    parts.append(body[last:])
    return "".join(parts)


def _redact_generic_keys_line(body: str) -> str:
    """Redact unbounded high-entropy generic prefixed keys on a single line."""
    parts: list[str] = []
    last = 0
    pos = 0
    limit = len(body)
    while pos < limit:
        match = _GENERIC_HEAD_RE.search(body, pos)
        if not match:
            break
        start = match.start()
        p_start = match.end()
        m_run = _ALNUM_RUN_RE.match(body, p_start)
        if not m_run:
            pos = start + 1
            continue
        end = m_run.end()
        payload = body[p_start:end]
        if len(payload) < 28:
            pos = start + 1
            continue
        if end < limit and body[end] in "_-":
            pos = end
            continue
        if start > 0 and body[start - 1] in "_-":
            pos = end
            continue
        prefix = match.group("prefix")
        head = re.split(r"[_-]", prefix, maxsplit=1)[0].lower()
        if head in _GENERIC_EXCL or prefix.lower() in _GENERIC_EXCL:
            pos = end
            continue
        has_l = any(ch.islower() for ch in payload)
        has_u = any(ch.isupper() for ch in payload)
        has_d = any(ch.isdigit() for ch in payload)
        if has_l and has_u and has_d and not is_placeholder(payload):
            parts.append(body[last:start])
            parts.append("[removed: KEY]")
            last = end
        pos = end
    if not parts:
        return body
    parts.append(body[last:])
    return "".join(parts)


def _replace_aws_pair(match: re.Match[str]) -> str:
    """Replace a 40-char AWS secret immediately following an AWS access key."""
    secret = match.group(2)
    if is_hex40(secret) or is_placeholder(secret):
        return match.group(0)
    return f"{match.group(1)}[removed: AWS]"


def pass_key_formats(
    lines: list[str], line_budgets: list[LineBudget], failed: list[bool]
) -> None:
    """Redact provider key formats, generic keys, and AWS pairs line by line."""
    if not lines:
        return
    keys = _get_key_specs()
    joined = "".join(lines)
    has_prefix = _file_has_key_prefix(joined, keys)
    has_generic = ("_" in joined or "-" in joined) and _GENERIC_PRE_RE.search(joined) is not None
    has_aws = "[removed: AWS]" in joined
    if not (has_prefix or has_generic or has_aws):
        total = 0
        for idx, budget in enumerate(line_budgets):
            if not failed[idx]:
                size = len(lines[idx])
                budget.touches += size
                total += size
                if budget.touches > budget.limit:
                    fail_line_if_over(lines, failed, idx, split_eol(lines[idx])[1], budget)
        line_budgets[0].parent.touches += total
        return
    for idx, line in enumerate(lines):
        if failed[idx]:
            continue
        body, eol = split_eol(line)
        if not body:
            continue
        budget = line_budgets[idx]
        if fail_line_if_over(lines, failed, idx, eol, budget, len(body)):
            continue
        out = _redact_key_formats_line(body, keys) if has_prefix else body
        if has_generic and ("_" in out or "-" in out) and _GENERIC_PRE_RE.search(out):
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _redact_generic_keys_line(out)
        if (has_aws or out != body) and "[removed: AWS]" in out:
            if fail_line_if_over(lines, failed, idx, eol, budget, len(out)):
                continue
            out = _AWS_PAIR_RE.sub(_replace_aws_pair, out)
        if out != body:
            lines[idx] = out + eol
