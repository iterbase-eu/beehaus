"""Full-text search, the staircase for plain questions, boolean parser, hybrid/recent ranking, timeline, and status."""

from __future__ import annotations

import datetime
import itertools
import math
import os
import re
import secrets
import sqlite3
import time
import unicodedata
from pathlib import Path
from typing import Any, Iterable

from .config import canonical_disk_path, validate_source_root
from .guards import clean_highlighted_snippet
from . import policy as _policy_mod
from .notices import unreadable_chats, unsearched_chats
from .retention import retention_warnings
from .policy import (
    ForgottenMatcher,
    compile_forgotten,
    compile_registry,
    policy,
    with_forgotten,
)
from .sources import left_out_folders
from .writer import SKIPPED_EXCLUSION_REASONS, connect, read_refresh_error

_DEFAULT_POLICY = policy
_DEFAULT_COMPILE_REGISTRY = compile_registry
_DEFAULT_COMPILE_FORGOTTEN = compile_forgotten

TRANSCRIPT_KINDS = ("claude", "antigravity", "codex", "gemini-cli", "chatgpt", "claude-ai")

# Boolean query parser (syntax="boolean"): supports AND, OR, NOT, parentheses, quoted phrases,
# hyphen/dot compound identifiers, and >=3-char prefix "*".
BOOL_MAX_TERMS = 32
BOOL_MAX_DEPTH = 8

# The staircase: every step asks for less than the one before, and the search goes down until it
# has enough hits. Those of an earlier step always stand before those of a later one.
RELAX_OPERATORS = frozenset({"and", "or", "not", "near"})
RELAX_STOPWORDS = frozenset(
    """a an the and or not nor of to in on at by for from with without into onto over under
is are was were be been being am does did done has have had having its this that these those
there here then than so as if but about via per vs very just only also too again still already
i me my we our you your he she they them their what which who whom whose when where why how
all any both each few more most other some such yes can could should would will shall may might must
de da das dos para com uma que pelo pela""".split()
)
RELAX_CAP = 10
RELAX_MAX_EXPR = 1900
RELAX_MAX_CANDIDATES = 24
# On the last step any of the words will do. One everyday word of a long question is a guess and not
# an answer, so what a passage has must weigh a quarter of the question, or one word of it on average.
# A word weighs more the fewer passages have it, and most if none has it.
LAST_STEP = 6
LAST_STEP_SHARE = 0.25
LAST_STEP_MAX_PASSAGES = 20_000
MISSING_MAX = 5
# A word counts as too common when more than half of all passages have it. In a small index that
# would be nearly every word, so the rule starts at this many passages.
RELAX_COMMON_MIN_CHUNKS = 20
RELAX_WEIGHT = {
    "ident": 0.1353352832366127,
    "number": 0.36787944117144233,
    "long": 0.6065306597126334,
    "word": 1.0,
    "short": 2.718281828459045,
}
RELAX_VOCAB_DDL = "CREATE VIRTUAL TABLE IF NOT EXISTS temp.bh_vocab USING fts5vocab(main, chunks_fts, row)"
BRIDGE_MAX_DOCS = 500
BRIDGE_MAX_GROUPS = 4
BRIDGE_MAX_CHUNKS_SQL = 4

_SPLIT_RE = re.compile(r"[^\W_]+")
_DURATION_RE = re.compile(r"^([0-9]{1,6})([smhdwy]?)$")
_DURATION_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
_EXT_RE = re.compile(r"^[A-Za-z0-9]{1,12}$")
_ISO_8601_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?([Zz]|[+-]\d{2}:\d{2}))?$"
)


def parse_duration(value: str | None, field_name: str = "since") -> float | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a duration string like 24h or 7d")
    match = _DURATION_RE.fullmatch(value.strip())
    if not match:
        raise ValueError(f"{field_name} must be a positive duration like 24h, 7d or 30m")
    amount = int(match.group(1))
    if amount <= 0:
        raise ValueError(f"{field_name} must be a positive duration like 24h, 7d or 30m")
    return float(amount * _DURATION_UNITS[match.group(2)])


def parse_iso_timestamp(value: str) -> float:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise ValueError("around_time must be a valid ISO-8601 timestamp")
    match = _ISO_8601_RE.fullmatch(value.strip())
    if not match:
        raise ValueError("around_time must be a valid ISO-8601 timestamp")
    year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
    try:
        if match.group(4) is None:
            dt = datetime.datetime(year, month, day, 0, 0, 0, tzinfo=datetime.timezone.utc)
            return dt.timestamp()
        hour = int(match.group(4))
        minute = int(match.group(5))
        second = int(match.group(6)) if match.group(6) is not None else 0
        frac = match.group(7)
        micro = int((frac[:6]).ljust(6, "0")) if frac is not None else 0
        tz_str = match.group(8)
        if tz_str.upper() == "Z":
            tz = datetime.timezone.utc
        else:
            sign = 1 if tz_str[0] == "+" else -1
            tz_h = int(tz_str[1:3])
            tz_m = int(tz_str[4:6])
            if tz_h > 23 or tz_m > 59:
                raise ValueError("invalid timezone offset")
            tz = datetime.timezone(datetime.timedelta(seconds=sign * (tz_h * 3600 + tz_m * 60)))
        dt = datetime.datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)
        return dt.timestamp()
    except ValueError as err:
        raise ValueError("around_time must be a valid ISO-8601 timestamp") from err


def validate_ext(ext: str | None) -> str | None:
    if ext is None or ext == "":
        return None
    if not isinstance(ext, str):
        raise ValueError("ext must be a string")
    bare = ext[1:] if ext.startswith(".") else ext
    if not _EXT_RE.fullmatch(bare):
        raise ValueError("ext must be 1 to 12 letters or digits, e.g. md, yaml, py")
    return bare.lower()


def validate_folder_filter(folder: str | None) -> str | None:
    if folder is None or folder == "":
        return None
    if not isinstance(folder, str) or "\x00" in folder or len(folder) > 512:
        raise ValueError("folder must be a valid path string")
    if not os.path.isabs(folder):
        raise ValueError("folder filter must be an absolute path")
    parts = Path(folder).parts
    if ".." in parts:
        raise ValueError("folder filter must not contain '..'")
    canonical, _ = canonical_disk_path(os.path.normpath(folder))
    return canonical


def metadata(db: sqlite3.Connection) -> dict[str, str]:
    return dict(db.execute("SELECT key, value FROM meta"))


def _tokenize_boolean(raw: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(("LP", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RP", ")"))
            i += 1
            continue
        if ch == '"':
            end = raw.find('"', i + 1)
            if end == -1:
                raise ValueError("unclosed double quote in boolean query")
            words = re.findall(r"\w+", raw[i + 1 : end])
            if not words:
                raise ValueError("empty quoted phrase in boolean query")
            i = end + 1
            star = False
            if i < n and raw[i] == "*":
                if len(words) != 1 or len(words[0]) < 3:
                    raise ValueError("prefix '*' requires a single word of at least 3 characters")
                star = True
                i += 1
            phrase = '"' + " ".join(words) + '"' + ("*" if star else "")
            tokens.append(("TERM", phrase))
            continue
        m = re.match(r"\w+(?:[-./]\w+)*(\*?)", raw[i:])
        if m:
            full = m.group(0)
            star = bool(m.group(1))
            core = full[:-1] if star else full
            i += len(full)
            upper = core.upper()
            if not star and re.fullmatch(r"[A-Za-z]+", core):
                if upper in ("AND", "OR", "NOT"):
                    tokens.append((upper, upper))
                    continue
                if upper == "NEAR" and i < n and raw[i:].lstrip().startswith("("):
                    raise ValueError("NEAR operator is not supported in boolean syntax")
            parts = re.findall(r"\w+", core)
            if not parts:
                raise ValueError("invalid term in boolean query")
            if star:
                if len(parts) != 1 or len(parts[0]) < 3:
                    raise ValueError("prefix '*' requires a single word of at least 3 characters")
                tokens.append(("TERM", f'"{parts[0]}"*'))
            else:
                tokens.append(("TERM", '"' + " ".join(parts) + '"'))
            continue
        raise ValueError(f"unsupported character {ch!r} in boolean query")
    return tokens


def parse_boolean_query(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("query must be a string")
    if len(raw) > 500:
        raise ValueError("query exceeds 500 characters")
    if not raw.strip():
        return ""
    tokens = _tokenize_boolean(raw)
    term_count = sum(1 for kind, _ in tokens if kind == "TERM")
    if term_count == 0:
        raise ValueError("boolean query contains no searchable terms")
    if term_count > BOOL_MAX_TERMS:
        raise ValueError(f"boolean query exceeds {BOOL_MAX_TERMS} terms")
    pos = [0]

    def peek() -> tuple[str | None, str | None]:
        return tokens[pos[0]] if pos[0] < len(tokens) else (None, None)

    def consume() -> tuple[str, str]:
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def parse_or(depth: int) -> str:
        left = parse_and(depth)
        branches = [left]
        while peek()[0] == "OR":
            consume()
            branches.append(parse_and(depth))
        return branches[0] if len(branches) == 1 else "(" + " OR ".join(branches) + ")"

    def parse_and(depth: int) -> str:
        left = parse_primary(depth)
        while True:
            kind = peek()[0]
            if kind == "NOT":
                consume()
                right = parse_primary(depth)
                left = f"({left} NOT {right})"
            elif kind == "AND":
                consume()
                if peek()[0] == "NOT":
                    consume()
                    right = parse_primary(depth)
                    left = f"({left} NOT {right})"
                else:
                    right = parse_primary(depth)
                    left = f"({left} AND {right})"
            elif kind in ("TERM", "LP"):
                right = parse_primary(depth)
                left = f"({left} AND {right})"
            else:
                break
        return left

    def parse_primary(depth: int) -> str:
        kind, val = peek()
        if kind == "LP":
            if depth >= BOOL_MAX_DEPTH:
                raise ValueError("boolean query nesting is too deep")
            consume()
            if peek()[0] == "RP":
                raise ValueError("empty parentheses in boolean query")
            inner = parse_or(depth + 1)
            if peek()[0] != "RP":
                raise ValueError("unclosed parenthesis in boolean query")
            consume()
            return inner
        if kind == "TERM" and val is not None:
            consume()
            return val
        if kind == "NOT":
            raise ValueError("NOT requires a positive left-hand term")
        if kind in ("AND", "OR"):
            raise ValueError(f"unexpected {kind} without a left-hand term")
        raise ValueError("expected a search term")

    expr = parse_or(0)
    if pos[0] != len(tokens):
        raise ValueError(f"unexpected token {tokens[pos[0]][1]!r} in boolean query")
    if len(expr) > RELAX_MAX_EXPR:
        raise ValueError("compiled boolean query exceeds maximum expression length")
    return expr


def _fold(token: str) -> tuple[str, ...]:
    return tuple(part for part in token.lower().split("_") if part)


def _phrase(token: str) -> str:
    return '"' + token + '"'


def _shape(token: str) -> str:
    if (
        "_" in token.strip("_")
        or (any(c.isdigit() for c in token) and any(c.isalpha() for c in token))
        or re.search(r"[a-z][A-Z]|[A-Z]{2}[a-z]", token)
    ):
        return "ident"
    if token.isdigit():
        return "number" if len(token) >= 3 else "short"
    return "long" if len(token) >= 8 else "short" if len(token) <= 2 else "word"


def _inflect_base(token: str) -> str | None:
    if not token.isalpha() or len(token) < 6:
        return None
    lowered = token.lower()
    return token[:-1] if lowered.endswith("s") and not lowered.endswith(("ss", "us", "is")) else token


def _inflect(token: str) -> str:
    base = _inflect_base(token)
    return _phrase(token) if base is None else _phrase(base) + " *"


def _or_groups(tokens: list[str], usable: set[str]) -> list[list[str]]:
    groups: list[list[str]] = []
    join = False
    for token in tokens:
        if token == "OR":
            join = True
            continue
        if join and groups:
            groups[-1].append(token)
        else:
            groups.append([token])
        join = False
    return [g for g in ([t for t in group if t in usable] for group in groups) if g]


def _relaxed_rungs(
    db: sqlite3.Connection, tokens: list[str], rung0: str
) -> tuple[list[tuple[int, str]], dict[str, float], float]:
    """Return the steps below step 0 with their FTS5 expressions, what every word that counts
    weighs, and what the words of a passage must weigh together on the last step."""
    excluded = {_fold(tokens[i + 1]) for i in range(len(tokens) - 1) if tokens[i] == "NOT"}
    seen: set[tuple[str, ...]] = set()
    content: list[str] = []
    filler: list[str] = []
    for token in tokens:
        key = _fold(token)
        if not key or key in excluded:
            filler.append(token)
        elif key not in seen:
            seen.add(key)
            lowered = token.lower()
            (
                filler
                if lowered in RELAX_OPERATORS or lowered in RELAX_STOPWORDS or len(token) == 1
                else content
            ).append(token)
    content = content[:RELAX_MAX_CANDIDATES]
    try:
        db.execute(RELAX_VOCAB_DDL)
        n_chunks = db.execute("SELECT count(*) FROM chunks").fetchone()[0] or 1
        terms = sorted({term for token in content if token.isascii() for term in _fold(token)})
        found = (
            dict(
                db.execute(
                    "SELECT term, doc FROM temp.bh_vocab WHERE term IN (%s)" % ",".join("?" * len(terms)),
                    terms,
                )
            )
            if terms
            else {}
        )
        df: dict[str, int | None] = {
            token: min(found.get(term, 0) for term in _fold(token))
            if token.isascii()
            else db.execute("SELECT count(*) FROM chunks_fts WHERE chunks_fts MATCH ?", [_phrase(token)]).fetchone()[0]
            for token in content
        }
        inflect_bases = {
            token: base.lower()
            for token in content
            if df[token] == 0 and (base := _inflect_base(token)) is not None
        }
        if inflect_bases:
            bases = sorted(set(inflect_bases.values()))
            prefix_sql = " UNION ALL ".join(
                "SELECT ?, sum(doc) FROM temp.bh_vocab WHERE term >= ? AND term < ?" for _ in bases
            )
            prefix_params: list[str] = []
            for base in bases:
                prefix_params.extend((base, base, base[:-1] + chr(ord(base[-1]) + 1)))
            inflected_df = {
                base: min(doc, n_chunks)
                for base, doc in db.execute(prefix_sql, prefix_params)
                if doc
            }
        else:
            inflected_df = {}
    except sqlite3.Error:
        n_chunks = 1
        df = {token: None for token in content}
        inflect_bases = {}
        inflected_df = {}

    common = [
        token
        for token in content
        if n_chunks >= RELAX_COMMON_MIN_CHUNKS and df[token] is not None and df[token] * 2 > n_chunks
    ]
    filler += common
    content = [token for token in content if token not in common]
    for token, base in inflect_bases.items():
        if base in inflected_df:
            df[token] = inflected_df[base]
    present = [token for token in content if df[token] != 0]
    absent = [token for token in content if df[token] == 0]

    def cost(token: str) -> float:
        doc_freq = df[token]
        return (n_chunks if doc_freq is None else doc_freq + 1) * RELAX_WEIGHT[_shape(token)]

    def top(candidates: list[str], cap: int) -> list[str]:
        keep = set(sorted(candidates, key=lambda token: (cost(token), candidates.index(token)))[:cap])
        return [token for token in candidates if token in keep]

    weight = {
        token: 1.0 if (doc_freq := df[token]) is None else math.log1p((n_chunks - doc_freq + 0.5) / (doc_freq + 0.5))
        for token in content
    }
    whole = _or_groups(tokens, set(content)) if "OR" in tokens else []
    if not weight or (len(whole) == 1 and len(whole[0]) > 1):
        need = 0.0  # OR between all words: any of them is what the person asked for
    else:
        need = min(LAST_STEP_SHARE, 1 / len(weight)) * sum(weight.values()) * (1 - 1e-9)
    if len(present) == 1 and weight[present[0]] < need:
        return [], weight, need

    rungs: list[tuple[int, str]] = []
    if filler and not absent and content:
        rungs.append((1, " AND ".join(_phrase(t) for t in content)))
    if absent and present:
        rungs.append((2, " AND ".join(_phrase(t) for t in present)))
    groups = _or_groups(tokens, set(present)) if "OR" in tokens else []
    if len(groups) > 1 and any(len(g) > 1 for g in groups):
        rungs.append(
            (
                3,
                " AND ".join(
                    _phrase(g[0]) if len(g) == 1 else "(" + " OR ".join(_phrase(t) for t in g) + ")"
                    for g in groups
                ),
            )
        )
    inflected = [_inflect(t) for t in present]
    if any(p.endswith("*") for p in inflected):
        rungs.append((4, " AND ".join(inflected)))
    best = top(present, RELAX_CAP)
    if len(best) < len(present):
        rungs.append((5, " AND ".join(_phrase(t) for t in best)))
    while len(best) > 3 and sum(df[t] or 0 for t in best) > LAST_STEP_MAX_PASSAGES:
        best.remove(max(best, key=lambda token: df[token] or 0))
    # A word that is only there with another ending is searched with its endings.
    rungs.append((LAST_STEP, " OR ".join(_inflect(t) if t in inflect_bases else _phrase(t) for t in best)))
    plan: list[tuple[int, str]] = []
    tried = {rung0, ""}
    for step, expr in rungs:
        if len(expr) <= RELAX_MAX_EXPR and expr not in tried:
            tried.add(expr)
            plan.append((step, expr))
    return plan, weight, need


def _copy_key(path: str) -> tuple[bool, int, str]:
    text = str(path).replace("\\", "/")
    build_copy = "/bin/" in text or "/obj/" in text
    return (build_copy, len(text), text)


def _compile_search_policy(
    registry: dict[str, Any],
) -> tuple[tuple[Any, ...] | None, ForgottenMatcher | None]:
    """Compile folder rules and the forgotten list once for a search or timeline call."""
    if policy is not _DEFAULT_POLICY:
        return None, None
    compile_reg = (
        compile_registry
        if compile_registry is not _DEFAULT_COMPILE_REGISTRY
        else _policy_mod.compile_registry
    )
    compile_fg = (
        compile_forgotten
        if compile_forgotten is not _DEFAULT_COMPILE_FORGOTTEN
        else _policy_mod.compile_forgotten
    )
    return compile_reg(registry), compile_fg(registry.get("_forgotten"))


def _policy_ok(
    candidate: str,
    registry: dict[str, Any],
    *,
    already_real: bool,
    compiled: tuple[Any, ...] | None,
    forgotten_matcher: ForgottenMatcher | None,
) -> bool:
    """Evaluate policy for candidate using precompiled rules when policy is unpatched."""
    if policy is _DEFAULT_POLICY:
        return bool(
            policy(
                candidate,
                registry,
                already_real=already_real,
                compiled=compiled,
                forgotten_matcher=forgotten_matcher,
            )["ok"]
        )
    return bool(policy(candidate, registry)["ok"])


def _allowed_hit(
    path: str,
    registry: dict[str, Any],
    compiled: tuple[Any, ...] | None = None,
    forgotten_matcher: ForgottenMatcher | None = None,
) -> bool:
    """Return True when path and its real target both pass source and forgotten policy."""
    norm = os.path.abspath(str(path))
    resolved = os.path.realpath(norm)
    is_real = resolved == norm
    if not _policy_ok(
        norm,
        registry,
        already_real=is_real,
        compiled=compiled,
        forgotten_matcher=forgotten_matcher,
    ):
        return False
    if is_real:
        return True
    return _policy_ok(
        resolved,
        registry,
        already_real=False,
        compiled=compiled,
        forgotten_matcher=forgotten_matcher,
    )


def _doc_size_select(db: sqlite3.Connection) -> str:
    cols = {row[1] for row in db.execute("PRAGMA table_info(documents)")}
    return ",d.size_bytes" if "size_bytes" in cols else ",NULL"


def _chunk_extra_select(db: sqlite3.Connection) -> tuple[str, bool]:
    cols = {row[1] for row in db.execute("PRAGMA table_info(chunks)")}
    lines = ",c.start_line,c.end_line" if ("start_line" in cols and "end_line" in cols) else ",NULL,NULL"
    heading = ",c.section_heading" if "section_heading" in cols else ",NULL"
    return lines + heading, "said_ns" in cols


def _doc_where(where: list[str] | tuple[str, ...], where_args: list[Any] | tuple[Any, ...]) -> tuple[list[str], list[Any]]:
    """The conditions about files. Only the last one can be about passages ("since"), and it is left out here."""
    cut = -1 if where and "c.said_ns" in where[-1] else None
    return list(where[:cut]), list(where_args[:cut])


def _has_docs_fts(db: sqlite3.Connection) -> bool:
    return (
        db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='docs_fts'").fetchone()
        is not None
    )


def _plain(text: str) -> str:
    """Lower case and without accents."""
    if not text.isascii():
        text = unicodedata.normalize("NFKD", text)
        for mark in [ch for ch in set(text) if unicodedata.category(ch) == "Mn"]:
            text = text.replace(mark, "")
    return text.lower()


def _norm_words(text: str | None) -> set[str]:
    return set(re.findall(r"\w+", _plain(text or "")))


def _look(token: str) -> re.Pattern[str]:
    """Finds a word in a plain text as the index does: tool_helper is two words, and as on step 4 other endings count."""
    base = _inflect_base(token)
    parts = _SPLIT_RE.findall(_plain(base or token))
    return re.compile(r"[\W_]+".join(parts) + (r"(?![^\W_])" if base is None else ""))


def _has(plain: str, look: re.Pattern[str]) -> bool:
    return any(not plain[hit.start() - 1 : hit.start()].isalnum() for hit in look.finditer(plain))


def _heavy_enough(
    rows: Iterable[tuple[Any, ...]], weight: dict[str, float], need: float
) -> list[tuple[Any, ...]]:
    """The passages of the last step whose words weigh enough, the best ones first. A score counts as much
    as the passage has of the question. So two of its words beat one that stands there often."""
    looks = [(_look(token), value) for token, value in weight.items()]
    whole = sum(weight.values())
    heavy = []
    for row in rows:
        plain = _plain(row[14])
        found = sum([value for look, value in looks if _has(plain, look)])
        # The index says that a word is there. If Python sees none, it reads this script differently.
        if found >= need or not found:
            heavy.append((*row[:13], row[13] * max(found, need) / whole, *row[14:]))
    return sorted(heavy, key=lambda row: row[13])


# Row layout in search:
# 0: path, 1: title, 2: snippet, 3: mtime_ns, 4: kind, 5: source_id, 6: sha256,
# 7: visibility, 8: extracted_sha256, 9: size_bytes, 10: start_line, 11: end_line,
# 12: section_heading, 13: rank, 14: body, 15: said_ns. Those from 10 on belong to the passage, the others to the file.
# On the last step 2 is the id of the passage until the hits are chosen.


def _when(row: tuple[Any, ...]) -> int:
    """When the passage was said. For documents, or if nobody knows, when the file was changed last."""
    return row[15] or row[3]


def _collect(
    rows: Any,
    wanted: int,
    registry: dict[str, Any],
    db: sqlite3.Connection | None = None,
    where: list[str] | tuple[str, ...] = (),
    where_args: list[Any] | tuple[Any, ...] = (),
    max_per_doc: int = 1,
    compiled: tuple[Any, ...] | None = None,
    forgotten_matcher: ForgottenMatcher | None = None,
) -> list[tuple[Any, ...]]:
    if max_per_doc <= 1:
        unique: list[tuple[Any, ...]] = []
        by_key: dict[Any, int] = {}
        seen_paths: set[str] = set()
        for row in rows:
            path = row[0]
            if path in seen_paths:
                continue
            seen_paths.add(path)
            key: Any = row[6] or ("path", path)
            if key in by_key:
                index = by_key[key]
                current = unique[index]
                if (
                    (current[8] is None or row[8] == current[8])
                    and _copy_key(path) < _copy_key(current[0])
                    and _allowed_hit(path, registry, compiled, forgotten_matcher)
                ):
                    unique[index] = (*row[:2], current[2], *row[3:10], *current[10:])
                continue
            if not _allowed_hit(path, registry, compiled, forgotten_matcher):
                continue
            by_key[key] = len(unique)
            unique.append(row)
            if len(unique) == wanted:
                break
        conn = db or getattr(rows, "connection", None)
        if conn is not None and len(unique) == wanted:
            shas = [row[6] for row in unique if row[6]]
            if shas:
                size_col = _doc_size_select(conn)
                d_where, d_args = _doc_where(where, where_args)
                query = (
                    "SELECT d.path,d.title,d.mtime_ns,d.kind,d.source_id,d.sha256,"
                    "d.visibility,d.extracted_sha256"
                    + size_col
                    + " FROM documents d WHERE d.sha256 IN (%s)" % ",".join("?" * len(shas))
                )
                if d_where:
                    query += " AND " + " AND ".join(d_where)
                for candidate in conn.execute(query, shas + d_args):
                    index = by_key.get(candidate[5])
                    if index is None:
                        continue
                    current = unique[index]
                    if (
                        (current[8] is None or candidate[7] == current[8])
                        and _copy_key(candidate[0]) < _copy_key(current[0])
                        and _allowed_hit(candidate[0], registry, compiled, forgotten_matcher)
                    ):
                        unique[index] = (
                            candidate[0],
                            candidate[1],
                            current[2],
                            *candidate[2:9],
                            *current[10:],
                        )
        return unique

    unique = []
    doc_slots: dict[Any, list[int]] = {}
    doc_best: dict[Any, tuple[Any, ...]] = {}
    doc_chunks: dict[Any, set[Any]] = {}
    allowed_cache: dict[str, bool] = {}

    def is_allowed(path_str: str) -> bool:
        val = allowed_cache.get(path_str)
        if val is None:
            val = _allowed_hit(path_str, registry, compiled, forgotten_matcher)
            allowed_cache[path_str] = val
        return val

    for row in rows:
        path = row[0]
        key = row[6] or ("path", path)
        chunk_key: Any = (
            (row[10], row[11]) if (len(row) > 11 and row[10] is not None and row[11] is not None) else row[2]
        )
        if key in doc_slots:
            best = doc_best[key]
            if path != best[0]:
                if (
                    (best[8] is None or row[8] == best[8])
                    and _copy_key(path) < _copy_key(best[0])
                    and is_allowed(path)
                ):
                    doc_best[key] = row
                    best = row
                    for idx in doc_slots[key]:
                        cur = unique[idx]
                        unique[idx] = (*row[:2], cur[2], *row[3:10], *cur[10:])
            if len(doc_slots[key]) < max_per_doc and chunk_key not in doc_chunks[key] and is_allowed(path):
                doc_chunks[key].add(chunk_key)
                doc_slots[key].append(len(unique))
                unique.append((*best[:2], row[2], *best[3:10], *row[10:]))
                if len(unique) == wanted:
                    break
            continue
        if not is_allowed(path):
            continue
        doc_best[key] = row
        doc_chunks[key] = {chunk_key}
        doc_slots[key] = [len(unique)]
        unique.append(row)
        if len(unique) == wanted:
            break

    conn = db or getattr(rows, "connection", None)
    if conn is not None and len(unique) == wanted:
        shas = [sha for sha in doc_slots if isinstance(sha, str) and sha]
        if shas:
            size_col = _doc_size_select(conn)
            d_where, d_args = _doc_where(where, where_args)
            query = (
                "SELECT d.path,d.title,d.mtime_ns,d.kind,d.source_id,d.sha256,"
                "d.visibility,d.extracted_sha256"
                + size_col
                + " FROM documents d WHERE d.sha256 IN (%s)" % ",".join("?" * len(shas))
            )
            if d_where:
                query += " AND " + " AND ".join(d_where)
            for candidate in conn.execute(query, shas + d_args):
                slots = doc_slots.get(candidate[5])
                if not slots:
                    continue
                best = doc_best[candidate[5]]
                if (
                    (best[8] is None or candidate[7] == best[8])
                    and _copy_key(candidate[0]) < _copy_key(best[0])
                    and is_allowed(candidate[0])
                ):
                    doc_best[candidate[5]] = (
                        candidate[0],
                        candidate[1],
                        best[2],
                        *candidate[2:9],
                        *best[10:],
                    )
                    for idx in slots:
                        cur = unique[idx]
                        unique[idx] = (
                            candidate[0],
                            candidate[1],
                            cur[2],
                            *candidate[2:9],
                            *cur[10:],
                        )
    return unique


def _rung_zero_tokens(tokens: list[str]) -> list[str]:
    if len(tokens) < 2 or not all(token.isascii() for token in tokens):
        return tokens
    folded = {_fold(token) for token in tokens}
    if len(folded) != 1 or () in folded:
        return tokens
    return tokens[:1]


def _execute_recent(
    db: sqlite3.Connection,
    expr: str,
    select_prefix: str,
    where: list[str],
    where_args: list[Any],
    wanted: int,
    registry: dict[str, Any],
    doc_ids: list[int] | None = None,
    max_per_doc: int = 1,
    compiled: tuple[Any, ...] | None = None,
    forgotten_matcher: ForgottenMatcher | None = None,
    date_expr: str = "d.mtime_ns",
) -> list[tuple[Any, ...]]:
    clauses = ["chunks_fts MATCH ?"]
    params: list[Any] = [expr]
    if doc_ids is not None:
        clauses.append("c.document_id IN (" + ",".join("?" * len(doc_ids)) + ")")
        params.extend(doc_ids)
    clauses.extend(where)
    params.extend(where_args)
    where_sql = " AND ".join(clauses)

    if max_per_doc <= 1:
        base_sql = (
            f"SELECT d.id, d.path, d.sha256, d.extracted_sha256, MAX({date_expr}) AS eff_ns, c.id "
            "FROM chunks_fts JOIN chunks c ON c.id=chunks_fts.rowid "
            "JOIN documents d ON d.id=c.document_id "
            f"WHERE {where_sql} GROUP BY d.id ORDER BY eff_ns DESC"
        )
        limit_cap = max(wanted * 4, 80)

        def pick_from(rows: Any) -> tuple[list[tuple[Any, ...]], int]:
            picked: list[tuple[Any, ...]] = []
            by_key: dict[Any, int] = {}
            seen_paths: set[str] = set()
            row_count = 0
            for row in rows:
                row_count += 1
                path = row[1]
                if path in seen_paths:
                    continue
                seen_paths.add(path)
                key: Any = row[2] or ("path", path)
                if key in by_key:
                    idx = by_key[key]
                    cur = picked[idx]
                    if (
                        (cur[3] is None or row[3] == cur[3])
                        and _copy_key(path) < _copy_key(cur[1])
                        and _allowed_hit(path, registry, compiled, forgotten_matcher)
                    ):
                        picked[idx] = row
                    continue
                if not _allowed_hit(path, registry, compiled, forgotten_matcher):
                    continue
                by_key[key] = len(picked)
                picked.append(row)
                if len(picked) == wanted:
                    break
            return picked, row_count

        picked, seen_n = pick_from(db.execute(base_sql + " LIMIT ?", [*params, limit_cap]))
        if len(picked) < wanted and seen_n == limit_cap:
            picked, _ = pick_from(db.execute(base_sql, params))
        if not picked:
            return []
        chunk_ids = [row[5] for row in picked]
        ph = ",".join("?" * len(chunk_ids))
        fetch_sql = f"{select_prefix} WHERE chunks_fts MATCH ? AND chunks_fts.rowid IN ({ph})"
        fetched = db.execute(fetch_sql, [expr, *chunk_ids]).fetchall()
        fetched.sort(key=lambda r: r[3], reverse=True)
        return _collect(
            fetched,
            wanted,
            registry,
            db,
            where,
            where_args,
            max_per_doc=1,
            compiled=compiled,
            forgotten_matcher=forgotten_matcher,
        )

    has_lines = "start_line" in {row[1] for row in db.execute("PRAGMA table_info(chunks)")}
    line_cols = "c.start_line, c.end_line" if has_lines else "NULL, NULL"
    base_sql = (
        f"SELECT d.id, d.path, d.sha256, d.extracted_sha256, {date_expr} AS eff_ns, c.id, {line_cols} "
        "FROM chunks_fts JOIN chunks c ON c.id=chunks_fts.rowid "
        "JOIN documents d ON d.id=c.document_id "
        f"WHERE {where_sql} ORDER BY eff_ns DESC, c.id ASC"
    )
    limit_cap = max(wanted * max_per_doc * 4, 80)

    def pick_multi(rows: Any) -> tuple[list[tuple[Any, ...]], int]:
        picked: list[tuple[Any, ...]] = []
        doc_slots: dict[Any, list[int]] = {}
        doc_best: dict[Any, tuple[Any, ...]] = {}
        doc_chunks: dict[Any, set[Any]] = {}
        allowed_cache: dict[str, bool] = {}
        row_count = 0

        def is_allowed(p: str) -> bool:
            val = allowed_cache.get(p)
            if val is None:
                val = _allowed_hit(p, registry, compiled, forgotten_matcher)
                allowed_cache[p] = val
            return val

        for row in rows:
            row_count += 1
            path = row[1]
            key: Any = row[2] or ("path", path)
            ckey: Any = (row[6], row[7]) if (row[6] is not None and row[7] is not None) else row[5]
            if key in doc_slots:
                best = doc_best[key]
                if (
                    path != best[1]
                    and (best[3] is None or row[3] == best[3])
                    and _copy_key(path) < _copy_key(best[1])
                    and is_allowed(path)
                ):
                    doc_best[key] = row
                    best = row
                if len(doc_slots[key]) < max_per_doc and ckey not in doc_chunks[key] and is_allowed(path):
                    doc_chunks[key].add(ckey)
                    doc_slots[key].append(len(picked))
                    picked.append(row)
                    if len(picked) == wanted:
                        break
                continue
            if not is_allowed(path):
                continue
            doc_best[key] = row
            doc_chunks[key] = {ckey}
            doc_slots[key] = [len(picked)]
            picked.append(row)
            if len(picked) == wanted:
                break
        return picked, row_count

    picked, seen_n = pick_multi(db.execute(base_sql + " LIMIT ?", [*params, limit_cap]))
    if len(picked) < wanted and seen_n == limit_cap:
        picked, _ = pick_multi(db.execute(base_sql, params))
    if not picked:
        return []
    chunk_ids = [row[5] for row in picked]
    ph = ",".join("?" * len(chunk_ids))
    fetch_sql = f"{select_prefix} WHERE chunks_fts MATCH ? AND chunks_fts.rowid IN ({ph})"
    fetched = db.execute(fetch_sql, [expr, *chunk_ids]).fetchall()
    fetched.sort(key=lambda r: (-r[3], r[10] if r[10] is not None else 0))
    return _collect(
        fetched,
        wanted,
        registry,
        db,
        where,
        where_args,
        max_per_doc=max_per_doc,
        compiled=compiled,
        forgotten_matcher=forgotten_matcher,
    )


def _metadata_bridge(
    db: sqlite3.Connection,
    tokens: list[str],
    select_prefix: str,
    where: list[str],
    where_args: list[Any],
    pool: int,
    wanted: int,
    ranking: str,
    registry: dict[str, Any],
    has_docs_fts: bool,
    max_per_doc: int = 1,
    compiled: tuple[Any, ...] | None = None,
    forgotten_matcher: ForgottenMatcher | None = None,
    date_expr: str = "d.mtime_ns",
) -> list[tuple[Any, ...]]:
    if len(tokens) < 2 or not has_docs_fts:
        return []
    seen_tok: set[tuple[str, ...]] = set()
    uniq: list[str] = []
    for tok in tokens:
        lowered = tok.lower()
        if lowered in RELAX_OPERATORS or lowered in RELAX_STOPWORDS or len(tok) == 1:
            continue
        key = _fold(tok) if tok.isascii() else (lowered,)
        if not key or key in seen_tok:
            continue
        seen_tok.add(key)
        uniq.append(tok)
    if len(uniq) < 2 or len(uniq) > RELAX_MAX_CANDIDATES:
        return []
    d_where, d_args = _doc_where(where, where_args)
    doc_sql = "SELECT d.id FROM docs_fts JOIN documents d ON d.id=docs_fts.rowid WHERE docs_fts MATCH ?"
    if d_where:
        doc_sql += " AND " + " AND ".join(d_where)
    doc_hits: dict[str, set[int]] = {}
    hit_counts: dict[int, int] = {}
    for tok in uniq:
        try:
            ids = {row[0] for row in db.execute(doc_sql, [_phrase(tok), *d_args])}
        except sqlite3.Error:
            return []
        doc_hits[tok] = ids
        for doc_id in ids:
            hit_counts[doc_id] = hit_counts.get(doc_id, 0) + 1
    if not hit_counts:
        return []
    candidate_ids = sorted(hit_counts, key=lambda did: (-hit_counts[did], did))[:BRIDGE_MAX_DOCS]
    groups: dict[tuple[str, ...], list[int]] = {}
    for doc_id in candidate_ids:
        missing = tuple(tok for tok in uniq if doc_id not in doc_hits[tok])
        groups.setdefault(missing, []).append(doc_id)
    where_tail = (" AND " + " AND ".join(where)) if where else ""
    ordered_groups = sorted(groups.items(), key=lambda item: (len(item[0]), -len(item[1])))[
        :BRIDGE_MAX_GROUPS
    ]

    if len(ordered_groups) == 1:
        missing, doc_ids = ordered_groups[0]
        expr = " AND ".join(_phrase(t) for t in missing) if missing else " OR ".join(_phrase(t) for t in uniq)
        if len(expr) > RELAX_MAX_EXPR:
            return []
        if ranking == "recent":
            return _execute_recent(
                db,
                expr,
                select_prefix,
                where,
                where_args,
                wanted,
                registry,
                doc_ids=doc_ids,
                max_per_doc=max_per_doc,
                compiled=compiled,
                forgotten_matcher=forgotten_matcher,
                date_expr=date_expr,
            )
        placeholders = ",".join("?" * len(doc_ids))
        sql = (
            f"{select_prefix} WHERE chunks_fts MATCH ? AND c.document_id IN ({placeholders}){where_tail} "
            "ORDER BY rank"
        )
        return _collect(
            db.execute(sql, [expr, *doc_ids, *where_args]),
            pool,
            registry,
            db,
            where,
            where_args,
            max_per_doc=max_per_doc,
            compiled=compiled,
            forgotten_matcher=forgotten_matcher,
        )

    merged_rows: list[tuple[Any, ...]] = []
    chunks_sql_ran = 0
    for missing, doc_ids in ordered_groups:
        if chunks_sql_ran >= BRIDGE_MAX_CHUNKS_SQL:
            break
        expr = " AND ".join(_phrase(t) for t in missing) if missing else " OR ".join(_phrase(t) for t in uniq)
        if len(expr) > RELAX_MAX_EXPR:
            continue
        chunks_sql_ran += 1
        if ranking == "recent":
            merged_rows.extend(
                _execute_recent(
                    db,
                    expr,
                    select_prefix,
                    where,
                    where_args,
                    wanted,
                    registry,
                    doc_ids=doc_ids,
                    max_per_doc=max_per_doc,
                    compiled=compiled,
                    forgotten_matcher=forgotten_matcher,
                    date_expr=date_expr,
                )
            )
        else:
            placeholders = ",".join("?" * len(doc_ids))
            sql = (
                f"{select_prefix} WHERE chunks_fts MATCH ? AND c.document_id IN ({placeholders}){where_tail} "
                "ORDER BY rank"
            )
            merged_rows.extend(
                _collect(
                    db.execute(sql, [expr, *doc_ids, *where_args]),
                    pool,
                    registry,
                    db,
                    where,
                    where_args,
                    max_per_doc=max_per_doc,
                    compiled=compiled,
                    forgotten_matcher=forgotten_matcher,
                )
            )
        if len(merged_rows) >= pool:
            break
    if not merged_rows:
        return []
    if ranking == "recent":
        merged_rows.sort(key=lambda r: r[3], reverse=True)
        return _collect(
            merged_rows,
            wanted,
            registry,
            db,
            where,
            where_args,
            max_per_doc=max_per_doc,
            compiled=compiled,
            forgotten_matcher=forgotten_matcher,
        )
    return _collect(
        merged_rows,
        pool,
        registry,
        db,
        where,
        where_args,
        max_per_doc=max_per_doc,
        compiled=compiled,
        forgotten_matcher=forgotten_matcher,
    )


def _rerank(
    unique: list[tuple[Any, ...]],
    ranking: str,
    wanted: int,
    raw_query: str,
    syntax: str,
) -> list[tuple[Any, ...]]:
    if ranking == "bm25":
        return unique[:wanted]
    if ranking == "recent":
        return sorted(unique, key=_when, reverse=True)[:wanted]
    now_s = time.time()
    q_words = _norm_words(raw_query)
    if syntax == "boolean":
        q_words -= {"and", "or", "not"}
    significant = {w for w in q_words if len(w) >= 2} or q_words

    def score(row: tuple[Any, ...]) -> float:
        bm25_val = row[13] if len(row) > 13 and row[13] is not None else -1.0
        base = max(-float(bm25_val), 1e-6)
        kind_boost = 1.15 if row[4] in ("doc", "concept") else 1.0
        title_words = _norm_words(row[1]) | _norm_words(Path(row[0]).name)
        heading_words = _norm_words(row[12]) if len(row) > 12 and row[12] else set()
        if significant and (significant & title_words):
            meta_boost = 1.30
        elif significant and (significant & heading_words):
            meta_boost = 1.15
        else:
            meta_boost = 1.0
        age_days = max(0.0, (now_s - (_when(row) / 1e9)) / 86400.0)
        return base * kind_boost * meta_boost / (1.0 + 0.15 * math.log1p(age_days / 7.0))

    return sorted(unique, key=score, reverse=True)[:wanted]


def _resolve_chats_filter(request: dict[str, Any]) -> list[str]:
    if request.get("kinds"):
        return list(request["kinds"])
    if request.get("kind"):
        return [str(request["kind"])]
    chats = request.get("chats")
    if chats is None or chats == "include":
        return []
    if chats == "exclude":
        return ["doc", "concept"]
    if chats == "only":
        return list(TRANSCRIPT_KINDS)
    raise ValueError("chats must be 'include', 'exclude', or 'only'")


def _search_db(db: sqlite3.Connection, request: dict[str, Any], registry: dict[str, Any]) -> dict[str, Any]:
    syntax = request.get("syntax") or "plain"
    if syntax not in ("plain", "boolean"):
        raise ValueError("syntax must be 'plain' or 'boolean'")
    ranking = request.get("ranking")
    if ranking is None:
        ranking = "hybrid"
    if ranking not in ("bm25", "hybrid", "recent"):
        raise ValueError("ranking must be 'bm25', 'hybrid', or 'recent'")
    raw_mpd = request.get("max_per_doc", 1)
    if raw_mpd is None:
        max_per_doc = 1
    elif isinstance(raw_mpd, bool) or not isinstance(raw_mpd, int):
        raise ValueError("max_per_doc must be an integer")
    else:
        max_per_doc = min(max(raw_mpd, 1), 3)

    raw_limit = request.get("limit", 10)
    if isinstance(raw_limit, bool) or not isinstance(raw_limit, (int, float)) or not math.isfinite(raw_limit):
        raise ValueError("limit must be a number")
    wanted = min(max(int(raw_limit), 1), 50)

    raw_query = request.get("query", "")
    if not isinstance(raw_query, str):
        raise ValueError("query must be a string")
    if len(raw_query) > 500:
        raise ValueError("query exceeds 500 characters")
    if "\x00" in raw_query:
        raise ValueError("query must not contain NUL bytes")

    meta = metadata(db)
    if syntax == "boolean":
        query = parse_boolean_query(raw_query)
        tokens: list[str] = []
    else:
        tokens = re.findall(r"\w+", raw_query)
        query = " AND ".join('"' + token + '"' for token in _rung_zero_tokens(tokens))

    empty_envelope = {
        "schema_version": 1,
        "policy_version": registry["policy_version"],
        "generation_id": meta.get("generation_id"),
        "completed_at": meta.get("completed_at"),
        "last_run_status": meta.get("last_run_status"),
        "query_sent": query,
        "rung": 0,
        "relaxed": False,
        "count": 0,
        "results": [],
    }
    if not query:
        return empty_envelope

    where: list[str] = []
    args: list[Any] = [query]

    folder = request.get("folder") or request.get("root")
    if folder:
        root = validate_folder_filter(folder)
        assert root is not None
        root_clean = root.rstrip("/") or "/"
        escaped = root_clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(d.path=? OR d.path LIKE ? ESCAPE '\\')")
        args.extend([root_clean, (escaped if root_clean != "/" else "") + "/%"])

    kinds = _resolve_chats_filter(request)
    if kinds:
        where.append("d.kind IN (" + ",".join("?" for _ in kinds) + ")")
        args.extend(kinds)

    source_ids = request.get("source_ids") or ([request["source_id"]] if request.get("source_id") else [])
    if source_ids:
        where.append("d.source_id IN (" + ",".join("?" for _ in source_ids) + ")")
        args.extend(source_ids)

    ext = validate_ext(request.get("ext"))
    if ext:
        where.append("d.path LIKE ? ESCAPE '\\'")
        args.append("%." + ext.replace("%", "\\%").replace("_", "\\_"))

    size_select = _doc_size_select(db)
    extra_select, has_said = _chunk_extra_select(db)
    date_expr = "coalesce(nullif(c.said_ns,0),d.mtime_ns)" if has_said else "d.mtime_ns"

    since_seconds = request.get("since_seconds")
    if since_seconds is None and request.get("since"):
        since_seconds = parse_duration(request.get("since"), "since")
    if since_seconds is not None:
        if isinstance(since_seconds, bool) or not isinstance(since_seconds, (int, float)) or not math.isfinite(since_seconds) or since_seconds <= 0:
            raise ValueError("since_seconds must be a positive finite number")
        since_ns = int((time.time() - float(since_seconds)) * 1e9)
        where.append("d.mtime_ns>=?")
        args.append(since_ns)
        if has_said:
            where.append("(coalesce(c.said_ns,0)=0 OR c.said_ns>=?)")
            args.append(since_ns)

    hl_tok = secrets.token_hex(8)
    hl_open = f"BHHL{hl_tok}S"
    hl_close = f"BHHL{hl_tok}E"
    snippet = f"snippet(chunks_fts,0,'{hl_open}','{hl_close}','...',32)"
    select_prefix = (
        f"SELECT d.path,d.title,{snippet},d.mtime_ns,"
        f"d.kind,d.source_id,d.sha256,d.visibility,d.extracted_sha256{size_select}{extra_select},chunks_fts.rank,c.body,"
        f"{'c.said_ns' if has_said else 'NULL'} "
        "FROM chunks_fts JOIN chunks c ON c.id=chunks_fts.rowid "
        "JOIN documents d ON d.id=c.document_id"
    )
    sql = select_prefix + " WHERE chunks_fts MATCH ?"
    if where:
        sql += " AND " + " AND ".join(where)
    pool = wanted if ranking == "bm25" else max(wanted * 4, 40)
    sql += " ORDER BY rank"

    compiled, fmatcher = _compile_search_policy(registry)

    found: list[tuple[Any, ...]] = []
    rung, sent = 0, query
    weight: dict[str, float] = {}
    need = 0.0

    def run_expr(expr: str, step: int = 0) -> list[tuple[Any, ...]]:
        if ranking == "recent" and step < LAST_STEP:
            return _execute_recent(
                db,
                expr,
                select_prefix,
                where,
                args[1:],
                wanted,
                registry,
                max_per_doc=max_per_doc,
                compiled=compiled,
                forgotten_matcher=fmatcher,
                date_expr=date_expr,
            )
        if step < LAST_STEP:
            rows: Iterable[tuple[Any, ...]] = db.execute(sql, [expr, *args[1:]])
        else:
            # Many passages are looked at here, so only those that become hits get a snippet, see below.
            rows = db.execute(sql.replace(snippet, "c.id", 1), [expr, *args[1:]])
            # They come sorted, so after ten for each hit there is nothing left worth looking at.
            rows = _heavy_enough(itertools.islice(rows, 10 * max(wanted, 10)), weight, need)
        return _collect(
            rows,
            pool,
            registry,
            db,
            where,
            args[1:],
            max_per_doc=max_per_doc,
            compiled=compiled,
            forgotten_matcher=fmatcher,
        )

    def add(step: int, expr: str, rows: list[tuple[Any, ...]]) -> bool:
        """Put the hits of a step behind those of the earlier ones. True if that is enough."""
        nonlocal rung, sent
        if rows and not found:
            rung, sent = step, expr
        if ranking == "recent" and step == LAST_STEP:
            # Here a hit has only some of the words, so the best ones come first and then the newest.
            rows = _rerank(rows, "hybrid", wanted, raw_query, syntax)
        for row in _rerank(rows, ranking, pool, raw_query, syntax):
            same = [other for other in found if (other[6] or other[0]) == (row[6] or row[0])]
            if len(same) < max_per_doc and row[10:12] not in [other[10:12] for other in same]:
                found.append(row)
            if len(found) == wanted:
                return True
        return ranking == "recent" and bool(found)

    enough = add(0, query, run_expr(query)) or syntax == "boolean"
    d_where, d_args = _doc_where(where, args[1:])
    if (
        not found
        and d_where
        and db.execute("SELECT 1 FROM documents d WHERE " + " AND ".join(d_where) + " LIMIT 1", d_args).fetchone()
        is None
    ):
        return empty_envelope
    if not enough and len(tokens) >= 2:
        bridged = _metadata_bridge(
            db,
            tokens,
            select_prefix,
            where,
            args[1:],
            pool,
            wanted,
            ranking,
            registry,
            _has_docs_fts(db),
            max_per_doc=max_per_doc,
            compiled=compiled,
            forgotten_matcher=fmatcher,
            date_expr=date_expr,
        )
        enough = add(0, query, bridged)
    if not enough:
        rungs, weight, need = _relaxed_rungs(db, tokens, query)
        for step, expr in rungs:
            if add(step, expr, run_expr(expr, step)):
                break

    results = []
    looks = [(token, _look(token)) for token in weight]
    for row in found:
        mtime_s = _when(row) / 1e9
        mtime_iso = datetime.datetime.fromtimestamp(mtime_s, tz=datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        text = row[2] or ""
        if isinstance(text, int):  # from the last step, so expr is still the right one
            text = db.execute(f"SELECT {snippet} FROM chunks_fts WHERE chunks_fts MATCH ? AND rowid=?", [expr, text]).fetchone()[0]
        item: dict[str, Any] = {
            "path": row[0],
            "title": row[1],
            "snippet": clean_highlighted_snippet(text, hl_open, hl_close),
            "heading": row[12] if isinstance(row[12], str) and row[12] else "",
            "start_line": row[10] if row[10] is not None else 1,
            "end_line": row[11] if row[11] is not None else 1,
            "mtime": mtime_s,
            "modified_time": mtime_iso,
            "kind": row[4],
            "source_id": row[5],
            "content_sha256": row[6],
            "extracted_sha256": row[8],
            "visibility": row[7],
        }
        if isinstance(row[9], int) and row[9] > 0:
            item["size_bytes"] = row[9]
        if isinstance(row[12], str) and row[12]:
            item["section_heading"] = row[12]
        shown = _plain(" ".join((row[14], item["heading"], row[1] or "", row[0]))) if weight else ""
        missing = [token for token, look in looks if not _has(shown, look)]
        if len(missing) > MISSING_MAX:  # in a long question the rarest ones say enough
            rarest = sorted(missing, key=weight.__getitem__, reverse=True)[:MISSING_MAX]
            missing = [token for token in missing if token in rarest]
        if missing:
            item["missing"] = missing
        results.append(item)

    return {
        "schema_version": 1,
        "policy_version": registry["policy_version"],
        "generation_id": meta.get("generation_id"),
        "completed_at": meta.get("completed_at"),
        "last_run_status": meta.get("last_run_status"),
        "query_sent": sent,
        "rung": rung,
        "relaxed": rung > 0,
        "count": len(results),
        "results": results,
    }


def internal_search(database: str | Path, request: dict[str, Any], registry: dict[str, Any]) -> dict[str, Any]:
    reg = with_forgotten(registry, Path(database).parent)
    db = connect(database)
    try:
        return _search_db(db, request, reg)
    finally:
        db.close()


def _timeline_db(db: sqlite3.Connection, request: dict[str, Any], registry: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise ValueError("timeline request must be an object")
    meta = metadata(db)
    raw_limit = request.get("limit", 20)
    if isinstance(raw_limit, bool) or not isinstance(raw_limit, (int, float)) or not math.isfinite(raw_limit):
        raise ValueError("limit must be an integer")
    wanted = min(max(int(raw_limit), 1), 50)

    win_val = request.get("window_seconds")
    if win_val is None and request.get("window"):
        win_val = parse_duration(request.get("window"), "window")
    if win_val is not None:
        if isinstance(win_val, bool) or not isinstance(win_val, (int, float)):
            raise ValueError("window must be a valid duration")
        win_val = float(win_val)
        if not math.isfinite(win_val) or win_val <= 0:
            raise ValueError("window must be a positive finite duration")

    since_val = request.get("since_seconds")
    if since_val is None and request.get("since"):
        since_val = parse_duration(request.get("since"), "since")
    if since_val is not None:
        if isinstance(since_val, bool) or not isinstance(since_val, (int, float)):
            raise ValueError("since must be a valid duration")
        since_val = float(since_val)
        if not math.isfinite(since_val) or since_val <= 0:
            raise ValueError("since must be a positive finite duration")

    envelope = {
        "schema_version": 1,
        "policy_version": registry["policy_version"],
        "generation_id": meta.get("generation_id"),
        "completed_at": meta.get("completed_at"),
        "last_run_status": meta.get("last_run_status"),
    }

    where: list[str] = []
    args: list[Any] = []
    center: float | None = None
    win: float | None = None
    order_by = "d.mtime_ns DESC"
    order_args: list[Any] = []

    compiled, fmatcher = _compile_search_policy(registry)

    around_path = request.get("around_path")
    around_time = request.get("around_time")
    around_mtime = request.get("around_mtime")

    if around_path is not None and around_path != "":
        if not isinstance(around_path, str) or "\x00" in around_path or len(around_path) > 4096:
            raise ValueError("around_path must be a valid string")
        if not os.path.isabs(around_path) or ".." in Path(around_path).parts:
            raise ValueError("around_path must be an absolute path without '..'")
        win = win_val if win_val is not None else 7200.0
        target_path, _ = canonical_disk_path(around_path)
        if not _policy_ok(
            target_path,
            registry,
            already_real=False,
            compiled=compiled,
            forgotten_matcher=fmatcher,
        ):
            return {**envelope, "center_mtime": None, "window_seconds": win, "count": 0, "results": []}
        row = db.execute("SELECT mtime_ns FROM documents WHERE path=?", (target_path,)).fetchone()
        if not row:
            return {**envelope, "center_mtime": None, "window_seconds": win, "count": 0, "results": []}
        center_ns = int(row[0])
        center = center_ns / 1e9
        lo_ns = int((center - win) * 1e9)
        hi_ns = int((center + win) * 1e9)
        where.append("d.mtime_ns BETWEEN ? AND ?")
        args.extend([lo_ns, hi_ns])
        order_by = "ABS(d.mtime_ns - ?) ASC, d.mtime_ns DESC"
        order_args = [center_ns]
    elif around_time is not None and around_time != "":
        center = parse_iso_timestamp(around_time)
        win = win_val if win_val is not None else 7200.0
        center_ns = int(center * 1e9)
        lo_ns = int((center - win) * 1e9)
        hi_ns = int((center + win) * 1e9)
        where.append("d.mtime_ns BETWEEN ? AND ?")
        args.extend([lo_ns, hi_ns])
        order_by = "ABS(d.mtime_ns - ?) ASC, d.mtime_ns DESC"
        order_args = [center_ns]
    elif around_mtime is not None:
        if isinstance(around_mtime, bool) or not isinstance(around_mtime, (int, float)):
            raise ValueError("around_mtime must be a number")
        center = float(around_mtime)
        if not math.isfinite(center):
            raise ValueError("around_mtime must be finite")
        win = win_val if win_val is not None else 7200.0
        center_ns = int(center * 1e9)
        lo_ns = int((center - win) * 1e9)
        hi_ns = int((center + win) * 1e9)
        where.append("d.mtime_ns BETWEEN ? AND ?")
        args.extend([lo_ns, hi_ns])
        order_by = "ABS(d.mtime_ns - ?) ASC, d.mtime_ns DESC"
        order_args = [center_ns]
    else:
        effective_since = since_val if since_val is not None else 86400.0
        where.append("d.mtime_ns >= ?")
        args.append(int((time.time() - effective_since) * 1e9))

    folder = request.get("folder") or request.get("root")
    if folder:
        root = validate_folder_filter(folder)
        assert root is not None
        root_clean = root.rstrip("/") or "/"
        escaped = root_clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(d.path=? OR d.path LIKE ? ESCAPE '\\')")
        args.extend([root_clean, (escaped if root_clean != "/" else "") + "/%"])

    kinds = _resolve_chats_filter(request)
    if kinds:
        where.append("d.kind IN (" + ",".join("?" for _ in kinds) + ")")
        args.extend(kinds)

    size_select = _doc_size_select(db)
    sql = (
        f"SELECT d.path,d.title,d.mtime_ns,d.kind,d.source_id,d.sha256,d.extracted_sha256,"
        f"d.visibility{size_select} FROM documents d"
    )
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY " + order_by

    results = []
    for row in db.execute(sql, [*args, *order_args]):
        if not _allowed_hit(row[0], registry, compiled, fmatcher):
            continue
        mtime_s = row[2] / 1e9
        mtime_iso = datetime.datetime.fromtimestamp(mtime_s, tz=datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        item: dict[str, Any] = {
            "path": row[0],
            "title": row[1],
            "mtime": mtime_s,
            "modified_time": mtime_iso,
            "delta_seconds": round(mtime_s - center, 3) if center is not None else None,
            "kind": row[3],
            "source_id": row[4],
            "content_sha256": row[5],
            "extracted_sha256": row[6],
            "visibility": row[7],
        }
        if isinstance(row[8], int) and row[8] > 0:
            item["size_bytes"] = row[8]
        results.append(item)
        if len(results) == wanted:
            break
    return {
        **envelope,
        "center_mtime": center,
        "window_seconds": win,
        "count": len(results),
        "results": results,
    }


def internal_timeline(database: str | Path, request: dict[str, Any], registry: dict[str, Any]) -> dict[str, Any]:
    reg = with_forgotten(registry, Path(database).parent)
    db = connect(database)
    try:
        return _timeline_db(db, request, reg)
    finally:
        db.close()


def _inspect_source_statuses(
    reg: dict[str, Any],
    db_dir: Path,
) -> tuple[list[dict[str, Any]], list[str]]:
    folders: list[dict[str, Any]] = []
    warnings: list[str] = []
    for src in reg.get("sources", []):
        ok_root, reason, _stored = validate_source_root(
            src,
            beehaus_data_dir=db_dir,
            require_exists=True,
        )
        entry: dict[str, Any] = {
            "id": src["id"],
            "kind": src["kind"],
            "root": src["root"],
            "status": "ok",
        }
        if not ok_root:
            if reason == "root-moved":
                entry["status"] = "moved"
                msg = (
                    f"Source '{src['id']}' ({src['root']}) moved or became a symbolic link and is closed. "
                    "Run 'beehaus setup' again."
                )
                entry["message"] = msg
                warnings.append(msg)
            elif reason == "invalid-root":
                entry["status"] = "invalid"
                msg = (
                    f"Source '{src['id']}' ({src['root']}) no longer passes folder rules and is closed. "
                    "Run 'beehaus setup' again."
                )
                entry["message"] = msg
                warnings.append(msg)
            elif reason == "missing-root":
                if src.get("optional"):
                    entry["status"] = "missing_optional"
                else:
                    entry["status"] = "missing"
                    msg = (
                        f"Source '{src['id']}' ({src['root']}) is missing. "
                        "Run 'beehaus setup' again."
                    )
                    entry["message"] = msg
                    warnings.append(msg)
        folders.append(entry)
    return folders, warnings


MAX_SKIPPED_STATUS_ITEMS = 20


def internal_status(database: str | Path, registry: dict[str, Any]) -> dict[str, Any]:
    db_file = Path(database)
    reg = with_forgotten(registry, db_file.parent)
    folders, warnings = _inspect_source_statuses(reg, db_file.parent)
    for folder in folders:
        folder["left_out"] = []
    refresh_error = read_refresh_error(db_file.parent)
    if refresh_error:
        warnings.append(refresh_error)
    warnings.extend(unsearched_chats(reg))
    warnings.extend(retention_warnings(reg))
    if not db_file.exists():
        return {
            "schema_version": 1,
            "indexed": False,
            "files": 0,
            "chunks": 0,
            "skipped_files": 0,
            "skipped_items": [],
            "skipped_more": 0,
            "files_by_kind": {},
            "chunks_by_kind": {},
            "last_refresh": None,
            "last_run_status": "not_built",
            "folders": folders,
            "warnings": warnings,
            "refresh_error": refresh_error,
            "forgotten_count": len(reg.get("_forgotten", ())),
        }
    db = connect(db_file)
    try:
        warnings.extend(unreadable_chats(db, reg))
        meta = metadata(db)
        file_stat = db_file.stat()
        files_by_kind = dict(db.execute("SELECT kind, count(*) FROM documents GROUP BY kind"))
        chunks_by_kind = dict(
            db.execute(
                "SELECT d.kind, count(c.id) FROM documents d LEFT JOIN chunks c ON c.document_id=d.id GROUP BY d.kind"
            )
        )
        forgotten = reg.get("_forgotten", frozenset())
        fmatcher = compile_forgotten(forgotten) if forgotten else None
        left_out_map = left_out_folders(db, reg)
        for folder in folders:
            folder["left_out"] = left_out_map.get(str(folder["id"]), [])
        ph = ",".join("?" * len(SKIPPED_EXCLUSION_REASONS))
        excl_rows = db.execute(
            f"SELECT reason, path FROM exclusions WHERE reason IN ({ph}) ORDER BY rowid",
            tuple(SKIPPED_EXCLUSION_REASONS),
        ).fetchall()
        visible_skipped: list[dict[str, str]] = []
        total_visible_skipped = 0
        for reason, raw_path in excl_rows:
            p_str = str(raw_path or "")
            if fmatcher is not None and p_str and fmatcher.matches(p_str, already_real=True):
                continue
            total_visible_skipped += 1
            if len(visible_skipped) < MAX_SKIPPED_STATUS_ITEMS:
                clean_p = p_str.rstrip("/")
                name = os.path.basename(clean_p) or p_str
                visible_skipped.append({"name": name, "reason": str(reason)})
        skipped_files = total_visible_skipped
        skipped_more = max(0, total_visible_skipped - len(visible_skipped))
        return {
            "schema_version": 1,
            "indexed": True,
            "policy_version": reg["policy_version"],
            "generation_id": meta.get("generation_id"),
            "write_seq": int(meta["write_seq"]) if str(meta.get("write_seq", "")).isdigit() else None,
            "files": db.execute("SELECT count(*) FROM documents").fetchone()[0],
            "chunks": db.execute("SELECT count(*) FROM chunks").fetchone()[0],
            "skipped_files": skipped_files,
            "skipped_items": visible_skipped,
            "skipped_more": skipped_more,
            "files_by_kind": files_by_kind,
            "chunks_by_kind": chunks_by_kind,
            "last_refresh": meta.get("completed_at") or meta.get("last_run_at"),
            "last_run_at": meta.get("last_run_at"),
            "last_run_status": meta.get("last_run_status"),
            "db_size_bytes": file_stat.st_size,
            "folders": folders,
            "warnings": warnings,
            "refresh_error": refresh_error,
            "forgotten_count": len(reg.get("_forgotten", ())),
        }
    finally:
        db.close()
