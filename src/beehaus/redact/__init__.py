"""Secret redaction before indexing and on every read answer.

Table-driven, forward-only scanner with per-line fail-closed character budgets.
Preserves exact line counts so chunk line ranges and read offsets stay aligned.
"""

from __future__ import annotations

from .formats import KEY_FORMATS, pass_key_formats
from .names import pass_names_and_values
from .passes import pass_headers_cookies, pass_private_keys, pass_urls
from .words import (
    COMMAND_FLAGS,
    NON_SECRET_WORDS,
    SECRET_NAMES,
    TOO_COMPLEX_MARKER,
    WORK_LIMIT_FACTOR,
    CommandFlag,
    LineBudget,
    WorkBudget,
)

PASSES = (
    pass_private_keys,
    pass_urls,
    pass_key_formats,
    pass_headers_cookies,
    pass_names_and_values,
)

__all__ = [
    "COMMAND_FLAGS",
    "CommandFlag",
    "KEY_FORMATS",
    "LineBudget",
    "NON_SECRET_WORDS",
    "PASSES",
    "SECRET_NAMES",
    "TOO_COMPLEX_MARKER",
    "WORK_LIMIT_FACTOR",
    "WorkBudget",
    "redact_text",
    "redact_with_work",
]


def redact_with_work(text: str) -> tuple[str, int]:
    """Replace secrets with [removed: KIND], returning (redacted_text, chars_touched)."""
    if not text:
        return text, 0
    lines = text.splitlines(keepends=True)
    budget = WorkBudget(factor=WORK_LIMIT_FACTOR)
    mk_line = LineBudget
    line_budgets = [mk_line(len(line), budget) for line in lines]
    failed = [False] * len(lines)
    for redact_pass in PASSES:
        redact_pass(lines, line_budgets, failed)
    return "".join(lines), budget.touches


def redact_text(text: str) -> str:
    """Replace secrets with [removed: KIND] while preserving exact line counts."""
    return redact_with_work(text)[0]
