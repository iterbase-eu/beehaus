"""Beehaus local search package for AI agent chats and project folders."""

from __future__ import annotations

import os
import sys

__version__ = "1.0.0"
LAUNCHER_ARG_PREFIX = "--_beehaus-launcher="
_LAUNCHER_PATH: str | None = None


def set_launcher_path(path: str | None) -> None:
    """Record the validated absolute launcher path passed as the hidden first argument."""
    global _LAUNCHER_PATH
    valid = (
        isinstance(path, str)
        and os.path.isabs(path)
        and os.path.isfile(path)
        and os.access(path, os.X_OK)
    )
    _LAUNCHER_PATH = path if valid else None


def get_launcher_path() -> str | None:
    """Return the validated launcher path for this process, or None if not started via launcher."""
    if _LAUNCHER_PATH and os.path.isfile(_LAUNCHER_PATH) and os.access(_LAUNCHER_PATH, os.X_OK):
        return _LAUNCHER_PATH
    return None


def _package_parent_real() -> str:
    return os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def sanitize_sys_path() -> None:
    """Remove empty entries and the current working directory from sys.path
    unless the beehaus package itself is installed there."""
    pkg_parent = _package_parent_real()
    repo_root = (
        os.path.dirname(pkg_parent)
        if os.path.basename(pkg_parent) == "src"
        else None
    )
    try:
        cwd_real = os.path.realpath(os.getcwd())
    except OSError:
        cwd_real = None

    cleaned: list[str] = []
    for entry in sys.path:
        if entry in ("", "."):
            if cwd_real is not None and cwd_real == pkg_parent:
                cleaned.append(entry)
            continue
        if cwd_real is not None:
            try:
                entry_real = os.path.realpath(os.path.abspath(entry))
            except OSError:
                cleaned.append(entry)
                continue
            if entry_real == cwd_real and entry_real != pkg_parent and entry_real != repo_root:
                continue
        cleaned.append(entry)
    sys.path[:] = cleaned


sanitize_sys_path()
