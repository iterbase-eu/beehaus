"""Module entrypoint for python3 -m beehaus."""

from __future__ import annotations

import sys

from . import sanitize_sys_path

sanitize_sys_path()

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
