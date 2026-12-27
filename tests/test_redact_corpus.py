"""Proof against false positives over the installed Python standard library (*.py)."""

from __future__ import annotations

import sys
import sysconfig
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import redact


class RedactCorpusTest(unittest.TestCase):
    def test_python_stdlib_corpus_damage_line_count_and_speed(self):
        stdlib_dir = Path(sysconfig.get_paths()["stdlib"])
        excluded_dirs = {"site-packages", "dist-packages", "test", "tests", "idle_test"}
        py_files = sorted(
            path
            for path in stdlib_dir.rglob("*.py")
            if not any(part in excluded_dirs for part in path.relative_to(stdlib_dir).parent.parts)
        )
        self.assertGreater(len(py_files), 100, f"expected stdlib .py files under {stdlib_dir}")

        texts: list[tuple[Path, str]] = []
        for path in py_files:
            try:
                texts.append((path, path.read_text(encoding="utf-8", errors="replace")))
            except OSError:
                continue

        total_lines = 0
        changed_lines = 0
        t0 = time.process_time()
        for path, raw in texts:
            cleaned = redact.redact_text(raw)
            self.assertEqual(
                cleaned.count("\n"),
                raw.count("\n"),
                f"newline count changed in {path.name}",
            )
            orig_lines = raw.splitlines()
            out_lines = cleaned.splitlines()
            self.assertEqual(
                len(out_lines),
                len(orig_lines),
                f"line count changed in {path.name}",
            )
            total_lines += len(orig_lines)
            for before, after in zip(orig_lines, out_lines):
                if before != after:
                    changed_lines += 1
        elapsed = time.process_time() - t0

        self.assertGreater(total_lines, 10_000)
        self.assertLess(
            elapsed,
            10.0,
            f"stdlib corpus redaction took {elapsed:.2f}s (>= 10.0s)",
        )
        max_allowed = total_lines / 5000.0
        self.assertLessEqual(
            changed_lines,
            max_allowed,
            f"changed {changed_lines} of {total_lines} lines (> 1 in 5000: {max_allowed:.1f})",
        )


if __name__ == "__main__":
    unittest.main()
