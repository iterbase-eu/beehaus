"""Tests for compiling search policy once per search and keeping refresh complete with remembered skips."""

from __future__ import annotations

import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import config, policy, redact, search, writer


def _make_flaky_redact(trigger: str):
    """Return a redact_text wrapper that hangs on lines containing trigger."""
    real_redact = redact.redact_text

    def flaky(text: str) -> str:
        """Simulate catastrophic regex work for files containing trigger."""
        if trigger in text:
            re.search(r"(a+)+$", "a" * 45 + "!")
        return real_redact(text)

    return flaky


class SearchPolicyCacheAndSkipsTest(unittest.TestCase):
    def _env(self, base: Path) -> dict[str, str]:
        """Build an isolated environment dictionary under base."""
        (base / "h").mkdir(parents=True, exist_ok=True)
        return {
            "HOME": str(base / "h"),
            "XDG_CONFIG_HOME": str(base / "c"),
            "XDG_DATA_HOME": str(base / "d"),
        }

    def _assert_compiled_once(
        self,
        db_file: Path,
        reg: dict[str, object],
        hidden: Path,
        req: dict[str, object],
    ) -> dict[str, object]:
        """Run one search while asserting compile_registry and compile_forgotten run once."""
        with (
            mock.patch.object(
                policy, "compile_registry", wraps=policy.compile_registry
            ) as reg_spy,
            mock.patch.object(
                policy, "compile_forgotten", wraps=policy.compile_forgotten
            ) as fg_spy,
            mock.patch.object(
                policy, "ForgottenMatcher", wraps=policy.ForgottenMatcher
            ) as fm_spy,
        ):
            res = search.internal_search(db_file, req, reg)
        self.assertGreater(res["count"], 0)
        self.assertNotIn(str(hidden), [r["path"] for r in res["results"]])
        self.assertEqual(reg_spy.call_count, 1)
        self.assertEqual(fg_spy.call_count, 1)
        self.assertEqual(fm_spy.call_count, 1)
        return res

    def test_compiles_rules_and_forgotten_once_per_search_and_timeline(self) -> None:
        """Each search or timeline compiles folder rules and forgotten paths exactly once."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            proj = base / "h" / "proj"
            proj.mkdir()
            for i in range(45):
                extra = " c9relax_a c9relax_b" if i < 12 else ""
                (proj / f"doc_{i:02d}.md").write_text(
                    f"# Title c9title_{i:02d}\nc9commonword alpha beta{extra} {i}\n",
                    encoding="utf-8",
                )
            hidden = proj / "doc_00.md"
            ddir = base / "d" / "beehaus"

            with mock.patch.dict(os.environ, env):
                reg = config.default_config(
                    [{"id": "proj", "root": str(proj), "kind": "doc", "visibility": "local"}]
                )
                writer.reindex(ddir, reg)
                policy.forget_path(ddir, hidden, purge_index=False, roots=[str(proj)])
                db_file = ddir / "index.db"

                queries = [
                    {"query": "c9commonword", "ranking": "hybrid", "limit": 15},
                    {"query": "c9commonword", "ranking": "bm25", "limit": 20},
                    {"query": "c9commonword", "ranking": "recent", "limit": 15},
                    {"query": "c9title_05 c9commonword", "ranking": "hybrid", "limit": 10},
                    {"query": "c9relax_a c9relax_b zzzabsentc9", "ranking": "hybrid", "limit": 10},
                ]
                for req in queries:
                    with self.subTest(req=req):
                        self._assert_compiled_once(db_file, reg, hidden, req)

                with (
                    mock.patch.object(
                        policy, "compile_registry", wraps=policy.compile_registry
                    ) as reg_spy,
                    mock.patch.object(
                        policy, "compile_forgotten", wraps=policy.compile_forgotten
                    ) as fg_spy,
                ):
                    tl = search.internal_timeline(db_file, {"limit": 20}, reg)
                self.assertGreater(tl["count"], 0)
                self.assertEqual(reg_spy.call_count, 1)
                self.assertEqual(fg_spy.call_count, 1)

    def test_search_with_large_parent_folder_stays_fast(self) -> None:
        """A search inside a large parent folder avoids per-hit directory scans."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            big_parent = base / "h" / "big_parent"
            big_parent.mkdir()
            for i in range(2500):
                (big_parent / f"sibling_{i:04d}.tmp").write_bytes(b"")
            proj = big_parent / "proj"
            proj.mkdir()
            for i in range(45):
                (proj / f"item_{i:02d}.md").write_text(
                    f"c9bigparentneedle entry {i}\n",
                    encoding="utf-8",
                )
            ddir = base / "d" / "beehaus"

            with mock.patch.dict(os.environ, env):
                reg = config.default_config(
                    [{"id": "proj", "root": str(proj), "kind": "doc", "visibility": "local"}]
                )
                writer.reindex(ddir, reg)
                db_file = ddir / "index.db"
                with mock.patch.object(
                    policy, "validate_source_root", wraps=policy.validate_source_root
                ) as root_spy:
                    t0 = time.perf_counter()
                    res = search.internal_search(
                        db_file,
                        {"query": "c9bigparentneedle", "limit": 10},
                        reg,
                    )
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(res["count"], 10)
                self.assertEqual(root_spy.call_count, 1)
                self.assertLess(elapsed_ms, 80.0, f"search too slow: {elapsed_ms:.1f}ms")

    def test_remembered_skipped_files_keep_refresh_complete_and_listed(self) -> None:
        """Timed-out or NUL remembered skips do not mark refresh incomplete or freeze status."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            docs = base / "h" / "docs"
            docs.mkdir()
            good = docs / "good_c10.md"
            good.write_text("c10_good_content\n", encoding="utf-8")
            slow = docs / "slow_c10.md"
            slow.write_text("C10_HANG_MARKER body\n", encoding="utf-8")
            nul = docs / "nul_c10.md"
            nul.write_bytes(b"hello\x00world\n")
            ddir = base / "d" / "beehaus"
            flaky = _make_flaky_redact("C10_HANG_MARKER")

            with mock.patch.dict(os.environ, env):
                reg = config.default_config(
                    [{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}]
                )
                with mock.patch.object(writer, "redact_text", side_effect=flaky):
                    s1 = writer.reindex(ddir, reg, file_timeout_seconds=0.2)
                self.assertTrue(s1["complete"])
                self.assertEqual(s1["indexed"], 1)

                st1 = search.internal_status(ddir / "index.db", reg)
                self.assertEqual(st1["last_run_status"], "success")
                by_name = {item["name"]: item["reason"] for item in st1["skipped_items"]}
                self.assertEqual(by_name.get(slow.name), "file-timeout")
                self.assertEqual(by_name.get(nul.name), "binary-nul")

                old_ts = "2020-01-01T00:00:00Z"
                conn = sqlite3.connect(ddir / "index.db")
                try:
                    conn.execute(
                        "UPDATE meta SET value=? WHERE key IN ('completed_at', 'last_success_at')",
                        (old_ts,),
                    )
                    conn.commit()
                finally:
                    conn.close()

                with mock.patch.object(writer, "redact_text", side_effect=flaky):
                    s2 = writer.reindex(ddir, reg, file_timeout_seconds=0.2)
                self.assertTrue(s2["complete"])
                st2 = search.internal_status(ddir / "index.db", reg)
                self.assertEqual(st2["last_run_status"], "success")
                self.assertNotEqual(st2["last_refresh"], old_ts)
                by_name2 = {item["name"]: item["reason"] for item in st2["skipped_items"]}
                self.assertEqual(by_name2.get(slow.name), "file-timeout")
                self.assertEqual(by_name2.get(nul.name), "binary-nul")


if __name__ == "__main__":
    unittest.main()
