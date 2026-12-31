"""Tests for nested source folders, adding denied-name folders, and directory-level data/ pruning."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from beehaus import cli, config, extract, sources


class NestedFoldersAndDataPruningTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="bh-nested-")
        self.base = Path(self._tmp.name).resolve()
        self.home = self.base / "home"
        self.db_dir = self.home / ".local" / "share" / "beehaus"
        self.home.mkdir(parents=True)
        (self.base / "tmp").mkdir()
        self.env = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "XDG_CACHE_HOME": str(self.home / ".cache"),
            "CLAUDE_CONFIG_DIR": str(self.home / ".claude"),
            "CODEX_HOME": str(self.home / ".codex"),
            "GEMINI_CLI_HOME": str(self.home),
            "TMPDIR": str(self.base / "tmp"),
            "PATH": "/usr/bin:/bin",
        }

    def tearDown(self) -> None:
        tempfile.tempdir = None
        self._tmp.cleanup()

    def _run_cli(self, *argv: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=True):
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    code = cli.main(list(argv))
                except SystemExit as exc:
                    code = int(exc.code) if isinstance(exc.code, int) else 1
        return code, out.getvalue(), err.getvalue()

    def _rows(self, sql: str) -> list[tuple[str, str]]:
        conn = sqlite3.connect(str(self.db_dir / "index.db"))
        try:
            return conn.execute(sql).fetchall()
        finally:
            conn.close()

    def test_data_pruned_at_directory_level_while_docs_data_is_indexed(self) -> None:
        notes = self.home / "notes"
        (notes / "data").mkdir(parents=True)
        (notes / "docs" / "data").mkdir(parents=True)
        (notes / "top.md").write_text("# Top\n", encoding="utf-8")
        (notes / "data" / "a.md").write_text("# A\n", encoding="utf-8")
        (notes / "data" / "b.md").write_text("# B\n", encoding="utf-8")
        (notes / "docs" / "data" / "spec.md").write_text("# Spec\n", encoding="utf-8")

        code, _, err = self._run_cli("add", str(notes))
        self.assertEqual(code, 0, err)
        docs = self._rows("SELECT path, source_id FROM documents ORDER BY path")
        self.assertEqual(
            docs,
            [
                (str(notes / "docs" / "data" / "spec.md"), "folder-notes"),
                (str(notes / "top.md"), "folder-notes"),
            ],
        )
        excl = self._rows("SELECT reason, path FROM exclusions ORDER BY path")
        self.assertEqual(excl, [("runtime-data", str(notes / "data"))])

    def test_add_denied_name_folder_cases_a_b_c_and_remove(self) -> None:
        # Case (a): add ~/notes/history alone; picked folder indexed, denied subfolder below it left out
        notes_a = self.home / "case_a" / "notes"
        hist_a = notes_a / "history"
        (hist_a / "backup").mkdir(parents=True)
        (hist_a / "old.md").write_text("# History A\nneedle_case_a\n", encoding="utf-8")
        (hist_a / "backup" / "copy.md").write_text("# Backup A\n", encoding="utf-8")

        code, out, err = self._run_cli("add", str(hist_a))
        self.assertEqual(code, 0, err)
        self.assertIn("Indexed 1 file(s).", out)
        self.assertEqual(
            self._rows("SELECT path, source_id FROM documents ORDER BY path"),
            [(str(hist_a / "old.md"), "folder-history")],
        )
        code_rd, out_rd, err_rd = self._run_cli("read", str(hist_a / "old.md"))
        self.assertEqual(code_rd, 0, err_rd)
        self.assertIn("needle_case_a", out_rd)

        # Case (b): add ~/notes first, then ~/notes/history, then remove ~/notes
        self._run_cli("uninstall", "--yes")
        notes_b = self.home / "case_b" / "notes"
        hist_b = notes_b / "history"
        (hist_b / "data").mkdir(parents=True)
        (notes_b / "top.md").write_text("# Top B\ntop_b\n", encoding="utf-8")
        (hist_b / "old.md").write_text("# Old B\nold_b\n", encoding="utf-8")
        (hist_b / "data" / "sub.md").write_text("# Sub data B\n", encoding="utf-8")

        self.assertEqual(self._run_cli("add", str(notes_b))[0], 0)
        c2, o2, e2 = self._run_cli("add", str(hist_b))
        self.assertEqual(c2, 0, e2)
        self.assertIn("Indexed 2 file(s).", o2)
        self.assertEqual(
            self._rows("SELECT path, source_id FROM documents ORDER BY path"),
            [
                (str(hist_b / "old.md"), "folder-history"),
                (str(notes_b / "top.md"), "folder-notes"),
            ],
        )
        self.assertEqual(
            self._rows("SELECT reason, path FROM exclusions ORDER BY path"),
            [("runtime-data", str(hist_b / "data"))],
        )
        _, st_b_raw, _ = self._run_cli("status", "--json")
        self.assertEqual(json.loads(st_b_raw)["skipped_files"], 0)

        self.assertEqual(self._run_cli("remove", str(notes_b))[0], 0)
        self.assertEqual(
            self._rows("SELECT path, source_id FROM documents ORDER BY path"),
            [(str(hist_b / "old.md"), "folder-history")],
        )
        _, s_out, _ = self._run_cli("search", "old_b", "--json")
        self.assertEqual(len(json.loads(s_out)["results"]), 1)

        # Case (c): add ~/notes/history first, then ~/notes, then remove ~/notes/history
        self._run_cli("uninstall", "--yes")
        notes_c = self.home / "case_c" / "notes"
        hist_c = notes_c / "history"
        hist_c.mkdir(parents=True)
        (notes_c / "top.md").write_text("# Top C\ntop_c\n", encoding="utf-8")
        (hist_c / "old.md").write_text("# Old C\nold_c\n", encoding="utf-8")

        self.assertEqual(self._run_cli("add", str(hist_c))[0], 0)
        self.assertEqual(self._run_cli("add", str(notes_c))[0], 0)
        self.assertEqual(
            self._rows("SELECT path, source_id FROM documents ORDER BY path"),
            [
                (str(hist_c / "old.md"), "folder-history"),
                (str(notes_c / "top.md"), "folder-notes"),
            ],
        )
        _, st_c_raw, _ = self._run_cli("status", "--json")
        self.assertEqual(json.loads(st_c_raw)["skipped_files"], 0)

        self.assertEqual(self._run_cli("remove", str(hist_c))[0], 0)
        self.assertEqual(
            self._rows("SELECT path, source_id FROM documents ORDER BY path"),
            [(str(notes_c / "top.md"), "folder-notes")],
        )

        # Same for ~/notes/data directly
        self._run_cli("uninstall", "--yes")
        notes_d = self.home / "case_d" / "notes"
        data_d = notes_d / "data"
        (data_d / "data").mkdir(parents=True)
        (notes_d / "top.md").write_text("# Top D\n", encoding="utf-8")
        (data_d / "ok.md").write_text("# Data D\nneedle_data_d\n", encoding="utf-8")
        (data_d / "data" / "inner.md").write_text("# Inner data\n", encoding="utf-8")

        self.assertEqual(self._run_cli("add", str(notes_d))[0], 0)
        self.assertEqual(self._run_cli("add", str(data_d))[0], 0)
        self.assertEqual(
            self._rows("SELECT path, source_id FROM documents ORDER BY path"),
            [
                (str(data_d / "ok.md"), "folder-data"),
                (str(notes_d / "top.md"), "folder-notes"),
            ],
        )

    def test_reportable_names_readable_rules_and_limits(self) -> None:
        notes = self.home / "notes_rules"
        notes.mkdir()
        (notes / "top.md").write_text("# Top\n", encoding="utf-8")

        reportable = (
            "history",
            "scratch",
            "backup",
            "backups",
            "data",
            "worktrees",
            "build",
            "dist",
            "target",
            "vendor",
            "tmp",
        )
        for name in reportable:
            d = notes / name
            d.mkdir()
            (d / "note.md").write_text(f"# {name}\n", encoding="utf-8")

        ignored = (
            ".git",
            "node_modules",
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".docker",
            ".password-store",
            ".cache",
            ".venv",
            "venv",
            "__pycache__",
            ".next",
            ".nuxt",
            ".codex-worktrees",
            ".pytest_cache",
            ".mypy_cache",
            ".tox",
            "old.bak",
            "copy.backup",
            "_restic-snap",
            ".tmp-dir",
        )
        for name in ignored:
            d = notes / name
            d.mkdir()
            (d / "note.md").write_text("# ignored\n", encoding="utf-8")

        # Empty, non-note extension, secret-shaped, oversized, symlink, and nested-denied folders are NOT reported
        (notes / "w_empty" / "history").mkdir(parents=True)
        (notes / "w_img" / "scratch").mkdir(parents=True)
        (notes / "w_img" / "scratch" / "p.png").write_bytes(b"\x89PNG")
        (notes / "w_sec" / "backup").mkdir(parents=True)
        (notes / "w_sec" / "backup" / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (notes / "w_sec" / "backup" / "auth.json").write_text("{}\n", encoding="utf-8")
        (notes / "w_big" / "backups").mkdir(parents=True)
        (notes / "w_big" / "backups" / "huge.md").write_bytes(b"a" * (extract.READ_DOCUMENT_MAX_BYTES + 1))
        outside = self.home / "outside.md"
        outside.write_text("# outside\n", encoding="utf-8")
        (notes / "w_sym" / "tmp").mkdir(parents=True)
        (notes / "w_sym" / "tmp" / "link.md").symlink_to(outside)
        (notes / "w_git" / "vendor" / ".git").mkdir(parents=True)
        (notes / "w_git" / "vendor" / ".git" / "a.md").write_text("# git\n", encoding="utf-8")

        # Folder exceeding 2,000 non-matching entries before a nested note hits the entry cap
        capped = notes / "w_cap" / "build"
        (capped / "deep").mkdir(parents=True)
        (capped / "deep" / "late.md").write_text("# late\n", encoding="utf-8")
        for idx in range(sources.LEFT_OUT_ENTRY_LIMIT + 50):
            (capped / f"obj_{idx:04d}.o").write_bytes(b"x")

        code, out, err = self._run_cli("add", str(notes))
        self.assertEqual(code, 0, err)
        self.assertIn("Indexed 1 file(s).", out)
        self.assertIn(
            "Left out because of their names: backup, backups and 9 more. To read one: beehaus add ~/notes_rules/backup",
            out,
        )
        _, st_raw, _ = self._run_cli("status", "--json")
        st = json.loads(st_raw)
        self.assertEqual(st["warnings"], [])
        self.assertEqual(st["folders"][0]["left_out"], sorted(reportable))

        # Adding a readable note into a previously empty left-out folder is seen by status immediately
        (notes / "w_empty" / "history" / "new.md").write_text("# new\n", encoding="utf-8")
        _, st2_raw, _ = self._run_cli("status", "--json")
        self.assertIn("w_empty/history", json.loads(st2_raw)["folders"][0]["left_out"])

        # Forgetting a left-out folder hides it immediately
        self.assertEqual(self._run_cli("forget", str(notes / "history"))[0], 0)
        _, st3_raw, _ = self._run_cli("status", "--json")
        self.assertNotIn("history", json.loads(st3_raw)["folders"][0]["left_out"])

    def test_50_folder_cap_and_setup_show_and_status_text_and_refresh_does_not_probe(self) -> None:
        notes = self.home / "many"
        notes.mkdir()
        (notes / "top.md").write_text("# Top\n", encoding="utf-8")
        for idx in range(60):
            d = notes / f"p{idx:02d}" / "history"
            d.mkdir(parents=True)
            (d / "n.md").write_text("# Note\n", encoding="utf-8")

        code, out, err = self._run_cli("setup", "--yes", "--no-chats", "--add-folder", str(notes))
        self.assertEqual(code, 0, err)
        self.assertIn(
            "Left out because of their names: p00/history, p01/history and 48 more. To read one: beehaus add ~/many/p00/history",
            out,
        )

        # status --json respects the 50-folder cap; plain status shows it quietly (not a warning)
        _, st_txt, _ = self._run_cli("status")
        self.assertIn("(left out: p00/history, p01/history and 48 more)", st_txt)
        self.assertNotIn("Warning:", st_txt)
        _, st_json, _ = self._run_cli("status", "--json")
        self.assertEqual(len(json.loads(st_json)["folders"][0]["left_out"]), 50)

        # setup --show names the already-read folder and its left-out summary without writing anything
        cfg_file = self.home / ".config" / "beehaus" / "config.json"
        before_cfg = cfg_file.read_bytes()
        c_show, out_show, err_show = self._run_cli("setup", "--show")
        self.assertEqual(c_show, 0, err_show)
        self.assertIn("Folders already read:", out_show)
        self.assertIn("~/many (left out: p00/history, p01/history and 48 more)", out_show)
        self.assertIn("To read a left-out folder:", out_show)
        self.assertTrue(out_show.strip().splitlines()[-1].endswith("setup --yes --chats CHATS"))
        self.assertEqual(cfg_file.read_bytes(), before_cfg)

        # refresh never calls left_out_folders
        with mock.patch.object(sources, "left_out_folders", side_effect=AssertionError("refresh must not probe")):
            c_ref, _, e_ref = self._run_cli("refresh")
        self.assertEqual(c_ref, 0, e_ref)

        # Spaces in path are shell-quoted in `To read one:`
        spaced = self.home / "my notes"
        (spaced / "history").mkdir(parents=True)
        (spaced / "top.md").write_text("# Spaced\n", encoding="utf-8")
        (spaced / "history" / "h.md").write_text("# H\n", encoding="utf-8")
        c_sp, out_sp, e_sp = self._run_cli("add", str(spaced))
        self.assertEqual(c_sp, 0, e_sp)
        self.assertIn("Left out because of their names: history. To read one: beehaus add ~/'my notes/history'", out_sp)


if __name__ == "__main__":
    unittest.main()
