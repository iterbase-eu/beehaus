"""Tests for broken Claude settings.json on setup --enable-recall,
fast walk with known-real paths while external policy checks stay full,
and OS refusal of non-UTF-8 filenames in odd-files tests."""

from __future__ import annotations

import builtins
import errno
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import cli, config, guards, policy, search, sources, writer


class SetupWalkEdgeCasesTest(unittest.TestCase):
    def test_setup_enable_recall_on_broken_settings_leaves_file_saves_rest_builds_index_and_exits_1(self):
        broken_payloads = [
            ("invalid_json", b"{not valid json\n"),
            ("non_object_json", b"[1, 2, 3]\n"),
            ("invalid_utf8", b"\xff\xfe{bad\n"),
            ("hooks_not_object", b'{"hooks": "wrong"}\n'),
            ("ups_not_list", b'{"hooks": {"UserPromptSubmit": {}}}\n'),
        ]
        for label, raw_bytes in broken_payloads:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    fake_home = base / "home_h4"
                    proj = fake_home / "notes_h4"
                    proj.mkdir(parents=True)
                    (proj / "guide.md").write_text(
                        f"# Guide {label}\nmarker_{label}_indexed_ok\n",
                        encoding="utf-8",
                    )
                    claude_dir = fake_home / ".claude"
                    claude_dir.mkdir(parents=True)
                    settings_file = claude_dir / "settings.json"
                    settings_file.write_bytes(raw_bytes)

                    cfg_root = base / "xdg_cfg"
                    data_root = base / "xdg_data"
                    env = {
                        "HOME": str(fake_home),
                        "XDG_CONFIG_HOME": str(cfg_root),
                        "XDG_DATA_HOME": str(data_root),
                    }
                    with mock.patch.dict(os.environ, env):
                        out_buf = io.StringIO()
                        err_buf = io.StringIO()
                        with mock.patch("sys.stdout", out_buf), mock.patch("sys.stderr", err_buf):
                            rc = cli.main(
                                [
                                    "setup",
                                    "--yes",
                                    "--no-chats",
                                    "--add-folder",
                                    str(proj),
                                    "--enable-recall",
                                ]
                            )
                        self.assertEqual(rc, 1)
                        # Broken settings.json left byte-for-byte untouched
                        self.assertEqual(settings_file.read_bytes(), raw_bytes)
                        # Single-sentence error on stderr with path and no traceback
                        err_text = err_buf.getvalue().strip()
                        self.assertNotIn("Traceback", err_text)
                        self.assertEqual(len(err_text.splitlines()), 1, f"expected one sentence, got: {err_text!r}")
                        self.assertIn(str(settings_file), err_text)
                        # Rest of setup was saved (without fake recall_hook) and index was built
                        saved = config.load_config()
                        assert saved is not None
                        self.assertEqual(len(saved["sources"]), 1)
                        self.assertNotIn("recall_hook", saved.get("registered", {}))
                        res = search.internal_search(
                            config.data_dir() / "index.db",
                            {"query": f"marker_{label}_indexed_ok"},
                            saved,
                        )
                        self.assertEqual(res["count"], 1)

        # Subprocess verification on invalid JSON to guarantee exit 1 and zero traceback
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_home = base / "home_sub"
            proj = fake_home / "proj"
            proj.mkdir(parents=True)
            (proj / "doc.md").write_text("subproc_h4_marker\n", encoding="utf-8")
            settings_file = fake_home / ".claude" / "settings.json"
            settings_file.parent.mkdir(parents=True)
            settings_file.write_text("{broken", encoding="utf-8")
            env = dict(
                os.environ,
                HOME=str(fake_home),
                XDG_CONFIG_HOME=str(base / "cfg"),
                XDG_DATA_HOME=str(base / "data"),
                PYTHONPATH=str(REPO_ROOT / "src"),
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "beehaus",
                    "setup",
                    "--yes",
                    "--no-chats",
                    "--add-folder",
                    str(proj),
                    "--enable-recall",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(settings_file.read_text(encoding="utf-8"), "{broken")
            self.assertNotIn("Traceback", proc.stderr)
            self.assertEqual(len(proc.stderr.strip().splitlines()), 1)
            self.assertIn(str(settings_file), proc.stderr)
            self.assertTrue((base / "cfg" / "beehaus" / "config.json").is_file())
            self.assertTrue((base / "data" / "beehaus" / "index.db").is_file())

    def test_walk_and_refresh_avoid_per_entry_realpath_while_external_checks_stay_full(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            db_dir = base / "db"
            for d in range(10):
                folder = docs / f"sub_{d:02d}"
                folder.mkdir(parents=True)
                for f in range(5):
                    (folder / f"doc_{f:02d}.md").write_text(
                        f"# Doc {d}-{f}\ncontent_{d}_{f}\n",
                        encoding="utf-8",
                    )
            reg = config.default_config([sources.make_folder_source(docs)])
            writer.reindex(db_dir, reg)

            # On walk + no-change refresh over 50 files in 10 folders, realpath must stay O(sources), not O(files)
            real_realpath = os.path.realpath
            calls = []

            def counting_realpath(p, *args, **kwargs):
                calls.append(str(p))
                return real_realpath(p, *args, **kwargs)

            with mock.patch("os.path.realpath", side_effect=counting_realpath):
                res = writer.reindex(db_dir, reg)
            self.assertEqual(res["unchanged"], 50)
            self.assertLess(len(calls), 15, f"expected O(sources) realpath calls, got {len(calls)}")

            # External checks (policy, forget, search filter, guarded read) still resolve symlinks
            link_docs = base / "link_docs"
            link_docs.symlink_to(docs)
            target_via_link = link_docs / "sub_00" / "doc_00.md"
            self.assertTrue(policy.policy(target_via_link, reg)["ok"])

            # Forgetting via symlinked path blocks canonical file in policy, search, and read
            policy.forget_path(db_dir, target_via_link)
            reg_f = policy.with_forgotten(reg, db_dir)
            self.assertFalse(policy.policy(docs / "sub_00" / "doc_00.md", reg_f)["ok"])
            srch = search.internal_search(
                db_dir / "index.db",
                {"query": "content_0_0", "folder": str(link_docs / "sub_00")},
                reg,
            )
            self.assertEqual(srch["count"], 0)
            with self.assertRaises(guards.GuardError) as ctx:
                guards.read_guarded(
                    str(target_via_link),
                    session=None,
                    registry=reg,
                    db_dir=db_dir,
                    require_session=False,
                )
            self.assertEqual(ctx.exception.code, "FORGOTTEN")

    def test_odd_files_test_passes_when_os_refuses_invalid_utf8_filename(self):
        from tests.test_symlinks_odd_private import SymlinksOddFilesPrivateFoldersTest

        real_open = builtins.open

        def macos_like_open(file, *args, **kwargs):
            if isinstance(file, bytes) and b"\xff" in file:
                raise OSError(errno.EILSEQ, "Illegal byte sequence")
            return real_open(file, *args, **kwargs)

        case = SymlinksOddFilesPrivateFoldersTest("test_odd_files_are_skipped_counted_and_reported_by_status")
        with mock.patch("builtins.open", side_effect=macos_like_open):
            case.test_odd_files_are_skipped_counted_and_reported_by_status()


if __name__ == "__main__":
    unittest.main()
