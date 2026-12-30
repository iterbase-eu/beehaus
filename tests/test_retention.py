"""Tests for chat retention inspection, byte-preserving settings edits, setup, status, and uninstall."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import cli, config, register, retention


def _write_claude_chat(home: Path, name: str = "c1.jsonl") -> Path:
    folder = home / ".claude" / "projects" / "-work-shop"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(
        json.dumps({"type": "user", "message": {"content": "Fix login cookie timeout"}}) + "\n",
        encoding="utf-8",
    )
    return path


def _write_gemini_chat(home: Path, name: str = "session-1.jsonl") -> Path:
    folder = home / ".gemini" / "tmp" / "shop" / "chats"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(
        json.dumps({"id": "1", "type": "user", "content": "Inspect footer color"}) + "\n",
        encoding="utf-8",
    )
    return path


class RetentionTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.fake_home = self.base / "home"
        self.fake_home.mkdir()
        self.cfg_root = self.base / "xdg_cfg"
        self.data_root = self.base / "xdg_data"
        self.cache_root = self.base / "xdg_cache"
        self.tmp_root = self.base / "tmp"
        self.tmp_root.mkdir()

        clean_env = dict(os.environ)
        for key in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME"):
            clean_env.pop(key, None)
        clean_env.update(
            {
                "HOME": str(self.fake_home),
                "XDG_CONFIG_HOME": str(self.cfg_root),
                "XDG_DATA_HOME": str(self.data_root),
                "XDG_CACHE_HOME": str(self.cache_root),
                "TMPDIR": str(self.tmp_root),
                "PATH": "/usr/bin:/bin",
            }
        )
        self.env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _interactive_cli(self, argv: list[str], answers: list[str]) -> tuple[int, str, str, list[str]]:
        asked: list[str] = []
        left = list(answers)

        def fake_input(question: str = "") -> str:
            asked.append(question)
            if not left:
                raise EOFError
            return left.pop(0)

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch("sys.stdin", mock.Mock(isatty=lambda: True)),
            mock.patch("sys.stdout", out),
            mock.patch("sys.stderr", err),
            mock.patch("builtins.input", fake_input),
        ):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue(), asked


class MonthMathAndPathsTest(RetentionTestCase):
    def test_months_to_days_formula(self) -> None:
        self.assertEqual(retention.months_to_days(1), 30)
        self.assertEqual(retention.months_to_days(3), 91)
        self.assertEqual(retention.months_to_days(6), 182)
        self.assertEqual(retention.months_to_days(12), 365)
        self.assertEqual(retention.months_to_days(24), 730)
        self.assertEqual(retention.months_to_days(120), 3650)

    def test_parse_months_accepts_1_to_120_only(self) -> None:
        self.assertEqual(retention.parse_months("1"), 1)
        self.assertEqual(retention.parse_months("12"), 12)
        self.assertEqual(retention.parse_months("120"), 120)
        for bad in ("", "0", "-1", "121", "1.5", "abc", "+12", "12m"):
            with self.subTest(bad=bad):
                self.assertIsNone(retention.parse_months(bad))

    def test_claude_config_dir_and_gemini_cli_home_move_settings_paths(self) -> None:
        custom_claude = self.base / "alt_claude"
        custom_gemini = self.base / "alt_gemini"
        with mock.patch.dict(
            os.environ,
            {"CLAUDE_CONFIG_DIR": str(custom_claude), "GEMINI_CLI_HOME": str(custom_gemini)},
        ):
            self.assertEqual(retention.settings_path_for("claude"), custom_claude / "settings.json")
            self.assertEqual(retention.settings_path_for("gemini-cli"), custom_gemini / ".gemini" / "settings.json")

    def test_gemini_max_age_units_match_source(self) -> None:
        target = self.fake_home / ".gemini" / "settings.json"
        target.parent.mkdir(parents=True)
        for spelling, expected_days, keeps_year in (
            ("12h", 0.5, False),
            ("24h", 1.0, False),
            ("7d", 7.0, False),
            ("4w", 28.0, False),
            ("6m", 180.0, False),
            ("12m", 360.0, True),
            ("365d", 365.0, True),
            ("53w", 371.0, True),
            ("8760h", 365.0, True),
        ):
            with self.subTest(spelling=spelling):
                target.write_text(json.dumps({"general": {"sessionRetention": {"maxAge": spelling}}}), encoding="utf-8")
                state = retention.inspect_retention("gemini-cli", settings_path=target)
                self.assertTrue(state.ok)
                self.assertAlmostEqual(state.days, expected_days)
                self.assertEqual(state.keeps_year, keeps_year)


class BytePreservingEditTest(RetentionTestCase):
    def test_creates_missing_file_with_0600_for_claude_and_gemini(self) -> None:
        c_path = self.fake_home / ".claude" / "settings.json"
        g_path = self.fake_home / ".gemini" / "settings.json"
        self.assertTrue(retention.set_retention("claude", 12, settings_path=c_path))
        self.assertTrue(retention.set_retention("gemini-cli", 12, settings_path=g_path))
        self.assertEqual(stat.S_IMODE(c_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(g_path.stat().st_mode), 0o600)
        self.assertEqual(json.loads(c_path.read_text("utf-8")), {"cleanupPeriodDays": 365})
        self.assertEqual(
            json.loads(g_path.read_text("utf-8")),
            {"general": {"sessionRetention": {"maxAge": "365d"}}},
        )

    def test_one_line_file_preserves_bytes(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b'{"model":"sonnet","verbose":true}')
        self.assertTrue(retention.set_retention("claude", 12, settings_path=target))
        self.assertEqual(target.read_bytes(), b'{"cleanupPeriodDays": 365, "model":"sonnet","verbose":true}')

    def test_tabs_preserved_byte_for_byte(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b'{\n\t"zebra": 1,\n\t"alpha": "keep\\u0020me"\n}\n')
        self.assertTrue(retention.set_retention("claude", 12, settings_path=target))
        self.assertEqual(
            target.read_bytes(),
            b'{\n\t"cleanupPeriodDays": 365,\n\t"zebra": 1,\n\t"alpha": "keep\\u0020me"\n}\n',
        )

    def test_crlf_preserved_without_bare_lf(self) -> None:
        target = self.fake_home / ".gemini" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b'{\r\n  "theme": "dark"\r\n}\r\n')
        self.assertTrue(retention.set_retention("gemini-cli", 12, settings_path=target))
        self.assertEqual(
            target.read_bytes(),
            b'{\r\n  "general": {"sessionRetention": {"maxAge": "365d"}},\r\n  "theme": "dark"\r\n}\r\n',
        )

    def test_utf8_bom_preserved(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b'\xef\xbb\xbf{\n  "cleanupPeriodDays": 30\n}\n')
        self.assertTrue(retention.set_retention("claude", 12, settings_path=target))
        self.assertEqual(target.read_bytes(), b'\xef\xbb\xbf{\n  "cleanupPeriodDays": 365\n}\n')

    def test_gemini_comments_and_url_strings_preserved_and_open_comment_refused(self) -> None:
        target = self.fake_home / ".gemini" / "settings.json"
        target.parent.mkdir(parents=True)
        original = (
            b"{\n"
            b"  // keep this header comment\n"
            b'  "homepage": "https://example.com/a//b/*c*/", /* inline block */\n'
            b'  "general": {\n'
            b'    "theme": "dark" // trailing comment\n'
            b"  }\n"
            b"}\n"
        )
        target.write_bytes(original)
        self.assertTrue(retention.set_retention("gemini-cli", 12, settings_path=target))
        after = target.read_bytes()
        self.assertIn(b"// keep this header comment", after)
        self.assertIn(b'"https://example.com/a//b/*c*/", /* inline block */', after)
        self.assertIn(b'    "sessionRetention": {"maxAge": "365d"},\n    "theme": "dark" // trailing comment', after)

        broken = b"{\n  /* unterminated comment\n  \"a\": 1\n}\n"
        target.write_bytes(broken)
        with self.assertRaises(retention.NotChanged):
            retention.set_retention("gemini-cli", 12, settings_path=target)
        self.assertEqual(target.read_bytes(), broken)

    def test_key_inside_another_object_is_not_touched(self) -> None:
        c_path = self.fake_home / ".claude" / "settings.json"
        c_path.parent.mkdir(parents=True)
        c_path.write_bytes(b'{\n  "nested": {"cleanupPeriodDays": 10},\n  "theme": "dark"\n}\n')
        self.assertTrue(retention.set_retention("claude", 12, settings_path=c_path))
        self.assertEqual(
            c_path.read_bytes(),
            b'{\n  "cleanupPeriodDays": 365,\n  "nested": {"cleanupPeriodDays": 10},\n  "theme": "dark"\n}\n',
        )

        g_path = self.fake_home / ".gemini" / "settings.json"
        g_path.parent.mkdir(parents=True)
        g_path.write_bytes(b'{\n  "other": {"general": {"sessionRetention": {"maxAge": "7d"}}}\n}\n')
        self.assertTrue(retention.set_retention("gemini-cli", 12, settings_path=g_path))
        self.assertEqual(
            g_path.read_bytes(),
            b'{\n  "general": {"sessionRetention": {"maxAge": "365d"}},\n  "other": {"general": {"sessionRetention": {"maxAge": "7d"}}}\n}\n',
        )

    def test_duplicate_key_leaves_file_untouched(self) -> None:
        c_path = self.fake_home / ".claude" / "settings.json"
        c_path.parent.mkdir(parents=True)
        c_orig = b'{\n  "cleanupPeriodDays": 10,\n  "cleanupPeriodDays": 20\n}\n'
        c_path.write_bytes(c_orig)
        with self.assertRaises(retention.NotChanged):
            retention.set_retention("claude", 12, settings_path=c_path)
        self.assertEqual(c_path.read_bytes(), c_orig)

        g_path = self.fake_home / ".gemini" / "settings.json"
        g_path.parent.mkdir(parents=True)
        g_orig = b'{"general": {"sessionRetention": {"maxAge": "7d", "maxAge": "14d"}}}\n'
        g_path.write_bytes(g_orig)
        with self.assertRaises(retention.NotChanged):
            retention.set_retention("gemini-cli", 12, settings_path=g_path)
        self.assertEqual(g_path.read_bytes(), g_orig)

    def test_empty_file_leaves_file_untouched(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"")
        with self.assertRaises(retention.NotChanged):
            retention.set_retention("claude", 12, settings_path=target)
        self.assertEqual(target.read_bytes(), b"")

    def test_empty_object_updates(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"{}")
        self.assertTrue(retention.set_retention("claude", 12, settings_path=target))
        self.assertEqual(target.read_bytes(), b'{"cleanupPeriodDays": 365}')

        target.write_bytes(b"{\n}\n")
        self.assertTrue(retention.set_retention("claude", 12, settings_path=target))
        self.assertEqual(target.read_bytes(), b'{\n  "cleanupPeriodDays": 365\n}\n')

    def test_list_instead_of_object_leaves_file_untouched(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"[1, 2, 3]\n")
        with self.assertRaises(retention.NotChanged):
            retention.set_retention("claude", 12, settings_path=target)
        self.assertEqual(target.read_bytes(), b"[1, 2, 3]\n")

    def test_symlink_and_permissions_preserved(self) -> None:
        dot_dir = self.fake_home / "dotfiles"
        dot_dir.mkdir()
        real_file = dot_dir / "settings.json"
        real_file.write_bytes(b'{\n  "model": "x"\n}\n')
        os.chmod(real_file, 0o640)
        link = self.fake_home / ".claude" / "settings.json"
        link.parent.mkdir(parents=True)
        link.symlink_to(real_file)

        self.assertTrue(retention.set_retention("claude", 12, settings_path=link))
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.resolve(), real_file.resolve())
        self.assertEqual(stat.S_IMODE(real_file.stat().st_mode), 0o640)
        self.assertEqual(real_file.read_bytes(), b'{\n  "cleanupPeriodDays": 365,\n  "model": "x"\n}\n')

    def test_unwritable_file_leaves_bytes_untouched(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        original = b'{"model": "x"}\n'
        target.write_bytes(original)
        os.chmod(target, 0o444)
        try:
            with self.assertRaises(retention.NotChanged):
                retention.set_retention("claude", 12, settings_path=target)
            self.assertEqual(target.read_bytes(), original)
        finally:
            os.chmod(target, 0o644)

    def test_concurrent_change_in_between_leaves_new_file_untouched(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b'{"a": 1}\n')
        other_bytes = b'{"a": 2}\n'
        real_verify = register._verify_unchanged

        def sneak(write_target: Path, expected_stat: os.stat_result, expected_bytes: bytes) -> None:
            write_target.write_bytes(other_bytes)
            real_verify(write_target, expected_stat, expected_bytes)

        with mock.patch("beehaus.register._verify_unchanged", side_effect=sneak):
            with self.assertRaises(retention.NotChanged) as ctx:
                retention.set_retention("claude", 12, settings_path=target)
        self.assertIn("changed while Beehaus was reading it", str(ctx.exception))
        self.assertEqual(target.read_bytes(), other_bytes)

    def test_gemini_nested_add_and_replace_all_levels(self) -> None:
        target = self.fake_home / ".gemini" / "settings.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        cases = (
            (b'{\n  "theme": "dark"\n}\n', b'{\n  "general": {"sessionRetention": {"maxAge": "365d"}},\n  "theme": "dark"\n}\n'),
            (b'{\n  "general": {\n    "vimMode": true\n  }\n}\n', b'{\n  "general": {\n    "sessionRetention": {"maxAge": "365d"},\n    "vimMode": true\n  }\n}\n'),
            (b'{\n  "general": {\n    "sessionRetention": {\n      "enabled": true\n    }\n  }\n}\n', b'{\n  "general": {\n    "sessionRetention": {\n      "maxAge": "365d",\n      "enabled": true\n    }\n  }\n}\n'),
            (b'{\n  "general": {\n    "sessionRetention": {\n      "enabled": true,\n      "maxAge": "14d"\n    }\n  }\n}\n', b'{\n  "general": {\n    "sessionRetention": {\n      "enabled": true,\n      "maxAge": "365d"\n    }\n  }\n}\n'),
        )
        for original, expected in cases:
            with self.subTest(original=original):
                target.write_bytes(original)
                self.assertTrue(retention.set_retention("gemini-cli", 12, settings_path=target))
                self.assertEqual(target.read_bytes(), expected)

    def test_directory_in_place_of_settings_file_is_left_untouched(self) -> None:
        target = self.fake_home / ".claude" / "settings.json"
        target.mkdir(parents=True, exist_ok=True)
        marker = target / "keep.txt"
        marker.write_bytes(b"stay\n")
        with self.assertRaises(retention.NotChanged):
            retention.set_retention("claude", 12, settings_path=target)
        self.assertEqual(marker.read_bytes(), b"stay\n")


class SetupStatusUninstallRetentionTest(RetentionTestCase):
    def test_interactive_setup_single_agent_default_enter_sets_12_months_and_receipt(self) -> None:
        _write_claude_chat(self.fake_home)
        code, out, _err, asked = self._interactive_cli(["setup", "--no-index"], ["", "", "", ""])
        self.assertEqual(code, 0)
        self.assertIn("Claude Code in the terminal deletes your chats after 30 days. Then nobody finds them any more.", out)
        self.assertEqual(asked[1], "Shall it keep them longer? [Y/n] ")
        self.assertEqual(asked[2], "For how many months? [12] ")
        self.assertIn('This goes into ~/.claude/settings.json: "cleanupPeriodDays": 365', out)
        settings = self.fake_home / ".claude" / "settings.json"
        self.assertEqual(json.loads(settings.read_text("utf-8")), {"cleanupPeriodDays": 365})
        cfg = config.load_config()
        assert cfg is not None
        self.assertEqual(cfg["registered"]["retention"], {"claude": 12})
        self.assertEqual(cfg["retention_asked"], ["claude"])

    def test_interactive_setup_both_agents_same_days_and_one_line_per_file(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        code, out, _err, asked = self._interactive_cli(["setup", "--no-index"], ["", "", "", "24", ""])
        self.assertEqual(code, 0)
        self.assertIn("Claude Code in the terminal and Gemini CLI delete your chats after 30 days. Then nobody finds them any more.", out)
        self.assertEqual(asked[2], "Shall they keep them longer? [Y/n] ")
        self.assertEqual(asked[3], "For how many months? [12] ")
        self.assertIn('This goes into ~/.claude/settings.json: "cleanupPeriodDays": 730', out)
        self.assertIn('This goes into ~/.gemini/settings.json: "general": {"sessionRetention": {"maxAge": "730d"}}', out)

    def test_interactive_setup_shows_real_days_in_force(self) -> None:
        _write_claude_chat(self.fake_home)
        settings = self.fake_home / ".claude" / "settings.json"
        settings.write_text('{"cleanupPeriodDays": 14}\n', encoding="utf-8")
        code, out, _err, _asked = self._interactive_cli(["setup", "--no-index"], ["", "n", ""])
        self.assertEqual(code, 0)
        self.assertIn("Claude Code in the terminal deletes your chats after 14 days.", out)
        self.assertEqual(settings.read_text("utf-8"), '{"cleanupPeriodDays": 14}\n')

    def test_interactive_setup_both_agents_different_days(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        (self.fake_home / ".claude" / "settings.json").write_text('{"cleanupPeriodDays": 14}\n', encoding="utf-8")
        (self.fake_home / ".gemini" / "settings.json").write_text(
            '{"general": {"sessionRetention": {"maxAge": "7d"}}}\n', encoding="utf-8"
        )
        code, out, _err, _asked = self._interactive_cli(["setup", "--no-index"], ["", "", "n", ""])
        self.assertEqual(code, 0)
        self.assertIn("Claude Code in the terminal deletes your chats after 14 days, Gemini CLI after 7 days. Then nobody finds them any more.", out)

    def test_codex_only_does_not_ask_about_retention(self) -> None:
        codex_dir = self.fake_home / ".codex" / "sessions"
        codex_dir.mkdir(parents=True)
        (codex_dir / "r1.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": "c1", "cwd": "/work/shop"}}) + "\n",
            encoding="utf-8",
        )
        code, out, _err, asked = self._interactive_cli(["setup", "--no-index"], ["", ""])
        self.assertEqual(code, 0)
        self.assertNotIn("deletes your chats", out)
        self.assertFalse(any("keep them longer" in q for q in asked))

    def test_invalid_month_answers_stop_after_three_attempts_without_changing_files(self) -> None:
        _write_claude_chat(self.fake_home)
        code, out, _err, asked = self._interactive_cli(["setup", "--no-index"], ["", "y", "0", "121", "abc", ""])
        self.assertEqual(code, 0)
        self.assertEqual(len([q for q in asked if q == "For how many months? [12] "]), 3)
        self.assertIn("Nothing was changed.", out)
        self.assertFalse((self.fake_home / ".claude" / "settings.json").exists())

    def test_shorter_months_asks_before_writing_and_defaults_to_no(self) -> None:
        _write_claude_chat(self.fake_home)
        settings = self.fake_home / ".claude" / "settings.json"
        settings.write_text('{"cleanupPeriodDays": 180}\n', encoding="utf-8")

        code1, _out1, _err1, asked1 = self._interactive_cli(["setup", "--no-index"], ["", "y", "3", "", ""])
        self.assertEqual(code1, 0)
        self.assertIn("Claude Code will then delete chats that are older than 3 months. Go on? [y/N] ", asked1)
        self.assertEqual(settings.read_text("utf-8"), '{"cleanupPeriodDays": 180}\n')

        code2, _out2, _err2, _asked2 = self._interactive_cli(["setup", "--no-index"], ["y", "3", "y", ""])
        self.assertEqual(code2, 0)
        self.assertEqual(settings.read_text("utf-8"), '{"cleanupPeriodDays": 91}\n')

    def test_already_12_months_or_disabled_asks_nothing_and_changes_nothing(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        c_path = self.fake_home / ".claude" / "settings.json"
        c_orig = b'{"cleanupPeriodDays": 365}\n'
        c_path.write_bytes(c_orig)
        g_path = self.fake_home / ".gemini" / "settings.json"
        g_orig = b'{"general": {"sessionRetention": {"enabled": false, "maxAge": "7d"}}}\n'
        g_path.write_bytes(g_orig)

        code, out, _err, asked = self._interactive_cli(["setup", "--no-index"], ["", "", ""])
        self.assertEqual(code, 0)
        self.assertNotIn("deletes your chats", out)
        self.assertFalse(any("keep them longer" in q for q in asked))
        self.assertEqual(c_path.read_bytes(), c_orig)
        self.assertEqual(g_path.read_bytes(), g_orig)

    def test_keep_months_option_sets_without_questions_and_never_enables_disabled_gemini(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        g_path = self.fake_home / ".gemini" / "settings.json"
        g_orig = b'{"general": {"sessionRetention": {"enabled": false}}}\n'
        g_path.write_bytes(g_orig)

        code, out, _err = self._run_cli(["setup", "--yes", "--no-index", "--keep-months", "24"])
        self.assertEqual(code, 0)
        self.assertIn('"cleanupPeriodDays": 730', out)
        self.assertEqual(json.loads((self.fake_home / ".claude" / "settings.json").read_text("utf-8")), {"cleanupPeriodDays": 730})
        self.assertEqual(g_path.read_bytes(), g_orig)

        code2, out2, _err2 = self._run_cli(["setup", "--yes", "--no-index", "--keep-months", "3"])
        self.assertEqual(code2, 0)
        self.assertIn('"cleanupPeriodDays": 91', out2)
        cfg = config.load_config()
        assert cfg is not None
        self.assertEqual(cfg["registered"]["retention"], {"claude": 3})

    def test_setup_yes_alone_does_not_change_agent_settings_and_names_option(self) -> None:
        _write_claude_chat(self.fake_home)
        code, out, _err = self._run_cli(["setup", "--yes", "--no-index"])
        self.assertEqual(code, 0)
        self.assertFalse((self.fake_home / ".claude" / "settings.json").exists())
        self.assertIn("deletes chats after 30 days", out)
        self.assertIn("--keep-months", out)

    def test_invalid_keep_months_cli_argument_exits_with_code_2(self) -> None:
        for bad in ("0", "121", "-2", "abc"):
            with self.subTest(bad=bad), mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main(["setup", "--yes", "--no-index", "--keep-months", bad])
                self.assertEqual(ctx.exception.code, 2)

    def test_setup_goes_on_and_shows_paste_line_when_settings_cannot_be_written(self) -> None:
        _write_claude_chat(self.fake_home)
        target = self.fake_home / ".claude" / "settings.json"
        target.write_bytes(b"{not valid json")
        code, out, _err = self._run_cli(["setup", "--yes", "--no-index", "--keep-months", "12"])
        self.assertEqual(code, 0)
        self.assertEqual(target.read_bytes(), b"{not valid json")
        self.assertIn("~/.claude/settings.json", out)
        self.assertIn('"cleanupPeriodDays": 365', out)
        cfg = config.load_config()
        assert cfg is not None
        self.assertNotIn("retention", cfg["registered"])

    def test_status_warns_only_before_asked_and_stops_after_yes_no_or_keep_months(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        # setup --yes alone did not ask -> status reminds for both
        self.assertEqual(self._run_cli(["setup", "--yes"])[0], 0)
        code1, out1, _ = self._run_cli(["status"])
        self.assertEqual(code1, 0)
        self.assertIn("Claude Code in the terminal deletes chats after 30 days. To keep them longer: beehaus setup", out1)
        self.assertIn("Gemini CLI deletes chats after 30 days. To keep them longer: beehaus setup", out1)

        # Answering no silences status reminders
        self.assertEqual(self._interactive_cli(["setup", "--no-index"], ["n", ""])[0], 0)
        code2, out2, _ = self._run_cli(["status"])
        self.assertEqual(code2, 0)
        self.assertNotIn("deletes chats after", out2)

        # Using --keep-months 3 (still under 12 months) also never reminds again
        self.assertEqual(self._run_cli(["setup", "--yes", "--no-index", "--keep-months", "3"])[0], 0)
        code3, out3, _ = self._run_cli(["status"])
        self.assertEqual(code3, 0)
        self.assertNotIn("deletes chats after", out3)

    def test_uninstall_never_changes_retention_and_says_where_to_change_it(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        self.assertEqual(self._run_cli(["setup", "--yes", "--no-index", "--keep-months", "12"])[0], 0)
        c_path = self.fake_home / ".claude" / "settings.json"
        g_path = self.fake_home / ".gemini" / "settings.json"
        c_before, g_before = c_path.read_bytes(), g_path.read_bytes()

        code1, out1, _ = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(code1, 0)
        self.assertEqual(c_path.read_bytes(), c_before)
        self.assertEqual(g_path.read_bytes(), g_before)
        self.assertIn("Claude Code still keeps your chats for 12 months. You can change cleanupPeriodDays in ~/.claude/settings.json.", out1)
        self.assertIn("Gemini CLI still keeps your chats for 12 months. You can change general.sessionRetention.maxAge in ~/.gemini/settings.json.", out1)

        # Interactive uninstall asks only "Proceed with uninstall?" and leaves both settings untouched.
        c_path.unlink()
        g_path.unlink()
        self.assertEqual(self._run_cli(["setup", "--yes", "--no-index", "--keep-months", "3"])[0], 0)
        c_before2, g_before2 = c_path.read_bytes(), g_path.read_bytes()
        code2, out2, _, asked = self._interactive_cli(["uninstall"], ["y"])
        self.assertEqual(code2, 0)
        self.assertEqual(len(asked), 1)
        self.assertEqual(c_path.read_bytes(), c_before2)
        self.assertEqual(g_path.read_bytes(), g_before2)
        self.assertIn("Claude Code still keeps your chats for 3 months.", out2)
        self.assertIn("Gemini CLI still keeps your chats for 3 months.", out2)

    def test_uninstall_says_nothing_about_a_number_that_was_changed_since(self) -> None:
        (self.fake_home / ".claude" / "projects" / "-shop").mkdir(parents=True, exist_ok=True)
        self.assertEqual(self._run_cli(["setup", "--yes", "--no-index", "--keep-months", "12"])[0], 0)
        path = self.fake_home / ".claude" / "settings.json"
        path.write_text('{"cleanupPeriodDays": 9999}\n', encoding="utf-8")
        code, out, _ = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(code, 0)
        self.assertNotIn("Claude Code still keeps", out)
        self.assertEqual(path.read_text(encoding="utf-8"), '{"cleanupPeriodDays": 9999}\n')

    def test_keep_months_no_leaves_settings_untouched_and_stops_status_reminders(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        c_path = self.fake_home / ".claude" / "settings.json"
        g_path = self.fake_home / ".gemini" / "settings.json"
        c_orig = b'{"cleanupPeriodDays": 14}\n'
        c_path.write_bytes(c_orig)

        code, out, err = self._run_cli(["setup", "--yes", "--keep-months", "no"])
        self.assertEqual(code, 0, err)
        self.assertEqual(c_path.read_bytes(), c_orig)
        self.assertFalse(g_path.exists())
        self.assertNotIn("--keep-months", out)
        cfg = config.load_config()
        assert cfg is not None
        self.assertEqual(cfg["retention_asked"], ["claude", "gemini-cli"])
        self.assertNotIn("retention", cfg["registered"])

        st_code, st_out, st_err = self._run_cli(["status"])
        self.assertEqual(st_code, 0, st_err)
        self.assertNotIn("deletes chats after", st_out)

    def test_chats_option_reads_named_agents_and_declines_the_rest(self) -> None:
        _write_claude_chat(self.fake_home)
        _write_gemini_chat(self.fake_home)
        codex_dir = self.fake_home / ".codex" / "sessions"
        codex_dir.mkdir(parents=True)
        (codex_dir / "r1.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": "c1", "cwd": "/work/shop"}})
            + "\n"
            + json.dumps(
                {"type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix checkout banner"}]}}
            )
            + "\n",
            encoding="utf-8",
        )

        code, _out, err = self._run_cli(["setup", "--yes", "--chats", "claude,codex", "--keep-months", "no"])
        self.assertEqual(code, 0, err)
        cfg = config.load_config()
        assert cfg is not None
        self.assertEqual({src["id"] for src in cfg["sources"]}, {"claude-chats", "codex-chats"})
        self.assertEqual(cfg.get("declined_chats"), ["gemini-cli-chats"])
        self.assertEqual(cfg.get("retention_asked"), ["claude"])

        st_code, st_out, _ = self._run_cli(["status"])
        self.assertEqual(st_code, 0)
        self.assertNotIn("Gemini CLI has", st_out)
        self.assertNotIn("deletes chats after", st_out)

        s_claude = self._run_cli(["search", "login cookie", "--json"])
        self.assertEqual(json.loads(s_claude[1])["count"], 1)
        s_codex = self._run_cli(["search", "checkout banner", "--json"])
        self.assertEqual(json.loads(s_codex[1])["count"], 1)
        s_gemini = self._run_cli(["search", "footer color", "--json"])
        self.assertEqual(json.loads(s_gemini[1])["count"], 0)

        # Adding gemini later via alias works and clears it from declined_chats
        code_g, _out_g, err_g = self._run_cli(["setup", "--yes", "--chats", "gemini", "--keep-months", "no"])
        self.assertEqual(code_g, 0, err_g)
        cfg2 = config.load_config()
        assert cfg2 is not None
        self.assertIn("gemini-cli-chats", {src["id"] for src in cfg2["sources"]})
        self.assertIsNone(cfg2.get("declined_chats"))

        # Invalid combinations fail with exit code 2
        for bad_args in (
            ["setup", "--yes", "--chats", "claude", "--no-chats", "--no-index"],
            ["setup", "--yes", "--chats", "unknown", "--no-index"],
            ["setup", "--yes", "--chats", " , ", "--no-index"],
        ):
            with self.subTest(bad_args=bad_args):
                bad_rc, _bad_out, bad_err = self._run_cli(bad_args)
                self.assertEqual(bad_rc, 2)
                self.assertTrue(bad_err.strip())


if __name__ == "__main__":
    unittest.main()
