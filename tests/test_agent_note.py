"""Byte-level and CLI tests for the Beehaus standing-orders note."""

from __future__ import annotations

import io
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import cli, config, register


def _make_fake_agent_bin(bin_dir: Path, name: str, log_file: Path) -> Path:
    script = bin_dir / name
    script.write_text(
        f'#!/bin/sh\necho "{name} $*" >> "{log_file}"\nexit 0\n',
        encoding="utf-8",
    )
    os.chmod(script, 0o755)
    return script


class AgentNoteTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.fake_home = self.base / "home_note"
        self.fake_home.mkdir()
        self.cfg_root = self.base / "xdg_cfg"
        self.data_root = self.base / "xdg_data"
        self.cache_root = self.base / "xdg_cache"
        self.tmp_root = self.base / "tmp_dir"
        self.tmp_root.mkdir()
        self.fake_bin = self.base / "fake_bin"
        self.fake_bin.mkdir()
        self.agent_log = self.base / "agent_calls.log"
        _make_fake_agent_bin(self.fake_bin, "claude", self.agent_log)
        _make_fake_agent_bin(self.fake_bin, "codex", self.agent_log)

        clean_env = dict(os.environ)
        clean_env.pop("CLAUDE_CONFIG_DIR", None)
        clean_env.pop("CODEX_HOME", None)
        clean_env.update(
            {
                "HOME": str(self.fake_home),
                "XDG_CONFIG_HOME": str(self.cfg_root),
                "XDG_DATA_HOME": str(self.data_root),
                "XDG_CACHE_HOME": str(self.cache_root),
                "TMPDIR": str(self.tmp_root),
                "PATH": f"{self.fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            }
        )
        self.env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.tmp.cleanup()

    def _interactive_setup(
        self,
        answers: list[str],
        extra_args: list[str] | None = None,
    ) -> tuple[int, str, str, list[str]]:
        asked: list[str] = []
        left = list(answers)

        def fake_input(question: str = "") -> str:
            asked.append(question)
            if not left:
                raise EOFError
            return left.pop(0)

        out = io.StringIO()
        err = io.StringIO()
        argv = ["setup", *(extra_args or [])]
        with (
            mock.patch("sys.stdin", mock.Mock(isatty=lambda: True)),
            mock.patch("sys.stdout", out),
            mock.patch("sys.stderr", err),
            mock.patch("builtins.input", fake_input),
        ):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue(), asked

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_default_claude_note_path_uses_home_claude_dir(self) -> None:
        self.assertEqual(
            register.agent_note_path("claude"),
            self.fake_home / ".claude" / "CLAUDE.md",
        )

    def test_claude_config_dir_overrides_claude_note_path(self) -> None:
        custom = self.base / "custom_claude"
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(custom)}):
            self.assertEqual(register.agent_note_path("claude"), custom / "CLAUDE.md")

    def test_default_codex_note_path_uses_home_codex_dir(self) -> None:
        self.assertEqual(
            register.agent_note_path("codex"),
            self.fake_home / ".codex" / "AGENTS.md",
        )

    def test_codex_home_overrides_codex_note_path(self) -> None:
        custom = self.base / "custom_codex"
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(custom)}):
            self.assertEqual(register.agent_note_path("codex"), custom / "AGENTS.md")

    def test_codex_agents_override_md_leaves_files_untouched_and_shows_paste_target(self) -> None:
        codex_dir = self.fake_home / ".codex"
        codex_dir.mkdir(parents=True)
        override = codex_dir / "AGENTS.override.md"
        override_bytes = b"# Temporary global rules\n"
        override.write_bytes(override_bytes)
        agents_md = codex_dir / "AGENTS.md"

        rc, out, _err = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "codex"])
        self.assertEqual(rc, 0)
        self.assertFalse(agents_md.exists())
        self.assertEqual(override.read_bytes(), override_bytes)
        self.assertIn("Codex is connected.", out)
        self.assertIn("~/.codex/AGENTS.override.md", out)
        self.assertIn("<!-- beehaus:start -->", out)
        saved = config.load_config()
        assert saved is not None
        self.assertIn("codex", saved["registered"])
        self.assertNotIn("codex", saved["registered"].get("agent_notes", {}))

    def test_interactive_setup_shows_note_once_indented_and_asks_with_short_paths(self) -> None:
        rc, out, _err, asked = self._interactive_setup(["", "y", "n", "n"], extra_args=["--no-index"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.count("Whoever you connect also gets this note:"), 1)
        self.assertEqual(out.count("  <!-- beehaus:start -->"), 1)
        self.assertEqual(out.count("  <!-- beehaus:end -->"), 1)
        self.assertEqual(
            asked[1],
            "Connect Claude Code, so that it can search your old chats? The note goes into ~/.claude/CLAUDE.md. [y/n] ",
        )
        self.assertEqual(
            asked[2],
            "Connect Codex, so that it can search your old chats? The note goes into ~/.codex/AGENTS.md. [y/n] ",
        )
        claude_md = self.fake_home / ".claude" / "CLAUDE.md"
        codex_md = self.fake_home / ".codex" / "AGENTS.md"
        self.assertEqual(claude_md.read_bytes(), register.AGENT_NOTE.encode("utf-8") + b"\n")
        self.assertFalse(codex_md.exists())

    def test_interactive_setup_shows_custom_env_paths_in_question(self) -> None:
        custom_claude = self.fake_home / "alt_claude"
        custom_codex = self.base / "outside_codex"
        with mock.patch.dict(
            os.environ,
            {"CLAUDE_CONFIG_DIR": str(custom_claude), "CODEX_HOME": str(custom_codex)},
        ):
            rc, _out, _err, asked = self._interactive_setup(["", "n", "n"], extra_args=["--no-index"])
        self.assertEqual(rc, 0)
        self.assertEqual(
            asked[1],
            "Connect Claude Code, so that it can search your old chats? The note goes into ~/alt_claude/CLAUDE.md. [y/n] ",
        )
        self.assertEqual(
            asked[2],
            f"Connect Codex, so that it can search your old chats? The note goes into {custom_codex / 'AGENTS.md'}. [y/n] ",
        )

    def test_register_flag_writes_notes_for_claude_and_codex(self) -> None:
        rc, _out, _err = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude,codex"])
        self.assertEqual(rc, 0)
        expected = register.AGENT_NOTE.encode("utf-8") + b"\n"
        self.assertEqual((self.fake_home / ".claude" / "CLAUDE.md").read_bytes(), expected)
        self.assertEqual((self.fake_home / ".codex" / "AGENTS.md").read_bytes(), expected)

    def test_no_note_flag_connects_without_writing_note_non_interactive(self) -> None:
        rc, out, _err = self._run_cli(
            ["setup", "--yes", "--no-chats", "--no-index", "--register", "claude,codex", "--no-note"]
        )
        self.assertEqual(rc, 0)
        self.assertIn("Claude Code is connected.", out)
        self.assertIn("Codex is connected.", out)
        self.assertFalse((self.fake_home / ".claude" / "CLAUDE.md").exists())
        self.assertFalse((self.fake_home / ".codex" / "AGENTS.md").exists())
        saved = config.load_config()
        assert saved is not None
        self.assertNotIn("agent_notes", saved["registered"])

    def test_no_note_flag_hides_note_and_sentence_in_interactive_setup(self) -> None:
        rc, out, _err, asked = self._interactive_setup(["", "y", "n", "n"], extra_args=["--no-note", "--no-index"])
        self.assertEqual(rc, 0)
        self.assertNotIn("Whoever you connect also gets this note:", out)
        self.assertNotIn("<!-- beehaus:start -->", out)
        self.assertEqual(
            asked[1],
            "Connect Claude Code, so that it can search your old chats? [y/n] ",
        )
        self.assertEqual(
            asked[2],
            "Connect Codex, so that it can search your old chats? [y/n] ",
        )
        self.assertFalse((self.fake_home / ".claude" / "CLAUDE.md").exists())

    def test_creates_missing_folder_and_file_with_private_mode(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        res = register.install_agent_note("claude")
        self.assertTrue(res["ok"])
        self.assertTrue(res["created_file"])
        self.assertEqual(target.read_bytes(), register.AGENT_NOTE.encode("utf-8") + b"\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_appends_to_lf_file_with_one_empty_line_and_restores_bytes(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# My rules\nKeep functions short.\n"
        target.write_bytes(original)

        receipt = register.install_agent_note("claude")
        self.assertTrue(receipt["ok"])
        self.assertEqual(
            target.read_bytes(),
            original + b"\n" + register.AGENT_NOTE.encode("utf-8") + b"\n",
        )

        ures = register.uninstall_agent_note(receipt)
        self.assertTrue(ures["ok"])
        self.assertTrue(ures["removed"])
        self.assertEqual(target.read_bytes(), original)

    def test_preserves_crlf_line_endings_including_inside_block_and_restores_bytes(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# My rules\r\nKeep functions short.\r\n"
        target.write_bytes(original)

        receipt = register.install_agent_note("claude")
        self.assertTrue(receipt["ok"])
        expected_block = register.AGENT_NOTE.encode("utf-8").replace(b"\n", b"\r\n")
        after = target.read_bytes()
        self.assertEqual(after, original + b"\r\n" + expected_block + b"\r\n")
        # No bare LF anywhere in the file
        self.assertNotIn(b"\n", after.replace(b"\r\n", b""))

        ures = register.uninstall_agent_note(receipt)
        self.assertTrue(ures["ok"])
        self.assertEqual(target.read_bytes(), original)

    def test_preserves_missing_trailing_newline_and_restores_bytes(self) -> None:
        for label, original, eol in (
            ("lf", b"# My rules\nNo trailing newline", b"\n"),
            ("crlf", b"# My rules\r\nNo trailing newline", b"\r\n"),
        ):
            with self.subTest(case=label):
                target = self.base / f"no_nl_{label}.md"
                target.write_bytes(original)
                receipt = register.install_agent_note("claude", note_path=target)
                self.assertTrue(receipt["ok"])
                expected_block = register.AGENT_NOTE.encode("utf-8").replace(b"\n", eol)
                after = target.read_bytes()
                self.assertEqual(after, original + eol + eol + expected_block)
                self.assertFalse(after.endswith(b"\n"))

                ures = register.uninstall_agent_note(receipt, note_path=target)
                self.assertTrue(ures["ok"])
                self.assertEqual(target.read_bytes(), original)

    def test_preserves_utf8_bom_and_restores_bytes(self) -> None:
        for label, original in (
            ("bom_with_text", b"\xef\xbb\xbf# My rules\n"),
            ("bom_only", b"\xef\xbb\xbf"),
        ):
            with self.subTest(case=label):
                target = self.base / f"bom_{label}.md"
                target.write_bytes(original)
                receipt = register.install_agent_note("claude", note_path=target)
                self.assertTrue(receipt["ok"])
                self.assertTrue(target.read_bytes().startswith(b"\xef\xbb\xbf"))

                ures = register.uninstall_agent_note(receipt, note_path=target)
                self.assertTrue(ures["ok"])
                self.assertEqual(target.read_bytes(), original)

    def test_preserves_non_utf8_bytes_and_restores_bytes(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# Notes with raw bytes \xff\xfe\x80 here\n"
        target.write_bytes(original)

        receipt = register.install_agent_note("claude")
        self.assertTrue(receipt["ok"])
        self.assertEqual(
            target.read_bytes(),
            original + b"\n" + register.AGENT_NOTE.encode("utf-8") + b"\n",
        )

        ures = register.uninstall_agent_note(receipt)
        self.assertTrue(ures["ok"])
        self.assertEqual(target.read_bytes(), original)

    def test_preserves_existing_file_mode(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# Existing mode\n"
        target.write_bytes(original)
        os.chmod(target, 0o640)

        receipt = register.install_agent_note("claude")
        self.assertTrue(receipt["ok"])
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)

        ures = register.uninstall_agent_note(receipt)
        self.assertTrue(ures["ok"])
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
        self.assertEqual(target.read_bytes(), original)

    def test_preserves_symlink_and_edits_real_target(self) -> None:
        dot_dir = self.fake_home / "dotfiles"
        dot_dir.mkdir()
        real_file = dot_dir / "CLAUDE.md"
        original = b"# Dotfiles rule\n"
        real_file.write_bytes(original)
        link_file = self.fake_home / ".claude" / "CLAUDE.md"
        link_file.parent.mkdir(parents=True)
        link_file.symlink_to(real_file)

        receipt = register.install_agent_note("claude")
        self.assertTrue(receipt["ok"])
        self.assertTrue(link_file.is_symlink())
        self.assertEqual(link_file.resolve(), real_file.resolve())
        self.assertIn(register.AGENT_NOTE.encode("utf-8"), real_file.read_bytes())

        ures = register.uninstall_agent_note(receipt)
        self.assertTrue(ures["ok"])
        self.assertTrue(link_file.is_symlink())
        self.assertEqual(real_file.read_bytes(), original)

    def test_replaces_older_known_beehaus_note_text(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        old_note = "<!-- beehaus:start -->\n## Beehaus\n\nOld Beehaus text.\n<!-- beehaus:end -->"
        prefix = b"# User intro\n\n"
        suffix = b"\n\n# User footer\n"
        target.write_bytes(prefix + old_note.encode("utf-8") + suffix)

        with mock.patch.object(register, "KNOWN_AGENT_NOTES", (old_note, register.AGENT_NOTE)):
            res = register.install_agent_note("claude")
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "updated")
        self.assertEqual(
            target.read_bytes(),
            prefix + register.AGENT_NOTE.encode("utf-8") + suffix,
        )

    def test_current_note_already_present_changes_nothing(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        content = b"# Mine\n\n" + register.AGENT_NOTE.encode("utf-8") + b"\n"
        target.write_bytes(content)
        before_stat = target.stat()

        res = register.install_agent_note("claude")
        self.assertTrue(res["ok"])
        self.assertFalse(res["changed"])
        self.assertEqual(res["status"], "unchanged")
        self.assertEqual(target.read_bytes(), content)
        self.assertEqual(target.stat().st_ino, before_stat.st_ino)

    def test_refuses_user_modified_block_and_keeps_connection(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        modified = (
            b"# Mine\n\n"
            b"<!-- beehaus:start -->\n## Beehaus\nCustom user edits.\n<!-- beehaus:end -->\n"
        )
        target.write_bytes(modified)

        rc, out, _err = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc, 0)
        self.assertEqual(target.read_bytes(), modified)
        self.assertIn("Claude Code is connected.", out)
        self.assertIn("~/.claude/CLAUDE.md", out)
        self.assertIn("  <!-- beehaus:start -->", out)
        saved = config.load_config()
        assert saved is not None
        self.assertIn("claude", saved["registered"])

    def test_refuses_start_marker_without_end_marker(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        broken = b"# Mine\n\n<!-- beehaus:start -->\n## Beehaus\nNo closing tag\n"
        target.write_bytes(broken)

        rc, out, _err = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc, 0)
        self.assertEqual(target.read_bytes(), broken)
        self.assertIn("Claude Code is connected.", out)
        self.assertIn("incomplete", out)
        self.assertIn("  <!-- beehaus:end -->", out)

    def test_refuses_multiple_blocks(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        block = register.AGENT_NOTE.encode("utf-8")
        doubled = block + b"\n\n" + block + b"\n"
        target.write_bytes(doubled)

        rc, out, _err = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc, 0)
        self.assertEqual(target.read_bytes(), doubled)
        self.assertIn("Claude Code is connected.", out)
        self.assertIn("more than one", out)
        self.assertIn("  <!-- beehaus:start -->", out)

    def test_refuses_unwritable_file(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# Locked file\n"
        target.write_bytes(original)
        os.chmod(target, 0o444)
        try:
            rc, out, _err = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
            self.assertEqual(rc, 0)
            self.assertEqual(target.read_bytes(), original)
            self.assertIn("Claude Code is connected.", out)
            self.assertIn("~/.claude/CLAUDE.md", out)
            self.assertIn("  <!-- beehaus:start -->", out)
        finally:
            os.chmod(target, 0o644)

    def test_refuses_directory_in_place_of_note_file(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.mkdir(parents=True)
        inside = target / "keep.txt"
        inside.write_bytes(b"keep\n")

        rc, out, _err = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc, 0)
        self.assertTrue(target.is_dir())
        self.assertEqual(inside.read_bytes(), b"keep\n")
        self.assertIn("Claude Code is connected.", out)
        self.assertIn("folder", out)
        self.assertIn("  <!-- beehaus:start -->", out)

    def test_refuses_concurrent_change_between_read_and_write(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"# Version 1\n")
        concurrent_bytes = b"# Version 2 written concurrently\n"

        real_verify = register._verify_unchanged

        def sneak_edit(write_target: Path, expected_stat: os.stat_result, expected_bytes: bytes) -> None:
            write_target.write_bytes(concurrent_bytes)
            real_verify(write_target, expected_stat, expected_bytes)

        with mock.patch("beehaus.register._verify_unchanged", side_effect=sneak_edit):
            res = register.install_agent_note("claude")
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "changed-in-between")
        self.assertEqual(target.read_bytes(), concurrent_bytes)

    def test_uninstall_shows_note_in_plan_and_restores_original_bytes(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# Personal orders\nAlways write small functions.\n"
        target.write_bytes(original)

        rc1, _out1, _err1 = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc1, 0)
        self.assertNotEqual(target.read_bytes(), original)

        rc2, out2, _err2 = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(rc2, 0)
        self.assertIn("Remove Beehaus note from ~/.claude/CLAUDE.md", out2)
        self.assertEqual(target.read_bytes(), original)

    def test_uninstall_deletes_file_created_by_setup_when_nothing_else_inside(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        self.assertFalse(target.exists())

        rc1, _out1, _err1 = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc1, 0)
        self.assertTrue(target.is_file())

        rc2, out2, _err2 = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(rc2, 0)
        self.assertIn("Remove Beehaus note from ~/.claude/CLAUDE.md", out2)
        self.assertFalse(target.exists())

    def test_uninstall_keeps_file_created_by_setup_when_user_added_text(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        rc1, _out1, _err1 = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc1, 0)

        user_tail = b"\n# Added later by user\nKeep me.\n"
        target.write_bytes(target.read_bytes() + user_tail)

        rc2, _out2, _err2 = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(rc2, 0)
        self.assertTrue(target.is_file())
        self.assertEqual(target.read_bytes(), b"# Added later by user\nKeep me.\n")

    def test_uninstall_keeps_user_modified_block_and_says_so(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"# Mine\n")

        rc1, _out1, _err1 = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc1, 0)

        edited = target.read_bytes().replace(b"old chats", b"archived chats")
        target.write_bytes(edited)

        rc2, out2, _err2 = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(rc2, 0)
        self.assertEqual(target.read_bytes(), edited)
        self.assertIn("Left the Beehaus note in ~/.claude/CLAUDE.md because it was changed.", out2)

    def test_uninstall_from_pre_note_installation_without_receipt_succeeds_cleanly(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# Pre-existing user instructions\n"
        target.write_bytes(original)

        cfg = config.default_config([])
        cfg["registered"] = {
            "claude": {"command": ["claude", "mcp", "add", "--scope", "user", "beehaus", "--", "/bin/beehaus", "serve"]},
        }
        config.save_config(cfg)
        config.ensure_private_dir(config.data_dir())

        rc, out, err = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertNotIn("Beehaus note", out)
        self.assertEqual(target.read_bytes(), original)
        self.assertFalse(config.config_dir().exists())
        self.assertFalse(config.data_dir().exists())

    def test_repeated_setup_keeps_original_receipt_for_byte_exact_uninstall(self) -> None:
        target = self.fake_home / ".claude" / "CLAUDE.md"
        target.parent.mkdir(parents=True)
        original = b"# Personal rules\nUse plain English."
        target.write_bytes(original)

        rc1, out1, _ = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc1, 0)
        self.assertIn("The note is in ~/.claude/CLAUDE.md.", out1)
        after_first = target.read_bytes()

        rc2, out2, _ = self._run_cli(["setup", "--yes", "--no-chats", "--no-index", "--register", "claude"])
        self.assertEqual(rc2, 0)
        self.assertIn("The note is already in ~/.claude/CLAUDE.md.", out2)
        self.assertEqual(target.read_bytes(), after_first)

        rc3, _out3, _ = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(rc3, 0)
        self.assertEqual(target.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
