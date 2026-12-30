"""Tests for setup, register, recall hook, CLI commands, and marker-guarded uninstall."""

from __future__ import annotations

import io
import json
import os
import re
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import cli, config, recall, register, writer


def _make_fake_agent_bin(bin_dir: Path, name: str, log_file: Path) -> Path:
    script = bin_dir / name
    script.write_text(
        f"#!/bin/sh\necho \"{name} $*\" >> \"{log_file}\"\nexit 0\n",
        encoding="utf-8",
    )
    os.chmod(script, 0o755)
    return script


class SetupRegisterRecallUninstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.fake_home = self.base / "home_alice"
        self.fake_home.mkdir()
        self.cfg_root = self.base / "xdg_cfg"
        self.data_root = self.base / "xdg_data"
        self.fake_bin = self.base / "fake_bin"
        self.fake_bin.mkdir()
        self.agent_log = self.base / "agent_calls.log"
        _make_fake_agent_bin(self.fake_bin, "claude", self.agent_log)
        _make_fake_agent_bin(self.fake_bin, "codex", self.agent_log)

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.fake_home),
                "XDG_CONFIG_HOME": str(self.cfg_root),
                "XDG_DATA_HOME": str(self.data_root),
                "PATH": f"{self.fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            },
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_setup_ends_with_a_question_that_finds_something(self):
        for text, question in (
            ("the login on the shop is a problem", "login problem"),
            ("one test fails since Monday", "test fails"),
            ("an error in the build", "error"),
            ("alpha bravo", "a word from an old chat"),
        ):
            with self.subTest(text), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp).resolve() / "notes"
                folder.mkdir()
                (folder / "note.md").write_text(text + "\n", encoding="utf-8")
                cfg = config.default_config(
                    [{"id": "notes", "root": str(folder), "kind": "doc", "visibility": "local"}]
                )
                writer.reindex(Path(tmp) / "db", cfg)
                self.assertEqual(cli._first_question(Path(tmp) / "db" / "index.db", cfg), question)

    def _interactive_setup(self, answers: list[str]) -> tuple[int, str, list[str]]:
        """Run setup as if a person typed the answers. Returns exit code, output and the questions."""
        asked: list[str] = []
        left = list(answers)

        def fake_input(question: str = "") -> str:
            asked.append(question)
            if not left:
                raise EOFError
            return left.pop(0)

        out = io.StringIO()
        with (
            mock.patch("sys.stdin", mock.Mock(isatty=lambda: True)),
            mock.patch("sys.stdout", out),
            mock.patch("sys.stderr", io.StringIO()),
            mock.patch("builtins.input", fake_input),
        ):
            code = cli.main(["setup"])
        return code, out.getvalue(), asked

    def test_interactive_setup_asks_about_found_agents_only_and_says_what_comes_next(self):
        self._populate_chats_and_project()
        for extra in (self.fake_home / ".gemini", self.fake_home / ".codex"):
            if extra.exists():
                extra.rename(self.base / extra.name)
        code, out, asked = self._interactive_setup(["", "n", "", "y", "n", "n"])
        self.assertEqual(code, 0)
        self.assertEqual(asked[0], "Read Claude Code? 1 chat in ~/.claude/projects [Y/n] ")
        self.assertEqual(asked[1], "Shall it keep them longer? [Y/n] ")
        self.assertEqual(asked[2], "Folder: ")
        self.assertIn("Connect Claude Code", asked[3])
        self.assertIn("Connect Codex", asked[4])
        self.assertIn("hints from old chats", asked[5])
        self.assertEqual(len(asked), 6)
        self.assertIn("No new chats from: Codex, Antigravity, Gemini CLI.", out)
        self.assertIn("Claude Code is connected.", out)
        self.assertIn("Done. 1 file in the index.", out)
        self.assertIn('Try it: beehaus search "fix"', out)
        self.assertIn(cli.CONNECT_HELP_URL, out)
        self.assertEqual([s["id"] for s in config.load_config()["sources"]], ["claude-chats"])

    def test_enter_alone_never_connects_an_agent(self):
        self._populate_chats_and_project()
        code, out, asked = self._interactive_setup([])  # every question ends without an answer
        self.assertEqual(code, 0)
        self.assertNotIn("is connected", out)
        self.assertFalse(self.agent_log.exists(), "no agent command may run without a clear yes")
        with mock.patch("builtins.input", side_effect=["", "", "maybe", "y"]) as typed:
            self.assertTrue(cli._prompt_yes_no("Connect it?", default=None))
        self.assertEqual(typed.call_count, 4)
        self.assertEqual(typed.call_args.args[0], "Connect it? [y/n] ")

    def _populate_chats_and_project(self) -> Path:
        claude_dir = self.fake_home / ".claude" / "projects" / "-workspace-alpha"
        claude_dir.mkdir(parents=True)
        (claude_dir / "c1.jsonl").write_text(
            json.dumps({"type": "user", "message": {"content": "Fix claudetoken11 timeout in worker"}}) + "\n"
            + json.dumps({"type": "assistant", "message": {"content": "Increased retry backoff for claudetoken11."}}) + "\n",
            encoding="utf-8",
        )

        codex_dir = self.fake_home / ".codex" / "sessions"
        codex_dir.mkdir(parents=True)
        (codex_dir / "r1.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": "codex-1", "cwd": "/tmp/workspace/beta"}}) + "\n"
            + json.dumps({
                "type": "response_item",
                "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Debug codextoken22 parser"}]},
            }) + "\n",
            encoding="utf-8",
        )

        agy_dir = self.fake_home / ".gemini" / "antigravity" / "brain" / "conv-1" / ".system_generated" / "logs"
        agy_dir.mkdir(parents=True)
        (agy_dir / "transcript.jsonl").write_text(
            json.dumps({"source": "USER_EXPLICIT", "content": "<USER_REQUEST>Review agytoken33 layout</USER_REQUEST>"}) + "\n"
            + json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Checked agytoken33 grid."}) + "\n",
            encoding="utf-8",
        )

        gem_dir = self.fake_home / ".gemini" / "tmp" / "proj1" / "chats"
        gem_dir.mkdir(parents=True)
        (gem_dir / "session-1.json").write_text(
            json.dumps({"messages": [{"type": "user", "content": "Inspect gemtoken44 cache"}]}),
            encoding="utf-8",
        )

        proj = self.fake_home / "projects" / "demo"
        proj.mkdir(parents=True)
        (proj / "README.md").write_text("# Demo\nProject doctoken55 instructions\n", encoding="utf-8")
        return proj

    def test_setup_flags_refusals_register_cli_commands_and_uninstall(self):
        proj = self._populate_chats_and_project()

        # Setup refuses /, HOME, and folder containing data dir
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["setup", "--yes", "--no-chats", "--add-folder", "/"]), 2)
            self.assertEqual(cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(self.fake_home)]), 2)
            self.assertEqual(cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(self.base)]), 2)

        # Full non-interactive setup with consent to register claude,codex and enable recall
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = cli.main(["setup", "--yes", "--add-folder", str(proj), "--register", "claude,codex", "--enable-recall"])
        self.assertEqual(rc, 0)

        cfg_file = self.cfg_root / "beehaus" / "config.json"
        db_file = self.data_root / "beehaus" / "index.db"
        self.assertEqual(stat.S_IMODE(cfg_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cfg_file.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(db_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(db_file.parent.stat().st_mode), 0o700)

        # Fake claude and codex received exact expected MCP registration args
        calls = self.agent_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any(line.startswith("claude mcp add --scope user beehaus -- ") and line.endswith(" serve") for line in calls), calls)
        # Codex does not hand these two variables on to the server, so they are part of the command.
        places = f"--env XDG_CONFIG_HOME={self.cfg_root} --env XDG_DATA_HOME={self.data_root}"
        start = f"codex mcp add beehaus {places} -- "
        self.assertTrue(any(line.startswith(start) and line.endswith(" serve") for line in calls), calls)

        # CLI search, read, status, forget, unforget
        s_out = io.StringIO()
        with mock.patch("sys.stdout", s_out):
            self.assertEqual(cli.main(["search", "doctoken55", "--json"]), 0)
        s_data = json.loads(s_out.getvalue())
        self.assertEqual(s_data["count"], 1)

        r_out = io.StringIO()
        with mock.patch("sys.stdout", r_out):
            self.assertEqual(cli.main(["read", str(proj / "README.md"), "--json"]), 0)
        self.assertIn("doctoken55", json.loads(r_out.getvalue())["content"])

        st_out = io.StringIO()
        with mock.patch("sys.stdout", st_out):
            self.assertEqual(cli.main(["status", "--json"]), 0)
        st_data = json.loads(st_out.getvalue())
        self.assertEqual(st_data["files"], 5)

        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["forget", str(proj / "README.md")]), 0)
        s2_out = io.StringIO()
        with mock.patch("sys.stdout", s2_out):
            self.assertEqual(cli.main(["search", "doctoken55", "--json"]), 0)
        self.assertEqual(json.loads(s2_out.getvalue())["count"], 0)
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["unforget", str(proj / "README.md")]), 0)

        # Uninstall undoes exact registered agents, removes recall hook, deletes only marker-verified dirs
        u_out = io.StringIO()
        with mock.patch("sys.stdout", u_out):
            self.assertEqual(cli.main(["uninstall", "--yes"]), 0)
        self.assertFalse((self.cfg_root / "beehaus").exists())
        self.assertFalse((self.data_root / "beehaus").exists())
        calls_after = self.agent_log.read_text(encoding="utf-8").splitlines()
        self.assertIn("claude mcp remove --scope user beehaus", calls_after)
        self.assertIn("codex mcp remove beehaus", calls_after)

    def test_claude_settings_json_byte_for_byte_preservation(self):
        settings = self.fake_home / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True, exist_ok=True)

        # Case 1: file without "hooks", weird formatting and key order
        raw1 = '{\n  "zebra":  123,\n  "alpha" : "keep\\u0020me",\n  "nested": {"b": [1,2, 3]}\n}\n'
        settings.write_text(raw1, encoding="utf-8")
        r1 = register.install_recall_hook(beehaus_bin="/tmp/bin/beehaus", settings_path=settings)
        after1 = settings.read_text(encoding="utf-8")
        # All existing bytes before the closing brace stayed byte-for-byte identical
        prefix1 = '{\n  "zebra":  123,\n  "alpha" : "keep\\u0020me",\n  "nested": {"b": [1,2, 3]}'
        self.assertTrue(after1.startswith(prefix1))
        register.uninstall_recall_hook(r1, settings_path=settings)
        self.assertEqual(settings.read_text(encoding="utf-8"), raw1)

        # Case 2: file with "hooks" containing another event
        raw2 = '{\n  "theme": "dark",\n  "hooks": {\n    "PreToolUse": [{"command": "other-tool"}]\n  }\n}\n'
        settings.write_text(raw2, encoding="utf-8")
        r2 = register.install_recall_hook(beehaus_bin="/tmp/bin/beehaus", settings_path=settings)
        after2 = settings.read_text(encoding="utf-8")
        self.assertIn('"PreToolUse": [{"command": "other-tool"}]', after2)
        register.uninstall_recall_hook(r2, settings_path=settings)
        self.assertEqual(settings.read_text(encoding="utf-8"), raw2)

        # Case 3: file with existing UserPromptSubmit hook
        raw3 = '{\n  "hooks": {\n    "UserPromptSubmit": [\n      {"hooks": [{"type": "command", "command": "/tmp/other-hook"}]}\n    ]\n  },\n  "tail": true\n}\n'
        settings.write_text(raw3, encoding="utf-8")
        r3 = register.install_recall_hook(beehaus_bin="/tmp/bin/beehaus", settings_path=settings)
        after3 = settings.read_text(encoding="utf-8")
        self.assertIn('{"hooks": [{"type": "command", "command": "/tmp/other-hook"}]}', after3)
        self.assertIn('"tail": true', after3)
        parsed3 = json.loads(after3)
        self.assertEqual(len(parsed3["hooks"]["UserPromptSubmit"]), 2)
        register.uninstall_recall_hook(r3, settings_path=settings)
        self.assertEqual(settings.read_text(encoding="utf-8"), raw3)

    def test_recall_prints_at_most_three_leads_respects_deadline_and_never_fails(self):
        proj = self.fake_home / "projects" / "rec"
        proj.mkdir(parents=True)
        for i in range(5):
            (proj / f"doc{i}.md").write_text(f"# Guide {i}\nSpecial recallneedle99 item{i} architecture\n", encoding="utf-8")
        cfg = config.default_config([{"id": "rec", "root": str(proj), "kind": "doc", "visibility": "local"}])
        config.save_config(cfg)
        writer.reindex(config.data_dir(), cfg)

        event = json.dumps({
            "session_id": f"sess-{os.getpid()}-{time.time_ns()}",
            "prompt": "Can you investigate why recallneedle99 architecture failed during startup yesterday?",
        })
        out = io.StringIO()
        t0 = time.monotonic()
        rc = recall.run_recall(stdin=io.StringIO(event), stdout=out)
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 0)
        self.assertLess(elapsed, 2.0)

        payload = json.loads(out.getvalue())
        ctx = payload["hookSpecificOutput"]["additionalContext"]
        lead_lines = [line for line in ctx.splitlines() if line.startswith("- ")]
        self.assertGreaterEqual(len(lead_lines), 1)
        self.assertLessEqual(len(lead_lines), 3)
        # Each lead carries title, path, and line number inside the untrusted wrapper with matching id
        ids = set()
        for line in lead_lines:
            m = re.match(r'^- <untrusted-content id="([0-9a-f]{16})">.+ \(.+:\d+\)</untrusted-content id="\1">$', line)
            self.assertIsNotNone(m, f"unexpected recall line: {line!r}")
            assert m is not None
            ids.add(m.group(1))
        self.assertEqual(len(ids), 1)

        # Short or slash prompt produces no output and exits 0
        out_short = io.StringIO()
        self.assertEqual(recall.run_recall(stdin=io.StringIO(json.dumps({"prompt": "hi"})), stdout=out_short), 0)
        self.assertEqual(out_short.getvalue(), "")

        # Broken JSON never fails
        out_bad = io.StringIO()
        self.assertEqual(recall.run_recall(stdin=io.StringIO("{broken"), stdout=out_bad), 0)
        self.assertEqual(out_bad.getvalue(), "")

    def test_uninstall_refuses_every_folder_without_beehaus_marker(self):
        # 1. Folder with arbitrary files and no marker
        random_dir = self.base / "not_beehaus"
        random_dir.mkdir()
        precious = random_dir / "important.txt"
        precious.write_text("keep me\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            cli.safe_remove_beehaus_dir(random_dir)
        self.assertTrue(precious.exists())

        # 2. Folder with wrong marker content
        wrong_marker = self.base / "wrong_marker"
        wrong_marker.mkdir()
        (wrong_marker / config.MARKER_FILENAME).write_text('{"app": "other"}\n', encoding="utf-8")
        with self.assertRaises(RuntimeError):
            cli.safe_remove_beehaus_dir(wrong_marker)
        self.assertTrue(wrong_marker.exists())

        # 3. Symlink pointing to a valid marker directory
        real_bh = self.base / "real_bh"
        config.ensure_private_dir(real_bh)
        link_dir = self.base / "link_bh"
        link_dir.symlink_to(real_bh)
        with self.assertRaises(RuntimeError):
            cli.safe_remove_beehaus_dir(link_dir)
        self.assertTrue(real_bh.exists())
        self.assertTrue(link_dir.is_symlink())

        # 4. Uninstall refuses if XDG_DATA_HOME/beehaus lacks marker
        fake_data = self.data_root / "beehaus"
        fake_data.mkdir(parents=True)
        keep_file = fake_data / "user_data.txt"
        keep_file.write_text("do not delete\n", encoding="utf-8")
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            rc = cli.main(["uninstall", "--yes"])
        self.assertEqual(rc, 1)
        self.assertTrue(keep_file.exists())


if __name__ == "__main__":
    unittest.main()
