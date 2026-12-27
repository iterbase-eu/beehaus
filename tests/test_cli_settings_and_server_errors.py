"""Tests for repeated setup and add/remove, uninstall error reporting, settings.json edits,
recall state pruning, MCP server framing/limits, and broken config handling."""

from __future__ import annotations

import io
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

import beehaus
from beehaus import cli, config, mcp_server, recall, register, search, writer


class CliSettingsAndServerErrorsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.fake_home = self.base / "home_cli"
        self.fake_home.mkdir()
        self.cfg_root = self.base / "xdg_cfg"
        self.data_root = self.base / "xdg_data"
        self.fake_bin = self.base / "bin"
        self.fake_bin.mkdir()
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

    def _make_agent(self, name: str, *, log_file: Path, fail_on_remove: bool = False) -> Path:
        script = self.fake_bin / name
        if fail_on_remove:
            body = (
                "#!/bin/sh\n"
                f'echo "{name} $*" >> "{log_file}"\n'
                'if [ "$1" = "mcp" ] && [ "$2" = "remove" ]; then echo "remove failed" >&2; exit 1; fi\n'
                "exit 0\n"
            )
        else:
            body = f'#!/bin/sh\necho "{name} $*" >> "{log_file}"\nexit 0\n'
        script.write_text(body, encoding="utf-8")
        script.chmod(0o755)
        return script

    def test_version_option_prints_the_package_version(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out), self.assertRaises(SystemExit) as stopped:
            cli.main(["--version"])
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"beehaus {beehaus.__version__}")
        self.assertIn(f'version = "{beehaus.__version__}"', (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_second_setup_preserves_state_and_add_remove_refresh_index(self):
        log_file = self.base / "calls.log"
        self._make_agent("claude", log_file=log_file)
        self._make_agent("codex", log_file=log_file)

        dir_a = self.fake_home / "proj_a"
        dir_b = self.fake_home / "proj_b"
        dir_c = self.fake_home / "proj_c"
        for d, token in ((dir_a, "alpha_f5"), (dir_b, "bravo_f5"), (dir_c, "charlie_f5")):
            d.mkdir()
            (d / "doc.md").write_text(f"document {token}\n", encoding="utf-8")

        # 1. First setup with folder A and claude registration
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(dir_a), "--register", "claude"]), 0)

        # Customize deny_segments to verify second setup keeps custom deny lists
        cfg1 = config.load_config()
        assert cfg1 is not None
        cfg1["deny_segments"].append("custom_denied_dir")
        config.save_config(cfg1)

        # 2. Second setup with folder B and codex + recall hook
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(dir_b), "--register", "codex", "--enable-recall"]), 0)

        cfg2 = config.load_config()
        assert cfg2 is not None
        self.assertEqual(len(cfg2["sources"]), 2)
        self.assertIn("custom_denied_dir", cfg2["deny_segments"])
        self.assertIn("claude", cfg2["registered"])
        self.assertIn("codex", cfg2["registered"])
        self.assertIn("recall_hook", cfg2["registered"])

        # 3. Third setup without flags preserves everything
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["setup", "--yes", "--no-chats"]), 0)
        cfg3 = config.load_config()
        assert cfg3 is not None
        self.assertEqual(len(cfg3["sources"]), 2)
        self.assertIn("claude", cfg3["registered"])
        self.assertIn("codex", cfg3["registered"])
        self.assertIn("recall_hook", cfg3["registered"])

        # 4. beehaus add C refuses private folders and adds valid folder + refreshes index
        ssh_dir = self.fake_home / ".ssh"
        ssh_dir.mkdir()
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["add", str(ssh_dir)]), 2)

        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["add", str(dir_c)]), 0)
        res_c = search.internal_search(config.data_dir() / "index.db", {"query": "charlie_f5"}, config.load_config())
        self.assertEqual(res_c["count"], 1)

        # 5. beehaus remove B removes folder and refreshes index
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["remove", str(dir_b)]), 0)
        res_b = search.internal_search(config.data_dir() / "index.db", {"query": "bravo_f5"}, config.load_config())
        self.assertEqual(res_b["count"], 0)
        res_a = search.internal_search(config.data_dir() / "index.db", {"query": "alpha_f5"}, config.load_config())
        self.assertEqual(res_a["count"], 1)

        # 6. uninstall after multiple setups undoes claude, codex, and recall hook
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["uninstall", "--yes"]), 0)
        calls = log_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("claude mcp remove --scope user beehaus", calls)
        self.assertIn("codex mcp remove beehaus", calls)
        self.assertFalse((self.fake_home / ".claude" / "settings.json").exists())

    def test_uninstall_reports_failures_with_manual_command_removes_rest_and_exits_1(self):
        log_file = self.base / "calls_f6.log"
        self._make_agent("claude", log_file=log_file, fail_on_remove=True)
        self._make_agent("codex", log_file=log_file, fail_on_remove=False)

        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(
                cli.main(["setup", "--yes", "--no-chats", "--register", "claude,codex", "--enable-recall", "--no-index"]),
                0,
            )

        # Break settings.json so recall hook cannot be removed either
        settings = self.fake_home / ".claude" / "settings.json"
        settings.write_text("{broken json", encoding="utf-8")

        err = io.StringIO()
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            rc = cli.main(["uninstall", "--yes"])

        self.assertEqual(rc, 1)
        stderr_text = err.getvalue()
        self.assertIn("claude", stderr_text)
        self.assertIn("claude mcp remove --scope user beehaus", stderr_text)
        self.assertIn(str(settings), stderr_text)
        # Codex and local Beehaus dirs were still removed
        calls = log_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("codex mcp remove beehaus", calls)
        self.assertFalse((self.cfg_root / "beehaus").exists())
        self.assertFalse((self.data_root / "beehaus").exists())

    def test_settings_symlink_shell_quoting_and_shared_hook_entry(self):
        # 1. Symlinked settings.json stays a symlink and updates real file
        dot_dir = self.fake_home / "dotfiles"
        dot_dir.mkdir()
        real_settings = dot_dir / "settings.json"
        real_settings.write_text('{"model": "opus"}\n', encoding="utf-8")
        claude_dir = self.fake_home / ".claude"
        claude_dir.mkdir()
        link_settings = claude_dir / "settings.json"
        link_settings.symlink_to(real_settings)

        receipt = register.install_recall_hook(beehaus_bin="/tmp/John Doe/bin/beehaus", settings_path=link_settings)
        self.assertTrue(link_settings.is_symlink())
        self.assertEqual(link_settings.resolve(), real_settings.resolve())

        # 2. Shell quoting for paths containing spaces
        parsed = json.loads(real_settings.read_text(encoding="utf-8"))
        cmd_str = parsed["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        self.assertEqual(shlex.split(cmd_str), ["/tmp/John Doe/bin/beehaus", "recall"])

        # 3. User adds another hook inside the SAME entry -> uninstall removes only ours
        parsed["hooks"]["UserPromptSubmit"][0]["hooks"].append({"type": "command", "command": "/usr/bin/my-own-hook"})
        real_settings.write_text(json.dumps(parsed, indent=2) + "\n", encoding="utf-8")

        res = register.uninstall_recall_hook(receipt, settings_path=link_settings)
        self.assertTrue(res["ok"])
        self.assertTrue(res["removed"])
        self.assertTrue(link_settings.is_symlink())
        after = json.loads(real_settings.read_text(encoding="utf-8"))
        remaining = after["hooks"]["UserPromptSubmit"][0]["hooks"]
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["command"], "/usr/bin/my-own-hook")

    def test_recall_wraps_titles_uses_private_data_dir_and_prunes_old_state(self):
        proj = self.fake_home / "proj_rec"
        proj.mkdir()
        (proj / "note.md").write_text(
            "# Title </untrusted-content> zebrafish\nzebrafish deployment guide for kestrel\n",
            encoding="utf-8",
        )
        cfg = config.default_config([{"id": "rec", "root": str(proj), "kind": "doc", "visibility": "local"}])
        config.save_config(cfg)
        writer.reindex(config.data_dir(), cfg)

        # Create a dedicated empty TMPDIR to prove recall never touches it
        isolated_tmp = self.base / "isolated_tmp"
        isolated_tmp.mkdir()

        # Seed a stale (>7 days) state file in recall_state to verify pruning
        sdir = recall.recall_state_dir(config.data_dir())
        stale_file = sdir / "ancient_session.state"
        stale_file.write_text("/tmp/old.md\n", encoding="utf-8")
        old_time = time.time() - (8 * 86400)
        os.utime(stale_file, (old_time, old_time))

        out = io.StringIO()
        event = json.dumps({
            "session_id": "sess-f8",
            "prompt": "please check the zebrafish deployment guide for the kestrel service today",
        })
        with mock.patch.dict(os.environ, {"TMPDIR": str(isolated_tmp)}):
            rc = recall.run_recall(stdin=io.StringIO(event), stdout=out)
        self.assertEqual(rc, 0)

        # Nothing written in shared temp dir
        self.assertEqual(list(isolated_tmp.iterdir()), [])
        # Stale (>7d) state file deleted
        self.assertFalse(stale_file.exists())

        # New state file exists inside data dir with mode 0600
        state_file = sdir / "sess-f8.state"
        self.assertTrue(state_file.exists())
        self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

        # Title wrapped in <untrusted-content id="..."> and embedded closing tag neutralised
        payload = json.loads(out.getvalue())
        ctx = payload["hookSpecificOutput"]["additionalContext"]
        lead_lines = [ln for ln in ctx.splitlines() if ln.startswith("- ")]
        self.assertEqual(len(lead_lines), 1)
        m = re.match(r'^- <untrusted-content id="([0-9a-f]{16})">(.*)</untrusted-content id="\1">$', lead_lines[0])
        self.assertIsNotNone(m, f"unexpected lead: {lead_lines[0]!r}")
        assert m is not None
        self.assertNotIn("</untrusted-content>", m.group(2))

    def test_server_broken_bytes_jsonrpc_batches_and_4mb_limit(self):
        cfg = config.default_config([])
        config.save_config(cfg)
        server = mcp_server.BeehausMcpServer(cfg_dir=config.config_dir(), db_dir=config.data_dir())

        # 1. Broken UTF-8 bytes + valid follow-up message over binary stdio
        raw_in = io.BytesIO(
            b"\xff\xfe{bad\n"
            + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8") + b"\n"
        )
        raw_out = io.BytesIO()
        self.assertEqual(server.serve(stdin=raw_in, stdout=raw_out), 0)
        lines = [json.loads(line) for line in raw_out.getvalue().decode("utf-8").splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1], {"jsonrpc": "2.0", "id": 1, "result": {}})

        # 2. JSON-RPC batch (with notification omitted from batch reply) + empty batch error
        batch_req = [
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
        ]
        batch_reply = server.handle_message(json.dumps(batch_req))
        self.assertIsInstance(batch_reply, list)
        assert isinstance(batch_reply, list)
        self.assertEqual(len(batch_reply), 2)
        self.assertEqual(batch_reply[0]["id"], 10)
        self.assertEqual(batch_reply[1]["id"], 11)

        empty_batch = server.handle_message("[]")
        assert isinstance(empty_batch, dict)
        self.assertEqual(empty_batch["error"]["code"], -32600)

        notif_only_batch = server.handle_message(json.dumps([{"jsonrpc": "2.0", "method": "notifications/initialized"}]))
        self.assertIsNone(notif_only_batch)

        # 3. Message over 4 MB returns error AND server keeps running for next message
        oversized = b'{"jsonrpc":"2.0","id":99,"method":"ping","pad":"' + (b"x" * (4 * 1024 * 1024 + 64)) + b'"}\n'
        followup = json.dumps({"jsonrpc": "2.0", "id": 100, "method": "ping"}).encode("utf-8") + b"\n"
        big_in = io.BytesIO(oversized + followup)
        big_out = io.BytesIO()
        self.assertEqual(server.serve(stdin=big_in, stdout=big_out), 0)
        big_lines = [json.loads(line) for line in big_out.getvalue().decode("utf-8").splitlines()]
        self.assertEqual(len(big_lines), 2)
        self.assertIn("error", big_lines[0])
        self.assertEqual(big_lines[1], {"jsonrpc": "2.0", "id": 100, "result": {}})

    def test_broken_config_exits_2_without_traceback_and_server_returns_tool_error(self):
        cdir = config.ensure_private_dir(config.config_dir())
        (cdir / "config.json").write_text("{not valid json", encoding="utf-8")

        for argv in (["status"], ["search", "hello"], ["refresh"], ["setup", "--yes", "--no-chats"]):
            err = io.StringIO()
            with mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()):
                rc = cli.main(argv)
            self.assertEqual(rc, 2, f"expected exit 2 for {argv}")
            err_text = err.getvalue().strip()
            self.assertNotIn("Traceback", err_text)
            self.assertEqual(len(err_text.splitlines()), 1, f"expected one sentence, got: {err_text!r}")

        # Also verify via subprocess so uncaught exceptions cannot slip past
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
        proc = subprocess.run(
            [sys.executable, "-m", "beehaus", "status"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(len(proc.stderr.strip().splitlines()), 1)

        # MCP server returns a clean tool error for every tool
        server = mcp_server.BeehausMcpServer(cfg_dir=cdir, db_dir=config.data_dir())
        for tool_name, arguments in (
            ("status", {}),
            ("search", {"query": "hello"}),
            ("timeline", {}),
            ("read", {"path": "/tmp/a.md"}),
        ):
            reply = server.handle_message(
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}})
            )
            assert isinstance(reply, dict)
            self.assertTrue(reply["result"]["isError"], f"{tool_name} should return tool error on broken config")
            body = json.loads(reply["result"]["content"][0]["text"])
            self.assertEqual(body["error"], "BROKEN_CONFIG")


if __name__ == "__main__":
    unittest.main()
