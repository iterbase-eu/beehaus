"""Tests for stdlib corpus filtering, linear regex timing gate, and uv/pipx cache path refusal."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import cli, config, register


def _make_stub_launcher(path: Path) -> Path:
    """Create a tiny executable stub file at path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


class CorpusTimingAndCachePathsTest(unittest.TestCase):
    def _env(self, base: Path) -> dict[str, str]:
        """Build an isolated temp HOME/XDG environment dictionary."""
        home = base / "h"
        home.mkdir(parents=True, exist_ok=True)
        return {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(base / "c"),
            "XDG_DATA_HOME": str(base / "d"),
        }

    def test_corpus_excludes_test_tests_and_idle_test_folders(self) -> None:
        """test_redact_corpus ignores test, tests, and idle_test subfolders under stdlib."""
        from tests import test_redact_corpus

        with tempfile.TemporaryDirectory() as tmp:
            fake_stdlib = Path(tmp) / "py_stdlib"
            fake_stdlib.mkdir()
            # Create 110 harmless modules plus test/tests/idle_test files full of fake passwords
            for i in range(110):
                (fake_stdlib / f"mod_{i:03d}.py").write_text(
                    "x = 1\n" * 100, encoding="utf-8"
                )
            for skip_dir in ("test", "tests", "idle_test"):
                d = fake_stdlib / skip_dir
                d.mkdir()
                (d / "fake_secrets.py").write_text(
                    "password = 'FakeTestPassword999'\n" * 500, encoding="utf-8"
                )
            nested = fake_stdlib / "pkg" / "tests"
            nested.mkdir(parents=True)
            (nested / "more_secrets.py").write_text(
                "api_key = 'FakeNestedKey999999'\n" * 500, encoding="utf-8"
            )
            with mock.patch("sysconfig.get_paths", return_value={"stdlib": str(fake_stdlib)}):
                test_redact_corpus.RedactCorpusTest(
                    "test_python_stdlib_corpus_damage_line_count_and_speed"
                ).test_python_stdlib_corpus_damage_line_count_and_speed()

    def test_linear_regex_helper_uses_best_of_three_and_100ms_gate(self) -> None:
        """_measure_best takes min of 3 runs and _assert_linear_regex ignores <= 0.1s."""
        from tests import test_regex_limits_and_terminal_escape

        calls = []
        timings = iter([0.0, 0.05, 0.0, 0.01, 0.0, 0.03])
        with mock.patch.object(test_regex_limits_and_terminal_escape.time, "process_time", side_effect=timings):
            best = test_regex_limits_and_terminal_escape._measure_best(lambda s: calls.append(s), "abc", repeats=3)
        self.assertEqual(len(calls), 3)
        self.assertAlmostEqual(best, 0.01)

        tc = test_regex_limits_and_terminal_escape.RegexLimitsAndTerminalEscapeTest(
            "test_untrusted_close_pattern_and_all_five_modules_linear_at_1mb"
        )
        # 5 ms vs 15 ms (<= 0.1s) must NOT fail
        with mock.patch.object(test_regex_limits_and_terminal_escape, "_measure_best", side_effect=[0.005, 0.015]):
            tc._assert_linear_regex("fast_noise", lambda _s: None, "", "a")
        # 20 ms vs 120 ms (> 0.1s AND > 3x) MUST fail
        with mock.patch.object(test_regex_limits_and_terminal_escape, "_measure_best", side_effect=[0.02, 0.12]):
            with self.assertRaises(AssertionError):
                tc._assert_linear_regex("real_superlinear", lambda _s: None, "", "a")

    def test_ephemeral_uv_and_pipx_cache_paths_detected_and_normal_paths_allowed(self) -> None:
        """uv/pipx cache paths are refused while permanent uv tool / pipx installs pass."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            custom_uv = base / "custom_uv_cache"
            ephemeral_cases = [
                base / "u" / ".cache" / "uv" / "archive-v0" / "abc" / "bin" / "beehaus",
                base / "u" / "Library" / "Caches" / "uv" / "archive-v0" / "abc" / "bin" / "beehaus",
                base / "u" / ".cache" / "uv" / "environments-v2" / "xyz" / "bin" / "beehaus",
                base / "u" / ".local" / "pipx" / ".cache" / "run123" / "bin" / "beehaus",
                base / "u" / ".cache" / "pipx" / "run456" / "bin" / "beehaus",
                base / "u" / "Library" / "Caches" / "pipx" / "run789" / "bin" / "beehaus",
            ]
            for path in ephemeral_cases:
                with self.subTest(ephemeral=str(path)):
                    self.assertTrue(register.is_ephemeral_cache_path(path))
                    with self.assertRaises(register.BeehausCommandError) as ctx:
                        register.register_agent("claude", beehaus_bin=str(path))
                    msg = str(ctx.exception)
                    self.assertIn("uv tool install git+https://github.com/iterbase-eu/beehaus", msg)
                    self.assertIn("pipx install git+https://github.com/iterbase-eu/beehaus", msg)
                    with self.assertRaises(register.BeehausCommandError):
                        register.install_recall_hook(
                            beehaus_bin=str(path), settings_path=base / "settings.json"
                        )
                    with self.assertRaises(register.BeehausCommandError):
                        register.mcp_json_snippet(beehaus_bin=str(path))

            # UV_CACHE_DIR env var catches any path inside it (and symlinks pointing into it)
            in_uv = _make_stub_launcher(custom_uv / "tools-tmp" / "bin" / "beehaus")
            link_to_uv = base / "symlink_beehaus"
            link_to_uv.symlink_to(in_uv)
            with mock.patch.dict(os.environ, {"UV_CACHE_DIR": str(custom_uv)}):
                self.assertTrue(register.is_ephemeral_cache_path(in_uv))
                self.assertTrue(register.is_ephemeral_cache_path(link_to_uv))
                with self.assertRaises(register.BeehausCommandError) as ctx:
                    register.check_install_command([str(link_to_uv)])
                self.assertIn("uv tool install git+https://github.com/iterbase-eu/beehaus", str(ctx.exception))
                self.assertIn("pipx install git+https://github.com/iterbase-eu/beehaus", str(ctx.exception))

            # Permanent installs (uv tool install, pipx install, venv, /opt) are NOT refused
            permanent_cases = [
                base / "u" / ".local" / "share" / "uv" / "tools" / "beehaus" / "bin" / "beehaus",
                base / "u" / ".local" / "pipx" / "venvs" / "beehaus" / "bin" / "beehaus",
                base / "u" / ".local" / "bin" / "beehaus",
                base / "venv" / "bin" / "beehaus",
                Path("/opt/beehaus/bin/beehaus"),
            ]
            with mock.patch.dict(os.environ, {"UV_CACHE_DIR": str(custom_uv)}):
                for path in permanent_cases:
                    with self.subTest(permanent=str(path)):
                        self.assertFalse(register.is_ephemeral_cache_path(path))
                        register.check_install_command([str(path)])

    def test_setup_refuses_register_or_recall_from_cache_and_plain_setup_guides(self) -> None:
        """setup refuses --register/--enable-recall from cache; plain setup succeeds with guidance."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            cached_bin = _make_stub_launcher(
                base / "cache" / "uv" / "archive-v0" / "deadbeef" / "bin" / "beehaus"
            )
            settings = Path(env["HOME"]) / ".claude" / "settings.json"

            with (
                mock.patch.dict(os.environ, env),
                mock.patch.object(register, "resolve_beehaus_command", return_value=[str(cached_bin)]),
                mock.patch.object(cli, "resolve_beehaus_command", return_value=[str(cached_bin)]),
            ):
                # 1. setup --enable-recall refuses and writes nothing
                err_rec = io.StringIO()
                with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err_rec):
                    rc_rec = cli.main(
                        ["setup", "--yes", "--no-chats", "--enable-recall", "--no-index"]
                    )
                self.assertNotEqual(rc_rec, 0)
                self.assertFalse(settings.exists())
                self.assertIn("uv tool install git+https://github.com/iterbase-eu/beehaus", err_rec.getvalue())
                self.assertIn("pipx install git+https://github.com/iterbase-eu/beehaus", err_rec.getvalue())

                # 2. setup --register claude refuses
                err_reg = io.StringIO()
                with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err_reg):
                    rc_reg = cli.main(
                        ["setup", "--yes", "--no-chats", "--register", "claude", "--no-index"]
                    )
                self.assertNotEqual(rc_reg, 0)
                self.assertIn("uv tool install git+https://github.com/iterbase-eu/beehaus", err_reg.getvalue())
                self.assertIn("pipx install git+https://github.com/iterbase-eu/beehaus", err_reg.getvalue())

                # 3. Plain setup succeeds, prints install guidance instead of MCP snippet, saves config
                out_plain = io.StringIO()
                err_plain = io.StringIO()
                with mock.patch("sys.stdout", out_plain), mock.patch("sys.stderr", err_plain):
                    rc_plain = cli.main(["setup", "--yes", "--no-chats", "--no-index"])
                self.assertEqual(rc_plain, 0)
                self.assertNotIn('"mcpServers"', out_plain.getvalue())
                self.assertIn("uv tool install git+https://github.com/iterbase-eu/beehaus", err_plain.getvalue())
                self.assertIn("pipx install git+https://github.com/iterbase-eu/beehaus", err_plain.getvalue())
                self.assertIsNotNone(config.load_config())


if __name__ == "__main__":
    unittest.main()
