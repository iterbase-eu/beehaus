"""Tests for launcher hidden arg, venv/--user/two-link/neighbour-Python, and refresh errors."""

from __future__ import annotations

import io
import json
import os
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from beehaus import cli, config, mcp_server, register, search, writer


def _install_into_venv(venv_dir: Path) -> tuple[Path, Path]:
    """Create a virtualenv and install beehaus into it; return (venv_python, beehaus_bin)."""
    subprocess.check_call(
        [sys.executable, "-m", "venv", "--system-site-packages", str(venv_dir)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    venv_python = venv_dir / "bin" / "python"
    beehaus_bin = venv_dir / "bin" / "beehaus"
    cmd = [
        str(venv_python),
        "-m",
        "pip",
        "install",
        "--no-deps",
        "--no-build-isolation",
        str(REPO_ROOT),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        subprocess.check_call(
            [str(venv_python), "-m", "pip", "install", "--no-deps", str(REPO_ROOT)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    if not beehaus_bin.is_file():
        # Apple's Python 3.9 brings an old setuptools that reports success but installs an empty package
        newer = [str(venv_python), "-m", "pip", "install", "setuptools>=77.0.0"]
        for step in (newer, cmd):
            subprocess.check_call(step, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return venv_python, beehaus_bin


def _make_user_layout(userbase: Path) -> Path:
    """Create a synthetic --user install prefix with bin/beehaus and sibling site-packages."""
    bin_dir = userbase / "bin"
    ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    site_dir = userbase / "lib" / ver / "site-packages"
    bin_dir.mkdir(parents=True)
    site_dir.mkdir(parents=True)
    shutil.copytree(SRC_DIR / "beehaus", site_dir / "beehaus")
    launcher = bin_dir / "beehaus"
    shutil.copy2(REPO_ROOT / "bin" / "beehaus", launcher)
    launcher.chmod(0o755)
    return launcher


def _age_index(db_file: Path) -> None:
    """Backdate index.db metadata timestamps so the next search triggers background refresh."""
    conn = sqlite3.connect(db_file)
    try:
        conn.execute("UPDATE meta SET value='2020-01-01T00:00:00Z' WHERE key LIKE '%_at'")
        conn.commit()
    finally:
        conn.close()


def _wait_for_needle(
    cmd: list[str],
    env: dict[str, str],
    needle: str,
    timeout: float = 8.0,
) -> bool:
    """Poll beehaus search until needle appears or timeout expires."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = subprocess.run(
            [*cmd, "search", needle, "--json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0:
            try:
                if json.loads(proc.stdout).get("count", 0) >= 1:
                    return True
            except ValueError:
                pass
        time.sleep(0.15)
    return False


class LauncherAndRefreshErrorsTest(unittest.TestCase):
    def _base_env(self, base: Path, path_var: str) -> dict[str, str]:
        """Build an isolated temp environment with a controlled PATH."""
        home = base / "home"
        home.mkdir(parents=True, exist_ok=True)
        return {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(base / "cfg"),
            "XDG_DATA_HOME": str(base / "data"),
            "PATH": path_var,
            "LANG": "C.UTF-8",
        }

    def test_venv_not_on_path_writes_real_command_and_uses_single_python(self) -> None:
        """A venv with beehaus off PATH writes its real launcher, refreshes, and runs 1 Python."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            venv_dir = base / "venv"
            venv_python, beehaus_bin = _install_into_venv(venv_dir)
            real_launcher = os.path.realpath(str(beehaus_bin))

            # Wrap venv's python to count invocations (must stay 1 on the normal path)
            count_log = base / "py_calls.log"
            orig_py = venv_dir / "bin" / "python_orig"
            os.rename(venv_python, orig_py)
            venv_python.write_text(
                f"#!/bin/sh\necho call >> {shlex.quote(str(count_log))}\n"
                f'exec {shlex.quote(str(orig_py))} "$@"\n',
                encoding="utf-8",
            )
            venv_python.chmod(0o755)

            env = self._base_env(base, "/usr/bin:/bin")
            proj = Path(env["HOME"]) / "proj"
            proj.mkdir()
            (proj / "a.md").write_text("venv_c2_initial\n", encoding="utf-8")

            proc = subprocess.run(
                [
                    str(beehaus_bin),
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
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(len(count_log.read_text(encoding="utf-8").splitlines()), 1)

            settings = Path(env["HOME"]) / ".claude" / "settings.json"
            data = json.loads(settings.read_text(encoding="utf-8"))
            hook_cmd = data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
            parts = shlex.split(hook_cmd)
            self.assertEqual(parts[0], real_launcher)
            self.assertTrue(os.path.isfile(parts[0]) and os.access(parts[0], os.X_OK))

            # Background refresh works when stale even with venv off PATH
            (proj / "b.md").write_text("venv_c2_refreshed_needle\n", encoding="utf-8")
            _age_index(Path(env["XDG_DATA_HOME"]) / "beehaus" / "index.db")
            subprocess.check_call(
                [str(beehaus_bin), "search", "venv_c2_initial", "--json"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            self.assertTrue(_wait_for_needle([str(beehaus_bin)], env, "venv_c2_refreshed_needle"))

    def _make_two_symlinks(self, base: Path, target: Path) -> Path:
        """Create a two-hop symlink chain (one relative, one absolute) pointing to target."""
        d1 = base / "links1"
        d2 = base / "links2"
        d1.mkdir()
        d2.mkdir()
        link1 = d1 / "bh1"
        link1.symlink_to(os.path.relpath(target, d1))
        link2 = d2 / "beehaus"
        link2.symlink_to(link1)
        return link2

    def test_user_layout_background_refresh_and_two_symlinks(self) -> None:
        """A --user layout and a launcher behind two symlinks refresh and isolate cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            launcher = _make_user_layout(base / "userbase")
            real_launcher = os.path.realpath(str(launcher))
            link2 = self._make_two_symlinks(base, launcher)

            hostile = base / "hostile"
            hostile.mkdir()
            pwn = base / "pwned"
            (hostile / "sitecustomize.py").write_text(
                f"open({str(pwn)!r}, 'w').write('x')\n",
                encoding="utf-8",
            )

            env = self._base_env(base, "/usr/bin:/bin")
            env["PYTHONPATH"] = str(hostile)
            proj = Path(env["HOME"]) / "proj"
            proj.mkdir()
            (proj / "a.md").write_text("user_c2_first\n", encoding="utf-8")

            setup_cmd = [
                str(link2), "setup", "--yes", "--no-chats",
                "--add-folder", str(proj), "--enable-recall",
            ]
            proc = subprocess.run(
                setup_cmd, cwd=str(hostile), env=env, capture_output=True, text=True, timeout=20
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(pwn.exists())

            settings = Path(env["HOME"]) / ".claude" / "settings.json"
            hook_cmd = json.loads(settings.read_text(encoding="utf-8"))["hooks"][
                "UserPromptSubmit"
            ][0]["hooks"][0]["command"]
            self.assertEqual(shlex.split(hook_cmd), [real_launcher, "recall"])

            (proj / "b.md").write_text("user_c2_second_refreshed\n", encoding="utf-8")
            _age_index(Path(env["XDG_DATA_HOME"]) / "beehaus" / "index.db")
            subprocess.check_call(
                [str(link2), "search", "user_c2_first", "--json"],
                cwd=str(hostile),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            self.assertTrue(_wait_for_needle([str(link2)], env, "user_c2_second_refreshed"))

    def _write_failing_python_stubs(self, bin_dir: Path, hit_file: Path) -> None:
        """Create python and python3 stubs in bin_dir that record calls and exit 99."""
        for name in ("python", "python3"):
            stub = bin_dir / name
            stub.write_text(
                f"#!/bin/sh\necho bad >> {shlex.quote(str(hit_file))}\nexit 99\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)

    def test_neighbour_python_without_package_is_not_used(self) -> None:
        """A neighbour python without beehaus is skipped in both --user and PATH layouts."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            userbase = base / "userbase"
            launcher = _make_user_layout(userbase)
            bad_hit = base / "neighbour_called"
            self._write_failing_python_stubs(userbase / "bin", bad_hit)
            env_a = self._base_env(base / "a", f"{userbase / 'bin'}:/usr/bin:/bin")
            proc_a = subprocess.run(
                [str(launcher), "status", "--json"],
                env=env_a, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(proc_a.returncode, 0, proc_a.stderr)
            self.assertFalse(bad_hit.exists(), "neighbour python without package was called")
            self.assertFalse(json.loads(proc_a.stdout)["configured"])

            real_venv = base / "real_venv"
            subprocess.check_call(
                [sys.executable, "-m", "venv", "--without-pip", str(real_venv)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
            shutil.copytree(
                SRC_DIR / "beehaus", real_venv / "lib" / ver / "site-packages" / "beehaus"
            )
            other_dir = base / "other_dir"
            (other_dir / "bin").mkdir(parents=True)
            other_launcher = other_dir / "bin" / "beehaus"
            shutil.copy2(REPO_ROOT / "bin" / "beehaus", other_launcher)
            other_launcher.chmod(0o755)
            bad_hit_b = base / "neighbour_called_b"
            self._write_failing_python_stubs(other_dir / "bin", bad_hit_b)
            env_b = self._base_env(
                base / "b", f"{other_dir / 'bin'}:{real_venv / 'bin'}:/usr/bin:/bin"
            )
            proc_b = subprocess.run(
                [str(other_launcher), "status", "--json"],
                env=env_b, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(proc_b.returncode, 0, proc_b.stderr)
            self.assertFalse(bad_hit_b.exists(), "neighbour python without package was called")
            self.assertFalse(json.loads(proc_b.stdout)["configured"])

    def test_setup_refuses_nonexistent_command_and_python_m_uses_checked_cmd(self) -> None:
        """setup refuses to write a nonexistent command; python -m uses a checked command."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._base_env(base, "/usr/bin:/bin")
            settings = Path(env["HOME"]) / ".claude" / "settings.json"

            # When no working command can be found, setup stops cleanly and writes nothing
            with (
                mock.patch.dict(os.environ, env),
                mock.patch.object(register, "resolve_beehaus_bin", return_value="/no/such/beehaus"),
            ):
                err_buf = io.StringIO()
                with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err_buf):
                    rc = cli.main(["setup", "--yes", "--no-chats", "--enable-recall", "--no-index"])
            self.assertNotEqual(rc, 0)
            self.assertFalse(settings.exists())
            self.assertTrue(err_buf.getvalue().strip())

            # Started as python -m beehaus (no launcher on PATH), written recall command works
            env_m = dict(env, PYTHONPATH=str(SRC_DIR))
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "beehaus",
                    "setup",
                    "--yes",
                    "--no-chats",
                    "--enable-recall",
                    "--no-index",
                ],
                env=env_m,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            hook_cmd = json.loads(settings.read_text(encoding="utf-8"))["hooks"][
                "UserPromptSubmit"
            ][0]["hooks"][0]["command"]
            parts = shlex.split(hook_cmd)
            self.assertTrue(os.path.isfile(parts[0]) and os.access(parts[0], os.X_OK))
            check_run = subprocess.run(
                parts,
                input="{}",
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(check_run.returncode, 0, check_run.stderr)

    def test_failed_background_refresh_reported_by_next_status_and_search(self) -> None:
        """A failed background refresh is reported in one sentence on next status and search."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._base_env(base, "/usr/bin:/bin")
            proj = Path(env["HOME"]) / "proj"
            proj.mkdir()
            (proj / "note.md").write_text("c2_fail_probe_needle\n", encoding="utf-8")

            with mock.patch.dict(os.environ, env):
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(proj)]),
                        0,
                    )
                ddir = config.data_dir()
                cdir = config.config_dir()
                fail_cmd = [
                    sys.executable,
                    "-c",
                    "import sys; sys.stderr.write('simulated refresh boom\\n'); sys.exit(1)",
                ]
                writer.maybe_start_background_refresh(ddir, spawn_cmd=fail_cmd)
                deadline = time.monotonic() + 5.0
                while writer.is_refresh_running(ddir) and time.monotonic() < deadline:
                    time.sleep(0.05)
                time.sleep(0.1)

                # CLI status + JSON status + MCP status all report one clear sentence
                st_out = io.StringIO()
                with mock.patch("sys.stdout", st_out):
                    self.assertEqual(cli.main(["status"]), 0)
                self.assertIn("background refresh failed", st_out.getvalue().lower())
                self.assertIn("simulated refresh boom", st_out.getvalue())

                srv = mcp_server.BeehausMcpServer(cfg_dir=cdir, db_dir=ddir)
                mcp_st = json.loads(srv._call_status({})["content"][0]["text"])
                mcp_err = (mcp_st.get("refresh_error") or "").lower()
                self.assertIn("background refresh failed", mcp_err)

                # CLI search + MCP search report the failure in one sentence
                sr_out = io.StringIO()
                with mock.patch("sys.stdout", sr_out):
                    self.assertEqual(cli.main(["search", "c2_fail_probe_needle"]), 0)
                self.assertIn("background refresh failed", sr_out.getvalue().lower())

                mcp_sr = json.loads(
                    srv._call_search({"query": "c2_fail_probe_needle"})["content"][0]["text"]
                )
                err_sentence = mcp_sr.get("refresh_error") or ""
                self.assertIn("background refresh failed", err_sentence.lower())
                self.assertEqual(len(err_sentence.splitlines()), 1)

                # A successful manual refresh clears the error notice
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(cli.main(["refresh"]), 0)
                self.assertIsNone(writer.read_refresh_error(ddir))
                st_clean = search.internal_status(ddir / "index.db", config.load_config())
                self.assertIsNone(st_clean["refresh_error"])


if __name__ == "__main__":
    unittest.main()
