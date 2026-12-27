"""Redaction edge cases (pipe lists, digit passwords, flags, calls) and launcher PATH isolation."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import redact, register


class RedactEdgesTest(unittest.TestCase):
    def _assert_removed(self, secret: str, text: str) -> None:
        """Check that the secret is gone and the number of lines is the same."""
        out = redact.redact_text(text)
        self.assertNotIn(secret, out, text)
        self.assertEqual(out.count("\n"), text.count("\n"))

    def test_password_in_a_pipe_list_is_not_taken_for_a_type(self) -> None:
        secret = "Autumn7Harvest"
        for text in (
            f"Host: web1 | User: root | Password: {secret} | Env: test",
            f"user: ann | password: {secret} | token: none",
            f"Password: {secret} | File: a.txt",
            f"password: {secret} | null",
            f"password: {secret} | env=prod",
        ):
            with self.subTest(text=text):
                self._assert_removed(secret, text)

    def test_letters_only_password_before_a_label_is_removed(self) -> None:
        self._assert_removed("Harvestmoon", "Password: Harvestmoon | Env: test")

    def test_type_unions_stay(self) -> None:
        for text in (
            "password: string | null",
            "token: MyToken | null = null",
            "secret: Uint8Array | string",
            "secret: Uint8Array",
            "function f(password: string | null = null) {}",
            "secret: bytes | None",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact.redact_text(text), text)

    def test_digit_password_goes_and_counters_stay(self) -> None:
        for text in ("DB_PASSWORD=10203040", "password: 10203040", "PGPASSWORD=102030 psql"):
            with self.subTest(text=text):
                self._assert_removed("102030", text)
        for text in (
            "password_min_length=12",
            "password_changed_at: 1735300000",
            "tokens=10203040",
            '{"pass":128,"fail":2}',
            "pass: 1000000",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact.redact_text(text), text)

    def test_password_flag_before_another_option(self) -> None:
        self._assert_removed("opensesame", "mysql --password opensesame --host db1")
        text = 'parser.error("--tls-password requires --tls-cert to be set")'
        self.assertEqual(redact.redact_text(text), text)

    def test_pass_as_a_name_in_a_call(self) -> None:
        self._assert_removed("Autumn7Harvest", "put('pass', 'Autumn7Harvest')")
        for text in (
            'check("pass", "All 12 cases match")',
            '["PASS", "T12-check"]',
            "| step 3 | **PASS**: Native-size still passes |",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact.redact_text(text), text)

    def test_defaults_and_pairs_without_a_secret_stay(self) -> None:
        for text in (
            "password: ${DB_PASSWORD:-}",
            "password: ${DB_PASSWORD:-changeme}",
            "token: ${API_TOKEN:-$OTHER_TOKEN}",
            "token: ${API_TOKEN}",
            "const t = req.token || 'not set yet';",
            "const t = config.token ?? null;",
            '{"key": "color", "value": "Autumn7Harvest"}',
            '<add key="Color" value="Autumn7Harvest" />',
            "Pass `password` or `will.payload` as strings.",
            "key: value",
            "password: Promise<string>",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact.redact_text(text), text)

    def test_symbol_inside_a_word_after_is(self) -> None:
        self._assert_removed("op#nsesame", "The password is op#nsesame, keep it.")
        text = "The password is wrong! Try again."
        self.assertEqual(redact.redact_text(text), text)


class LauncherPathIsolationTest(unittest.TestCase):
    def test_every_path_inside_the_uv_cache_is_refused(self) -> None:
        for path in (
            "/Users/ann/.cache/uv/builds-v0/x/bin/beehaus",
            "/Users/ann/.cache/uv/archive-v0/x/bin/beehaus",
            "/Users/ann/Library/Caches/uv/any/bin/beehaus",
        ):
            with self.subTest(path=path):
                self.assertTrue(register.is_ephemeral_cache_path(path))
        for path in (
            "/Users/ann/.local/share/uv/tools/beehaus/bin/beehaus",
            "/Users/ann/.local/pipx/venvs/beehaus/bin/beehaus",
        ):
            with self.subTest(path=path):
                self.assertFalse(register.is_ephemeral_cache_path(path))

    def test_launcher_runs_no_helper_from_the_current_folder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-r9-") as tmp:
            base = Path(tmp).resolve()
            launcher = base / "beehaus"
            launcher.write_bytes((REPO_ROOT / "bin" / "beehaus").read_bytes())
            launcher.chmod(0o755)
            for name in ("dirname", "basename", "readlink", "python3"):
                fake = base / name
                fake.write_text("#!/bin/sh\necho HOSTILE\n", encoding="utf-8")
                fake.chmod(0o755)
            for path in (":/usr/bin:/bin", "", ".", "x:y"):
                with self.subTest(path=path):
                    done = subprocess.run(
                        [str(launcher), "--help"],
                        cwd=base,
                        env={"PATH": path, "HOME": str(base)},
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertNotIn("HOSTILE", done.stdout + done.stderr)

    def test_launcher_never_takes_python_from_the_current_folder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-r9-") as tmp:
            base = Path(tmp).resolve()
            bindir = base / "bin"
            here = base / "project"
            tools = base / "tools"
            for folder in (bindir, here, tools):
                folder.mkdir()
            launcher = bindir / "beehaus"
            launcher.write_bytes((REPO_ROOT / "bin" / "beehaus").read_bytes())
            launcher.chmod(0o755)
            fake = here / "python3"
            fake.write_text("#!/bin/sh\necho HOSTILE\n", encoding="utf-8")
            fake.chmod(0o755)
            for name in ("dirname", "basename", "readlink"):
                (tools / name).symlink_to(self._which(name))
            for first in ("", ".", "../project"):
                with self.subTest(first=first):
                    done = subprocess.run(
                        [str(launcher), "status"],
                        cwd=here,
                        env={"PATH": f"{first}{os.pathsep}{tools}", "HOME": str(base)},
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertNotIn("HOSTILE", done.stdout + done.stderr)
                    self.assertEqual(done.returncode, 127)
                    self.assertIn("no python3 found", done.stderr)

    @staticmethod
    def _which(name: str) -> str:
        """Return the absolute path of a system tool that the launcher needs."""
        for folder in ("/usr/bin", "/bin"):
            candidate = Path(folder) / name
            if candidate.exists():
                return str(candidate)
        raise unittest.SkipTest(f"{name} not found")


if __name__ == "__main__":
    unittest.main()
