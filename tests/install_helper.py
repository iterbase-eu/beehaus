"""Run install.sh in an invented home folder, with invented programs, from a local archive."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import pty
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
LAUNCHER = (REPO_ROOT / "tools" / "launcher.sh").read_text(encoding="utf-8")
FIXED_FOLDERS = ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")
TOOLS = ("cat", "grep", "id", "readlink", "sh", "uname")

_spec = importlib.util.spec_from_file_location("make_release", REPO_ROOT / "tools" / "make_release.py")
make_release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(make_release)


def find_python_part(text: str) -> str:
    """Return the function find_python with its comment."""
    return text[text.index("# Prints the full path of a Python") : text.index("\n}\n", text.index("find_python() {")) + 3]


def snapshot(folder: Path) -> dict[str, str]:
    """Return every file, link and folder below folder with what is in it."""
    seen = {}
    for path in sorted(folder.rglob("*")):
        name = str(path.relative_to(folder))
        if path.is_symlink():
            seen[name] = f"link to {os.readlink(path)}"
        elif path.is_dir():
            seen[name] = "folder"
        else:
            seen[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return seen


class InstallCase(unittest.TestCase):
    """A home folder, a PATH with a few tools, and one good Python in it."""

    home_name = "home"

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory(prefix="bh-install-")
        self.addCleanup(holder.cleanup)
        self.base = Path(holder.name).resolve()
        self.home = self.base / self.home_name
        self.tools = self.base / "tools"
        self.py = self.base / "py"
        self.fixed = {name: self.base / "fixed" / name.strip("/") for name in FIXED_FOLDERS}
        for folder in (self.home, self.tools, self.py, *self.fixed.values()):
            folder.mkdir(parents=True)
        for name in TOOLS:
            real = shutil.which(name, path="/usr/bin:/bin")
            assert real is not None, name
            (self.tools / name).symlink_to(real)
        self.program(self.py / "python3", f'exec {shlex.quote(sys.executable)} "$@"')
        self.launcher = self.home / ".local" / "bin" / "beehaus"
        self.app = self.home / ".local" / "share" / "beehaus-app"
        self.path = [self.py, self.tools]

    def program(self, path: Path, body: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def python_that(self, path: Path, before: str) -> Path:
        """A Python that runs one line of code before the check of install.sh."""
        code = f"import sys; {before}; exec(sys.argv[1])"
        return self.program(path, f'exec {shlex.quote(sys.executable)} -I -B -c {shlex.quote(code)} "$4"')

    def _move_fixed_folders(self, text: str) -> str:
        """Point find_python at invented folders, because the real ones have a Python in them."""
        part = find_python_part(text)
        moved = part
        for name, folder in self.fixed.items():
            self.assertIn(f"{name}/python3", moved)
            moved = moved.replace(name, str(folder))
        return text.replace(part, moved)

    def release(self, version: str = "", extra: dict[str, bytes] | None = None) -> tuple[str, Path]:
        """Return install.sh and the archive for this version of the current source."""
        files = make_release.release_files()
        files["launcher.sh"] = self._move_fixed_folders(LAUNCHER).encode()
        if version:
            init = files["beehaus/__init__.py"].decode()
            init = re.sub(r'__version__ = "[^"]+"', f'__version__ = "{version}"', init)
            files["beehaus/__init__.py"] = init.encode()
        else:
            version = make_release.read_version()
        files.update(extra or {})
        data = make_release.build_archive(files, version)
        archive = self.base / f"beehaus-{version}.tar.gz"
        archive.write_bytes(data)
        script = make_release.stamp_script(SCRIPT, version, hashlib.sha256(data).hexdigest())
        return self._move_fixed_folders(script), archive

    def env(self, **more: str) -> dict[str, str]:
        found = {"HOME": str(self.home), "PATH": os.pathsep.join(map(str, self.path)), "SHELL": "/bin/zsh"}
        found.update(more)
        return {key: value for key, value in found.items() if value}

    def install(self, script: str, archive: Path | None, shell: tuple[str, ...] = ("/bin/sh",), **env: str):
        """Pipe the script into a shell, as people do, without a terminal."""
        if archive is not None:
            env.setdefault("BEEHAUS_ARCHIVE", str(archive))
        return subprocess.run(
            list(shell), input=script, env=self.env(**env), cwd=self.base,
            capture_output=True, text=True, timeout=60, start_new_session=True,
        )

    def cut_off(self, script: str, archive: Path, number: int, how: str) -> subprocess.CompletedProcess:
        """Run the Python part of the script and stop it right before file number `number` gets its name."""
        place = re.search(r"^place='\n(.*?)^'$", script, re.DOTALL | re.MULTILINE).group(1)
        version, sha256 = (re.search(rf"^{key}=(\S+)$", script, re.MULTILINE).group(1) for key in ("version", "sha256"))
        cut = (
            "import os, sys; left = [int(sys.argv.pop(1))]; real = os.replace\n"
            "def replace(a, b):\n"
            "    left[0] -= 1\n"
            f"    if left[0] == -1: {how}\n"
            "    real(a, b)\n"
            "os.replace = replace\n"
        )
        settings = self.home / ".config" / "beehaus"
        return subprocess.run(
            [
                sys.executable, "-I", "-B", "-c", cut + place, str(number),
                version, sha256, str(self.app), str(self.launcher), str(settings),
            ],
            input=archive.read_bytes(), env=self.env(), capture_output=True, timeout=60,
        )

    def beehaus(self, *args: str, **env: str):
        return subprocess.run(
            [str(self.launcher), *args], env=self.env(**env), cwd=self.base,
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
        )

    def in_terminal(self, command: list[str], answers: list[tuple[str, str]], **env: str) -> tuple[int, str]:
        """Run command in a new terminal and type each answer when its question is on the screen."""
        pid, terminal = pty.fork()
        if pid == 0:
            os.chdir(self.base)
            os.execve(command[0], command, self.env(TERM="dumb", **env))
        screen, seen, left = "", 0, list(answers)
        deadline = time.monotonic() + 60
        try:
            while time.monotonic() < deadline:
                if not select.select([terminal], [], [], 0.2)[0]:
                    continue
                try:
                    data = os.read(terminal, 65536)
                except OSError:  # Linux: the program has ended
                    break
                if not data:
                    break
                screen += data.decode("utf-8", "replace")
                while left and left[0][0] in screen[seen:]:
                    question, answer = left.pop(0)
                    seen = screen.index(question, seen) + len(question)
                    os.write(terminal, answer.encode() + b"\n")
        finally:
            os.close(terminal)
        status = os.waitpid(pid, 0)[1]
        self.assertEqual(left, [], screen)
        return os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1, screen.replace("\r\n", "\n")
