"""install.sh and tools/launcher.sh: install, update, refuse, and leave nothing behind."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from install_helper import LAUNCHER, REPO_ROOT, SCRIPT, InstallCase, find_python_part, make_release, snapshot

NEW = make_release.read_version()


def _shells() -> list[tuple[str, ...]]:
    found = [("/bin/sh",)]
    for name in ("dash", "bash", "busybox"):
        path = shutil.which(name)
        if path:
            found.append((path, "sh") if name == "busybox" else (path,))
    return found


class InstallTest(InstallCase):
    def test_fresh_installation_in_every_shell_that_is_here(self) -> None:
        script, archive = self.release()
        for shell in _shells():
            with self.subTest(shell=shell):
                self.home = self.base / f"home-{Path(shell[0]).name}"
                self.home.mkdir(exist_ok=True)
                self.launcher = self.home / ".local/bin/beehaus"
                self.app = self.home / ".local/share/beehaus-app"
                done = self.install(script, archive, shell)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                self.assertIn(f"Installing Beehaus {NEW}.", done.stdout)
                self.assertIn("run: ~/.local/bin/beehaus setup", done.stdout)
                self.assertEqual(self.beehaus("--version").stdout, f"beehaus {NEW}\n")
                self.assertTrue(os.access(self.launcher, os.X_OK))

    def test_list_names_every_file_and_running_adds_none(self) -> None:
        script, archive = self.release()
        self.install(script, archive)
        listed = json.loads((self.app / "installed.json").read_text(encoding="utf-8"))
        on_disk = [str(path) for path in self.home.rglob("*") if path.is_file()]
        self.assertEqual(sorted([*listed["files"], str(self.app / "installed.json")]), sorted(on_disk))
        folders = [str(path) for path in self.home.rglob("*") if path.is_dir()]
        self.assertEqual(sorted(listed["folders"]), sorted([*folders, str(self.home / ".config")]))
        before = snapshot(self.home)
        self.assertEqual(self.beehaus("status").returncode, 0)
        self.assertEqual(snapshot(self.home), before)

    def test_second_run_repairs_and_changes_nothing_else(self) -> None:
        script, archive = self.release()
        self.install(script, archive)
        (self.app / NEW / "beehaus" / "cli.py").write_text("broken", encoding="utf-8")
        done = self.install(script, archive)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.beehaus("--version").stdout, f"beehaus {NEW}\n")
        listed = json.loads((self.app / "installed.json").read_text(encoding="utf-8"))
        self.assertIn(str(self.home / ".local"), listed["folders"], "folders of the first run stay on the list")

    def test_update_removes_only_the_listed_files_of_the_old_version(self) -> None:
        self.install(*self.release("1.0.9", {"beehaus/only_old.py": b"x = 1\n"}))
        self.assertEqual(self.beehaus("--version").stdout, "beehaus 1.0.9\n")
        self.assertEqual(self.beehaus("setup", "--yes", "--no-chats").returncode, 0)
        mine = self.app / "1.0.9" / "beehaus" / "mine.txt"
        mine.write_text("mine", encoding="utf-8")
        done = self.install(*self.release())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Your settings and your index stay as they are.", done.stdout)
        self.assertNotIn("beehaus setup", done.stdout)
        self.assertEqual(self.beehaus("--version").stdout, f"beehaus {NEW}\n")
        self.assertEqual([path for path in (self.app / "1.0.9").rglob("*") if path.is_file()], [mine])

        mine.unlink()
        done = self.beehaus("uninstall", "--yes")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_an_update_says_what_there_is_to_know_about_the_chats(self) -> None:
        self.install(*self.release("1.0.9"))
        chat = self.home / ".claude" / "projects" / "-shop" / "a.jsonl"
        chat.parent.mkdir(parents=True)
        chat.write_text('{"type":"user","message":{"role":"user","content":"hello"}}\n', encoding="utf-8")
        self.assertEqual(self.beehaus("setup", "--yes", "--no-note").returncode, 0)
        news = "Claude Code in the terminal deletes chats after 30 days. To keep them longer: beehaus setup\n"
        self.assertIn(news, self.install(*self.release()).stdout)
        self.assertEqual(self.beehaus("setup", "--yes", "--no-note", "--keep-months", "12").returncode, 0)
        self.assertNotIn(news, self.install(*self.release()).stdout)

    def test_wrong_archive_changes_nothing(self) -> None:
        old_script, old_archive = self.release("1.0.9")
        script, archive = self.release()
        done = self.install(script, old_archive)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Nothing was changed.", done.stderr)
        self.assertEqual(snapshot(self.home), {})
        self.install(old_script, old_archive)
        before = snapshot(self.home)
        self.assertNotEqual(self.install(script, old_archive).returncode, 0)
        self.assertEqual(snapshot(self.home), before)
        self.assertNotEqual(self.install(script, self.base / "missing.tar.gz").returncode, 0)
        self.assertEqual(snapshot(self.home), before)

    def test_download_with_curl_or_wget_and_a_download_that_breaks_off(self) -> None:
        script, archive = self.release()
        url = f"https://github.com/iterbase-eu/beehaus/releases/download/v{NEW}/beehaus-{NEW}.tar.gz"
        half = self.base / "half"
        half.write_bytes(archive.read_bytes()[:50_000])
        for name in ("curl", "wget"):
            with self.subTest(name=name):
                folder = self.base / f"with-{name}"
                log = self.base / f"{name}.log"
                record = f'printf "%s\\n" "$@" > {shlex.quote(str(log))}\n'
                self.path = [folder, self.py, self.tools]
                self.program(folder / name, f"{record}cat {shlex.quote(str(half))}; exit 18")
                done = self.install(script, None)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("The download is incomplete", done.stderr)
                self.assertEqual(snapshot(self.home), {})
                self.program(folder / name, f"{record}cat {shlex.quote(str(archive))}")
                done = self.install(script, None)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(log.read_text(encoding="utf-8").splitlines()[-1], url)
                self.assertEqual(self.beehaus("uninstall", "--yes").returncode, 0)
                self.assertEqual(snapshot(self.home), {})

    def _new_home(self, name: str) -> None:
        self.home = self.base / name
        self.home.mkdir()
        self.launcher = self.home / ".local/bin/beehaus"
        self.app = self.home / ".local/share/beehaus-app"

    def test_ctrl_c_or_an_error_leaves_the_old_version_or_nothing(self) -> None:
        old = self.release("1.0.9")
        script, archive = self.release()
        last = len(make_release.release_files())  # number 0 is the list, the last one is the launcher
        full = "raise OSError(28, 'No space left on device')"
        cases = [(number, how) for number in (0, 1, 5, last - 1) for how in ("raise KeyboardInterrupt", full)]
        for installed_before in (False, True):
            for number, how in [*cases, (last, full)]:  # Ctrl+C is ignored while the launcher is switched
                with self.subTest(installed_before=installed_before, number=number, how=how):
                    self._new_home(f"home-{installed_before}-{number}-{len(how)}")
                    if installed_before:
                        self.install(*old)
                    before = snapshot(self.home)
                    done = self.cut_off(script, archive, number, how)
                    self.assertEqual(done.returncode, 1)
                    self.assertNotIn(b"Traceback", done.stderr)
                    self.assertEqual(snapshot(self.home), before)

    def test_a_killed_run_leaves_the_old_version_working_and_the_next_one_cleans_up(self) -> None:
        old = self.release("1.0.9")
        script, archive = self.release()
        last = len(make_release.release_files())
        for installed_before in (False, True):
            for number in (0, 1, 5, last - 1, last):
                with self.subTest(installed_before=installed_before, number=number):
                    self._new_home(f"home-{installed_before}-{number}")
                    if installed_before:
                        self.install(*old)
                    self.assertEqual(self.cut_off(script, archive, number, "os._exit(9)").returncode, 9)
                    if installed_before:
                        self.assertEqual(self.beehaus("--version").stdout, "beehaus 1.0.9\n")
                    else:
                        self.assertFalse(self.launcher.exists())
                    self.assertEqual(self.install(script, archive).returncode, 0)
                    self.assertEqual(self.beehaus("--version").stdout, f"beehaus {NEW}\n")
                    self.assertEqual(self.beehaus("uninstall", "--yes").returncode, 0)
                    left = snapshot(self.home)
                    if number == 0 and not installed_before:
                        # Killed before there was a list: nobody knows who made these two empty folders
                        self.assertEqual(left, {".local": "folder", ".local/share": "folder"})
                    else:
                        self.assertEqual(left, {})

    def test_folder_that_cannot_be_written(self) -> None:
        (self.home / ".local").write_text("a file, not a folder", encoding="utf-8")
        before = snapshot(self.home)
        done = self.install(*self.release())
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Could not write the program:", done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        self.assertEqual(snapshot(self.home), before)

    def test_home_folder_with_spaces_and_quotes(self) -> None:
        self.home = self.base / "An'na \"B\" $HOME & co"
        self.home.mkdir()
        self.launcher = self.home / ".local/bin/beehaus"
        script, archive = self.release()
        done = self.install(script, archive)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertEqual(self.beehaus("--version").stdout, f"beehaus {NEW}\n")
        self.assertEqual(self.beehaus("setup", "--yes", "--no-chats").returncode, 0)
        self.assertEqual(self.beehaus("uninstall", "--yes").returncode, 0)
        self.assertEqual(snapshot(self.home), {})

    def test_own_data_folder_is_used(self) -> None:
        data = self.base / "own data"
        done = self.install(*self.release(), XDG_DATA_HOME=str(data))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue((data / "beehaus-app" / NEW / "beehaus" / "cli.py").is_file())
        self.assertFalse((self.home / ".local/share").exists())
        # uninstall finds the program from where it runs, also without the variable
        self.assertEqual(self.beehaus("uninstall", "--yes").returncode, 0)
        self.assertEqual(snapshot(self.home), {})
        self.assertFalse(data.exists())


class FindPythonTest(InstallCase):
    def test_both_copies_are_the_same(self) -> None:
        self.assertEqual(find_python_part(SCRIPT), find_python_part(LAUNCHER))

    def _refused(self, script: str, archive: Path, **env: str) -> list[str]:
        done = self.install(script, archive, **env)
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertEqual(snapshot(self.home), {})
        lines = done.stderr.splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("Nothing was changed.", lines[0])
        return lines

    def test_no_python_says_what_to_do(self) -> None:
        self.path = [self.tools]
        script, archive = self.release()
        manager = self.base / "manager"
        self.path.insert(0, manager)
        self.program(manager / "uname", "echo Linux")
        self.program(manager / "id", "echo 1000")
        self.assertIn("package manager of your system", self._refused(script, archive)[1])
        for name, wanted in (
            ("apk", "sudo apk add python3"),
            ("pacman", "sudo pacman -S python"),
            ("dnf", "sudo dnf install python3"),
            ("apt", "sudo apt install python3"),
        ):
            self.program(manager / name, "exit 1")
            self.assertIn(f'"{wanted}"', self._refused(script, archive)[1])
        self.program(manager / "id", "echo 0")
        self.assertIn('"apt install python3"', self._refused(script, archive)[1])
        self.program(manager / "uname", "echo Darwin")
        self.assertIn('"xcode-select --install"', self._refused(script, archive)[1])
        self.program(manager / "brew", "exit 1")
        self.assertIn('"brew install python"', self._refused(script, archive)[1])

    def test_old_python_or_one_without_fts5_is_not_taken(self) -> None:
        script, archive = self.release()
        extra = self.base / "extra"
        self.path = [extra, self.tools]
        self.program(extra / "uname", "echo Linux")
        no_fts5 = (
            "import sqlite3; connect = sqlite3.connect; "
            "sqlite3.connect = lambda name: connect('file:/nowhere/x?mode=ro', uri=True)"
        )
        for before in ("sys.version_info = (3, 8, 18)", no_fts5):
            with self.subTest(before=before):
                self.python_that(extra / "python3", before)
                self.assertIn("The python3 here is too old or lacks that search.", self._refused(script, archive)[1])
        # The same Python without the change passes, so the refusal comes from the change
        self.python_that(extra / "python3", "pass")
        self.assertEqual(self.install(script, archive).returncode, 0)

    def test_takes_a_newer_python_next_to_an_old_one(self) -> None:
        script, archive = self.release()
        extra = self.base / "extra"
        self.python_that(extra / "python3", "sys.version_info = (3, 8, 18)")
        shutil.move(str(self.py / "python3"), str(self.fixed["/opt/homebrew/bin"] / "python3.12"))
        self.path = [extra, self.tools]
        done = self.install(script, archive)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.beehaus("--version").stdout, f"beehaus {NEW}\n")

    def test_mac_without_developer_tools_never_starts_the_stand_in(self) -> None:
        script, archive = self.release()
        started = self.base / "started"
        stand_in = self.program(self.fixed["/usr/bin"] / "python3", f"echo yes > {shlex.quote(str(started))}")
        mac = self.base / "mac"
        self.program(mac / "uname", "echo Darwin")
        self.program(mac / "xcode-select", "exit 2")
        link = self.base / "links"
        link.mkdir()
        (link / "python3").symlink_to(stand_in)
        for first in (stand_in.parent, link, f"{stand_in.parent}/"):
            with self.subTest(first=first):
                self.path = [mac, first, self.tools]
                self.assertIn('"xcode-select --install"', self._refused(script, archive)[1])
                self.assertFalse(started.exists())
        # With developer tools the same file is a real Python
        shutil.copy(self.py / "python3", stand_in)
        self.program(mac / "xcode-select", "echo /Library/Developer/CommandLineTools")
        self.assertEqual(self.install(script, archive).returncode, 0)

    def test_launcher_takes_another_python_when_its_own_is_gone(self) -> None:
        self.install(*self.release())
        text = self.launcher.read_text(encoding="utf-8")
        gone = re.sub(r"^python=.*$", "python=/nowhere/python3", text, count=1, flags=re.MULTILINE)
        self.assertNotEqual(gone, text)
        self.launcher.write_text(gone, encoding="utf-8")
        self.assertEqual(self.beehaus("--version").stdout, f"beehaus {NEW}\n")
        self.path = [self.tools]
        done = self.beehaus("--version")
        self.assertEqual((done.returncode, done.stdout), (127, ""))
        self.assertIn("needs Python 3.9 or newer", done.stderr)

    def test_unknown_system_is_refused(self) -> None:
        self.program(self.base / "win" / "uname", "echo MINGW64_NT-10.0")
        self.path.insert(0, self.base / "win")
        done = self.install(*self.release())
        self.assertEqual(done.returncode, 1)
        self.assertIn("Windows", done.stderr)
        self.assertEqual(snapshot(self.home), {})


class OtherBeehausTest(InstallCase):
    def test_other_installations_stay_and_get_the_right_hint(self) -> None:
        script, archive = self.release()
        for folder, hint in (
            (".local/share/uv/tools/beehaus/bin", "uv tool upgrade beehaus"),
            (".local/share/pipx/venvs/beehaus/bin", "pipx upgrade beehaus"),
            ("somewhere/bin", "the way you installed it"),
        ):
            with self.subTest(folder=folder):
                self.home = self.base / hint.replace(" ", "-")
                self.launcher = self.home / ".local/bin/beehaus"
                real = self.program(self.home / folder / "beehaus", "echo other")
                self.launcher.parent.mkdir(parents=True, exist_ok=True)
                self.launcher.symlink_to(real)
                before = snapshot(self.home)
                done = self.install(script, archive)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                self.assertIn(hint, done.stdout)
                self.assertEqual(snapshot(self.home), before)

    def test_one_that_is_only_in_path_is_found_too(self) -> None:
        other = self.program(self.base / "other" / "beehaus", "echo other")
        self.path.append(other.parent)
        done = self.install(*self.release())
        self.assertEqual(done.returncode, 0)
        self.assertIn(str(other), done.stdout)
        self.assertEqual(snapshot(self.home), {})


class SetupAndPathTest(InstallCase):
    def _chat(self) -> None:
        folder = self.home / ".claude" / "projects" / "-shop"
        folder.mkdir(parents=True)
        line = {"type": "user", "message": {"content": "People are logged out after paying."}}
        (folder / "login.jsonl").write_text(json.dumps(line) + "\n", encoding="utf-8")

    def _claude(self) -> Path:
        """A claude that writes down its arguments, one per line."""
        log = self.base / "claude.log"
        self.program(self.base / "agents" / "claude", f'printf "%s\\n" "$@" >> {shlex.quote(str(log))}')
        self.path.insert(0, self.base / "agents")
        return log

    def _paste(self, script: str) -> list[str]:
        path = self.base / "install.sh"
        path.write_text(script, encoding="utf-8")
        return ["/bin/sh", "-c", f"cat {shlex.quote(str(path))} | sh"]

    def test_one_line_ends_in_setup_and_the_agent_gets_the_full_path(self) -> None:
        self._chat()
        log = self._claude()
        script, archive = self.release()
        code, screen = self.in_terminal(
            self._paste(script),
            [
                ("Read Claude Code? 1 chat in ~/.claude/projects [Y/n] ", ""),
                ("Shall it keep them longer? [Y/n] ", "n"),
                ("Folder: ", ""),
                ("Connect Claude Code", "y"),
                ("up to three hints", "n"),
            ],
            BEEHAUS_ARCHIVE=str(archive),
        )
        self.assertEqual(code, 0, screen)
        before_setup = screen[: screen.index("Read Claude Code?")].splitlines()
        self.assertLessEqual(len([line for line in before_setup if line]), 5, before_setup)
        self.assertIn('Try it: ~/.local/bin/beehaus search "a word from an old chat"', screen)
        self.assertIn("run this line once and open a new terminal. Your agents do not need it.", screen)

        args = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(args, ["mcp", "add", "--scope", "user", "beehaus", "--", str(self.launcher), "serve"])
        # An agent that knows nothing but /usr/bin and /bin can start exactly this command
        hello = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        served = subprocess.run(
            args[args.index("--") + 1 :], input=json.dumps(hello) + "\n", cwd="/",
            env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(json.loads(served.stdout.splitlines()[0])["result"]["serverInfo"]["name"], "beehaus")

    def test_uninstall_leaves_the_home_folder_as_it_was(self) -> None:
        self._chat()
        self._claude()
        (self.home / ".zshrc").write_text("# mine\n", encoding="utf-8")
        before = snapshot(self.home)
        self.assertEqual(self.install(*self.release()).returncode, 0)
        done = self.beehaus("setup", "--yes", "--register", "claude")
        self.assertEqual(done.returncode, 0, done.stderr)
        code, screen = self.in_terminal([str(self.launcher), "uninstall"], [("Proceed with uninstall? [y/N] ", "y")])
        self.assertEqual(code, 0, screen)
        self.assertIn(f"  - Remove program folder {self.app}\n", screen)
        self.assertIn(f"  - Remove command {self.launcher}\n", screen)
        self.assertEqual(snapshot(self.home), before)

    def test_uninstall_keeps_what_the_script_did_not_write(self) -> None:
        other = self.program(self.home / ".local/bin/other", "exit 0")
        self.install(*self.release())
        mine = self.app / "mine.txt"
        mine.write_text("mine", encoding="utf-8")
        done = self.beehaus("uninstall", "--yes")
        self.assertEqual(done.returncode, 1)
        self.assertIn("other files are in it", done.stderr)
        self.assertEqual(sorted(path for path in self.home.rglob("*") if path.is_file()), sorted([other, mine]))

    def test_uninstall_leaves_a_command_that_is_not_ours(self) -> None:
        self.install(*self.release())
        own = self.base / "own"
        shutil.move(str(self.launcher), str(own))
        self.program(self.launcher, "echo another program")
        done = subprocess.run([str(own), "uninstall", "--yes"], env=self.env(), capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("Remove command", done.stdout)
        self.assertTrue(self.launcher.exists())
        self.assertFalse(self.app.exists())

    def test_running_from_source_never_offers_to_remove_a_program(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "src"))
        from beehaus import installed

        self.assertIsNone(installed.script_install())
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            self.assertIsNone(installed.script_install(str(self.app / NEW / "beehaus" / "installed.py")))

    def test_no_setup_without_a_terminal_or_when_told_so(self) -> None:
        script, archive = self.release()
        done = self.install(script, archive)
        self.assertIn("run: ~/.local/bin/beehaus setup", done.stdout)
        self.assertFalse((self.home / ".config").exists())
        code, screen = self.in_terminal(
            self._paste(script), [], BEEHAUS_ARCHIVE=str(archive), BEEHAUS_NO_SETUP="1"
        )
        self.assertEqual(code, 0, screen)
        self.assertIn("run: ~/.local/bin/beehaus setup", screen)
        self.assertFalse((self.home / ".config").exists())

    def test_path_hint_fits_the_shell_and_works(self) -> None:
        script, archive = self.release()
        self.program(self.base / "sys" / "uname", "echo Linux")
        self.path.insert(0, self.base / "sys")
        for shell, wanted in (
            ("/bin/zsh", ".zshrc"), ("/usr/bin/bash", ".bashrc"), ("/bin/ash", ".profile"),
        ):
            with self.subTest(shell=shell):
                done = self.install(script, archive, SHELL=shell)
                line = done.stdout.splitlines()[-1].strip()
                self.assertTrue(line.endswith(f">> ~/{wanted}"), line)
                self.assertFalse((self.home / wanted).exists(), "the script itself never edits it")
                check = f'{line}; . ~/{wanted}; command -v beehaus'
                found = subprocess.run(["/bin/sh", "-c", check], env=self.env(), capture_output=True, text=True)
                self.assertEqual(found.stdout.strip(), str(self.launcher))
                (self.home / wanted).unlink()
        self.assertIn("fish_add_path ~/.local/bin", self.install(script, archive, SHELL="/usr/bin/fish").stdout)
        self.path.append(self.launcher.parent)
        self.assertNotIn("open a new terminal", self.install(script, archive).stdout)


class MakeReleaseTest(unittest.TestCase):
    def test_same_files_give_the_same_bytes_in_any_order(self) -> None:
        files = make_release.release_files()
        backwards = dict(reversed(list(files.items())))
        self.assertEqual(make_release.build_archive(files, "1.2.3"), make_release.build_archive(backwards, "1.2.3"))
        self.assertEqual(
            sorted({name.split("/")[0] for name in files}),
            sorted({
                "LICENSE",
                "NOTICE",
                "beehaus",
                "gemini-extension.json",
                "launcher.sh",
                "scripts",
                "skills",
                json.loads((REPO_ROOT / "gemini-extension.json").read_text(encoding="utf-8"))["contextFileName"].split("/")[0],
            }),
        )
        self.assertFalse([name for name in files if "__pycache__" in name])

    def test_script_names_one_version_and_one_hash(self) -> None:
        text = make_release.stamp_script(SCRIPT, "1.2.3", "ab" * 32)
        self.assertIn("\nversion=1.2.3\n", text)
        self.assertIn(f"\nsha256={'ab' * 32}\n", text)
        with self.assertRaises(SystemExit):
            make_release.stamp_script("echo\n", "1.2.3", "ab" * 32)


if __name__ == "__main__":
    unittest.main()
