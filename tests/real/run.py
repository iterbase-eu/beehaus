"""Run the real Claude Code, Codex or Gemini CLI in an empty home folder, with a model that is not there.

Usage: python3 tests/real/run.py AGENT --npm FOLDER

FOLDER is where `npm install --prefix FOLDER` put the agent. Agents from anywhere else are never started.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_model import BEFORE, LOOKING, FakeModel

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSION_BEFORE = "7e946b8"  # the last one that did not know the compressed chats of Codex
TIME_LIMIT = 120
TOOLS = ("search", "read", "timeline", "status")
NOTE_WORDS = "Search with a few words that must be in the text"  # not in what the server says about itself
NOTE_START, NOTE_END = "<!-- beehaus:start -->", "<!-- beehaus:end -->"
DAY = 86400


class Refuser:
    """A proxy that lets nothing through. It only writes down where a program wanted to go."""

    def __init__(self) -> None:
        self.wanted: list[str] = []
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._socket.getsockname()[1]}"
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        while True:
            try:
                connection, _ = self._socket.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(2)
                try:
                    words = connection.recv(4096).split(b"\r\n")[0].decode("ascii", "replace").split()
                    self.wanted.append(words[1].partition("?")[0] if len(words) > 1 else "something unreadable")
                    connection.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass


def stamp(when: float) -> str:
    moment = datetime.fromtimestamp(when, timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def install(source: Path, prefix: Path) -> Path:
    """Put Beehaus into prefix the way pip does, and return its command."""
    packages = prefix / "lib" / "python3" / "dist-packages"
    shutil.copytree(source / "src" / "beehaus", packages / "beehaus", ignore=shutil.ignore_patterns("__pycache__"))
    (prefix / "bin").mkdir()
    return Path(shutil.copy(source / "bin" / "beehaus", prefix / "bin"))


def json_lines(*rows: dict[str, Any]) -> str:
    return "".join(json.dumps(row) + "\n" for row in rows)


class Run:
    def __init__(self, agent: str, npm: Path, base: Path, broken: str, keep: Path | None) -> None:
        self.agent, self.broken, self.keep, self.base = agent, broken, keep, base
        self.failed = 0
        self.looked = False
        number = random.randrange(100000, 999999)
        self.piece = f"ticket plum{number}"
        self.word = f"quokka{number}"
        self.question = f"Why did the login cookie of the shop get lost, my friend {self.word}?"
        self.home, self.project, self.bin = base / "home", base / "home" / "shop", base / "bin"
        for folder in (self.project, self.bin, base / "tmp"):
            folder.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(self.project)], check=True, env={"PATH": "/usr/bin:/bin"})
        self.program = npm / "node_modules" / ".bin" / agent
        node = shutil.which("node")
        if not self.program.exists() or node is None:
            raise SystemExit(f"{agent} is not in {npm}, or there is no node")
        for name, target in (
            (agent, self.program),
            ("node", node),
            ("python3", sys.executable),
        ):
            (self.bin / name).symlink_to(target)
        self.command = install(REPO_ROOT, base / "installed")
        self.refuser = Refuser()
        self.model = FakeModel(r"ticket plum\d+", "no_such_tool" if broken == "tool" else "search")
        self.env = {
            "PATH": f"{self.bin}:{self.command.parent}:/usr/bin:/bin",
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "XDG_CACHE_HOME": str(self.home / ".cache"),
            "TMPDIR": str(base / "tmp"),
            "CLAUDE_CONFIG_DIR": str(self.home / ".claude"),
            "CODEX_HOME": str(self.home / ".codex"),
            "GEMINI_CLI_HOME": str(self.home),
            "LANG": "C.UTF-8",
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            self.env[name] = self.env[name.lower()] = self.refuser.url

    # Small helpers

    def check(self, what: str, good: Any, why: str = "") -> bool:
        if good:
            print(f"ok      {what}", flush=True)
        else:
            self.failed += 1
            print(f"FAILED  {what}: {' '.join(why.split())[:600] or 'no more is known'}", flush=True)
        return bool(good)

    def start(self, *command: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        """Run a program without input and with a time limit. If it hangs, stop it and what it started."""
        process = subprocess.Popen(
            command,
            cwd=self.project,
            env=env or self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        late = ""
        try:
            out, err = process.communicate(timeout=TIME_LIMIT)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            out, err = process.communicate()
            late = f"stopped after {TIME_LIMIT} seconds. "
        return subprocess.CompletedProcess(command, process.returncode, out, late + err)

    def beehaus(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return self.start(str(self.command), *arguments)

    def found(self, words: str) -> list[dict[str, Any]]:
        """Refresh, then return what the search finds."""
        self.beehaus("refresh", "--quiet")
        answer = self.beehaus("search", words, "--json")
        try:
            return json.loads(answer.stdout)["results"]
        except (ValueError, KeyError):
            return []

    def write(self, path: Path, text: str, age_days: float = 0) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if age_days:
            when = time.time() - age_days * DAY
            os.utime(path, (when, when))

    # What is different for each agent

    def old_chats(self) -> None:
        cookie = (
            "Why is the login cookie gone after the payment page of the shop?",
            f"The login cookie of the shop was lost because SameSite was on Strict, see {self.piece}.",
        )
        printer = ("Which paper does the label printer need?", "The label printer needs the 62 mm roll.")
        for number, (question, answer) in enumerate((cookie, printer), start=1):
            when = time.time() - (2 + number) * DAY
            name = f"0000000{number}-1111-4222-8333-444444444444"
            day = stamp(when)
            if self.agent == "claude":
                shared = {"sessionId": name, "cwd": "/work/shop", "version": "2.0.0", "isSidechain": False}
                user = {"role": "user", "content": question}
                said = {"role": "assistant", "content": [{"type": "text", "text": answer}]}
                rows = (
                    {**shared, "type": "user", "uuid": "a", "parentUuid": None, "timestamp": day, "message": user},
                    {**shared, "type": "assistant", "uuid": "b", "parentUuid": "a", "timestamp": day, "message": said},
                )
                path = self.home / ".claude" / "projects" / "-work-shop" / f"{name}.jsonl"
            elif self.agent == "codex":
                rows = [{"timestamp": day, "type": "session_meta", "payload": {"id": name, "cwd": "/work/shop"}}]
                for role, kind, text in (("user", "input_text", question), ("assistant", "output_text", answer)):
                    payload = {"type": "message", "role": role, "content": [{"type": kind, "text": text}]}
                    rows.append({"timestamp": day, "type": "response_item", "payload": payload})
                folder = self.home / ".codex" / "sessions" / day[:10].replace("-", "/")
                path = folder / f"rollout-{day[:19].replace(':', '-')}-{name}.jsonl"
            else:
                rows = (
                    {"sessionId": name, "projectHash": "old", "startTime": day, "lastUpdated": day, "kind": "main"},
                    {"id": "a", "timestamp": day, "type": "user", "content": [{"text": question}]},
                    {"id": "b", "timestamp": day, "type": "gemini", "content": answer},
                )
                file = f"session-{day[:16].replace(':', '-')}-{name[:8]}.jsonl"
                path = self.home / ".gemini" / "tmp" / "old-shop" / "chats" / file
            self.write(path, json_lines(*rows), age_days=2 + number)

    def own_settings(self) -> None:
        """Send the agent to the fake model and switch off updates, statistics and error reports."""
        if self.agent == "claude":
            self.env.update(
                ANTHROPIC_BASE_URL=self.model.url,
                ANTHROPIC_API_KEY="test-key",
                CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                DISABLE_AUTOUPDATER="1",
                DISABLE_TELEMETRY="1",
                DISABLE_ERROR_REPORTING="1",
            )
        elif self.agent == "codex":
            self.env["FAKE_KEY"] = "test-key"
            lines = (
                'model = "gpt-5.5"',
                'model_provider = "fake"',
                "check_for_update_on_startup = false",
                "[model_providers.fake]",
                'name = "fake"',
                f'base_url = "{self.model.url}/v1"',
                'env_key = "FAKE_KEY"',
                'wire_api = "responses"',
                "[analytics]",
                "enabled = false",
                "[feedback]",
                "enabled = false",
            )
            self.write(self.home / ".codex" / "config.toml", "\n".join(lines) + "\n")
        else:
            self.env.update(GOOGLE_GEMINI_BASE_URL=self.model.url, GEMINI_API_KEY="test-key")
            settings = {
                "general": {"enableAutoUpdate": False, "enableAutoUpdateNotification": False},
                "privacy": {"usageStatisticsEnabled": False},
                "security": {"auth": {"selectedType": "gemini-api-key"}},
                "telemetry": {"enabled": False},
            }
            self.write(self.home / ".gemini" / "settings.json", json.dumps(settings, indent=2) + "\n")

    def orders(self) -> Path:
        places = {"claude": ".claude/CLAUDE.md", "codex": ".codex/AGENTS.md", "gemini": ".gemini/GEMINI.md"}
        return self.home / places[self.agent]

    def settings_files(self) -> list[Path]:
        places = {
            "claude": (".claude/.claude.json", ".claude.json", ".claude/settings.json", ".claude/CLAUDE.md"),
            "codex": (".codex/config.toml", ".codex/AGENTS.md"),
            "gemini": (".gemini/settings.json", ".gemini/GEMINI.md"),
        }
        return [path for place in places[self.agent] if (path := self.home / place).exists()]

    def ask(self, question: str, *more: str) -> subprocess.CompletedProcess[str]:
        """Run the agent once without a window. It may use the tools of Beehaus and nothing else."""
        program = str(self.bin / self.agent)
        if self.agent == "claude":
            return self.start(program, "-p", question, "--allowedTools", "mcp__beehaus")
        if self.agent == "codex":
            allowed = 'mcp_servers.beehaus.default_tools_approval_mode="approve"'
            return self.start(program, "exec", "--sandbox", "read-only", "-c", allowed, *more, question)
        return self.start(program, "--skip-trust", "-p", question)

    # The steps, with the letters of the README

    def connect(self) -> None:
        if self.agent != "gemini":
            answer = self.beehaus("setup", "--yes", "--register", self.agent)
            self.check("setup connects the agent", answer.returncode == 0, answer.stdout + answer.stderr)
        else:
            answer = self.beehaus("setup", "--yes")
            self.check("setup finds the chats", answer.returncode == 0, answer.stdout + answer.stderr)
            command = ("mcp", "add", "--scope", "user", "--trust", "beehaus", str(self.command), "serve")
            answer = self.start(str(self.bin / "gemini"), *command)
            self.check("gemini mcp add connects the agent", answer.returncode == 0, answer.stdout + answer.stderr)
            page = (REPO_ROOT / "docs" / "REFERENCE.md").read_text(encoding="utf-8")
            note = page[page.index(NOTE_START) : page.index(NOTE_END) + len(NOTE_END)]
            self.write(self.orders(), note + "\n")
        orders = self.orders()
        self.check("the note is in the standing orders", orders.exists() and NOTE_START in orders.read_text("utf-8"))
        if self.broken == "note":
            orders.unlink()

    def first_talk(self) -> str:
        answer = self.ask(self.question)
        said = f"exit code {answer.returncode}. {answer.stderr[-400:]} {answer.stdout[-200:]}"
        self.check("the agent runs to its end", answer.returncode == 0, said)
        requests = self.model.requests
        main = next((seen for seen in requests if any("beehaus" in name for name in seen.tools)), None)
        offered = {}
        for name, tool in (main.tools if main else {}).items():
            if "beehaus" in name:
                offered[re.split(r"[_/]", name)[-1]] = tool.get("description") or ""
        missing = [name for name in TOOLS if not offered.get(name)]
        self.check("the model gets all four tools with a description", not missing, f"missing: {missing}. {said}")
        self.looked = any(seen.finder for seen in requests)
        everything = json.dumps(main.body) if main else ""
        there = NOTE_WORDS in everything
        self.check("the note reaches the model", there, "it is not in the request")
        results = [text for seen in requests for text in map(json.dumps, seen.results)]
        self.check("the search gives the model the old chat", any(self.piece in text for text in results), str(results[-1:]))
        final = FakeModel.final_answer(self.piece)
        self.check("the final answer has the piece of the old chat", final in answer.stdout, answer.stdout[-300:])
        return final

    def chat_is_found(self, final: str) -> Path | None:
        if self.broken == "chat":
            for path in self.home.rglob("*.jsonl"):
                if self.word in path.read_text("utf-8", "replace"):
                    path.rename(path.with_suffix(".talk"))
        hits = self.found(self.word)
        with_word = [str(path.relative_to(self.home)) for path in self.home.rglob("*") if self.has_word(path)]
        if not self.check("the new chat is found", hits, f"the word is in these files: {with_word}"):
            return None
        title = str(hits[0].get("title"))
        self.check("its title is the question", title.startswith(self.question), title)
        path = str(hits[0]["path"])
        answer = self.beehaus("read", path, "--json")
        content = json.loads(answer.stdout).get("content", "") if answer.returncode == 0 else answer.stderr
        lines = [line for line in re.sub(r"</?untrusted-content[^>]*>", "", content).splitlines() if line.strip()]
        expected = [self.question, *([LOOKING] if self.looked else []), BEFORE, final]
        self.check("read shows what was said and nothing else", lines == expected, f"it shows {lines}")
        if self.keep:
            self.keep.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, self.keep)
        return Path(path)

    def has_word(self, path: Path) -> bool:
        return path.is_file() and not path.is_symlink() and self.word.encode() in path.read_bytes()

    def compressed(self, chat: Path) -> None:
        """Codex compresses a chat that nobody used for a week, at its next start and if this is switched on."""
        when = time.time() - 8 * DAY
        os.utime(chat, (when, when))
        packed = chat.with_name(chat.name + ".zst")
        for _ in range(3):
            # Codex waits hours before it looks again, and may end before it is done.
            (self.home / ".codex" / ".tmp" / "rollout-compression.lock").unlink(missing_ok=True)
            self.ask("Say only one word.", "--enable", "local_thread_store_compression")
            if packed.exists() and not chat.exists():
                break
        there = sorted(path.name for path in chat.parent.iterdir())
        if not self.check("Codex compresses the old chat itself", packed.exists() and not chat.exists(), str(there)):
            return
        if self.keep:
            shutil.copy(packed, self.keep)
        hits = self.found(self.word)
        self.check("the compressed chat is found", any(hit["path"] == str(packed) for hit in hits), str(hits))
        answer = self.beehaus("read", str(packed))
        self.check("read opens the compressed chat", self.question in answer.stdout, answer.stderr)

        before = self.base / "before"
        before.mkdir()
        archive = self.base / "before.tar"
        command = ["git", "-C", str(REPO_ROOT), "archive", "-o", str(archive), VERSION_BEFORE, "src", "bin"]
        made = subprocess.run(command, capture_output=True, text=True)
        if not self.check("the version before is there to compare", made.returncode == 0, made.stderr):
            return
        subprocess.run(["tar", "-xf", str(archive), "-C", str(before)], check=True)
        env = {**self.env, "XDG_CONFIG_HOME": str(before / "config"), "XDG_DATA_HOME": str(before / "data")}
        program = str(install(before, self.base / "installed-before"))
        ready = self.start(program, "setup", "--yes", env=env)
        old = self.start(program, "search", "label printer", "--json", env=env)
        new = self.start(program, "search", self.word, "--json", env=env)
        works = ready.returncode == 0 and "62 mm" in old.stdout
        blind = works and new.returncode == 0 and not json.loads(new.stdout)["results"]
        self.check("the version before does not find it", blind, ready.stderr + new.stdout + new.stderr)

    def recall(self) -> None:
        answer = self.beehaus("setup", "--yes", "--enable-recall")
        self.check("setup switches the hints on", answer.returncode == 0, answer.stdout + answer.stderr)
        count = len(self.model.requests)
        self.ask("Please tell me again why customers lost the login cookie of the shop after the payment page.")
        texts = [json.dumps(seen.messages) for seen in self.model.requests[count:]]
        hint = any("Beehaus recall:" in text and "00000001-1111" in text for text in texts)
        self.check("the hint with the old chat reaches the model", hint, f"{len(texts)} requests without it")

    def uninstall(self) -> None:
        answer = self.beehaus("uninstall", "--yes")
        self.check("uninstall runs to its end", answer.returncode == 0, answer.stdout + answer.stderr)
        if self.agent == "gemini":
            self.start(str(self.bin / "gemini"), "mcp", "remove", "--scope", "user", "beehaus")
            self.orders().unlink(missing_ok=True)
        left = [str(path.relative_to(self.home)) for path in self.settings_files() if b"beehaus" in path.read_bytes().lower()]
        self.check("nothing of Beehaus is left in the settings of the agent", not left, f"it is still in {left}")
        folders = [str(self.home / place) for place in (".config/beehaus", ".local/share/beehaus")]
        self.check("the folders of Beehaus are gone", not any(map(os.path.exists, folders)), answer.stdout)

    def all(self) -> int:
        version = self.start(str(self.bin / self.agent), "--version")
        print(f"{self.agent} {version.stdout.strip() or version.stderr.strip()}, Python {sys.version.split()[0]}")
        self.old_chats()
        self.own_settings()
        self.connect()
        chat = self.chat_is_found(self.first_talk())
        if self.agent == "codex" and chat:
            self.compressed(chat)
        if self.agent == "claude":
            self.recall()
        self.uninstall()
        if self.looked:
            print("        The model gets the tools only after it has looked for them")
        wanted = sorted(set(self.refuser.wanted))
        print(f"        It also wanted to go to: {', '.join(wanted) or 'nowhere'}")
        if self.model.other:
            print(f"        It also asked the model for: {', '.join(sorted(set(self.model.other)))}")
        print("All is well." if not self.failed else f"{self.failed} FAILED")
        if self.keep:
            rows = [{"path": seen.path, "body": seen.body} for seen in self.model.requests]
            self.write(self.keep / f"{self.agent}-requests.jsonl", json_lines(*rows))
        self.model.close()
        return 1 if self.failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a real agent with Beehaus and a model that is not there.")
    parser.add_argument("agent", choices=("claude", "codex", "gemini"))
    parser.add_argument("--npm", required=True, type=Path, help="the folder of npm install --prefix")
    broken = "break something, to see that the right check fails"
    parser.add_argument("--break", dest="broken", choices=("tool", "note", "chat"), default="", help=broken)
    parser.add_argument("--keep", type=Path, help="put the new chat and all requests into this folder")
    given = parser.parse_args()
    if sys.platform == "darwin":
        # The keychain does not follow HOME, so an agent could find a real account there.
        parser.error("this does not run on a Mac")
    folder = Path(tempfile.mkdtemp(prefix="beehaus-real-")).resolve()
    try:
        return Run(given.agent, given.npm.resolve(), folder, given.broken, given.keep).all()
    finally:
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
