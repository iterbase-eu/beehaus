"""Run Claude Code, Codex or Gemini CLI through the plugin setup flow with a model that is not there.

Usage: python3 tests/real/plugin_run.py AGENT --npm FOLDER

FOLDER is where `npm install --prefix FOLDER` put the agent. Agents from anywhere else are never started.
No `beehaus` command is on PATH, and the home folder has a space in its path.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_model import BEFORE, LOOKING, NOTHING_FOUND, QUERY, SMALL_ANSWER, THOUGHT, FakeModel, Reply, Seen, _joined
from run import DAY, REPO_ROOT, TIME_LIMIT, Refuser, json_lines, stamp

NOT_CONFIGURED_RE = re.compile(
    r"Beehaus is not set up yet and has read nothing\. "
    r"Offer to set it up: run (?P<cmd>.+? setup --show), "
    r"ask the person what it says, then run the command it prints\."
)


class PluginFakeModel(FakeModel):
    """FakeModel that also matches plugin-prefixed MCP tool names (for example mcp__plugin_beehaus_beehaus__search)."""

    def __init__(self, piece: str) -> None:
        super().__init__(piece, "search")
        self.plugin_tool = re.compile(r"(?:plugin_)?beehaus.*[_/]search")
        self.bash_command: str | None = None

    def _reply(self, seen: Seen) -> Reply:
        if self.bash_command is not None:
            if seen.results:
                return Reply("Done.")
            if "Bash" in seen.tools:
                return Reply("Checking beehaus in shell.", "", "Bash", {"command": self.bash_command})
            return Reply(SMALL_ANSWER)
        if seen.results:
            found = self.piece.search(_joined(seen.results))
            return Reply(self.final_answer(found.group(0)) if found else NOTHING_FOUND, THOUGHT)
        name = next(
            (n for n in seen.tools if self.plugin_tool.fullmatch(n.replace("mcp__", "").replace("mcp_", ""))),
            "",
        )
        if name:
            return Reply(BEFORE, THOUGHT, name, {"query": QUERY})
        if seen.finder and "beehaus" in json.dumps(seen.body):
            query = "beehaus search" if seen.finder == "ToolSearch" else "beehaus search read timeline status"
            return Reply(LOOKING, "", seen.finder, {"query": query})
        return Reply(SMALL_ANSWER)


class PluginRun:
    def __init__(self, agent: str, npm: Path, base: Path) -> None:
        self.agent = agent
        self.base = base
        self.failed = 0
        number = random.randrange(100000, 999999)
        self.piece = f"ticket plum{number}"
        self.question = f"Why did the login cookie of the shop get lost (ref {number})?"
        self.home = base / "user home"
        self.project = self.home / "shop project"
        self.bin = base / "bin"
        self.repo_copy = base / "beehaus plugin repo"
        for folder in (self.project, self.bin, base / "tmp", self.home / ".codex"):
            folder.mkdir(parents=True, exist_ok=True)
        shutil.copytree(REPO_ROOT, self.repo_copy, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        subprocess.run(["git", "init", "-q", str(self.project)], check=True, env={"PATH": "/usr/bin:/bin"})
        self.program = npm / "node_modules" / ".bin" / agent
        node = shutil.which("node")
        if not self.program.exists() or node is None:
            raise SystemExit(f"{agent} is not in {npm}, or there is no node")
        for name, target in ((agent, self.program), ("node", node), ("python3", sys.executable)):
            (self.bin / name).symlink_to(target)
        self.refuser = Refuser()
        self.model = PluginFakeModel(r"ticket plum\d+")
        self.env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "XDG_CACHE_HOME": str(self.home / ".cache"),
            "TMPDIR": str(base / "tmp"),
            "CLAUDE_CONFIG_DIR": str(self.home / ".claude"),
            "CODEX_HOME": str(self.home / ".codex"),
            "GEMINI_CLI_HOME": str(self.home),
            "LANG": "C.UTF-8",
            "NO_COLOR": "1",
            "TERM": "dumb",
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            self.env[name] = self.env[name.lower()] = self.refuser.url

    def check(self, what: str, good: Any, why: str = "") -> bool:
        if good:
            print(f"ok      {what}", flush=True)
        else:
            self.failed += 1
            print(f"FAILED  {what}: {' '.join(why.split())[:600] or 'no more is known'}", flush=True)
        return bool(good)

    def start(
        self, *command: str, stdin_text: str | None = None, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        process = subprocess.Popen(
            command,
            cwd=cwd or self.project,
            env=self.env,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        late = ""
        try:
            out, err = process.communicate(input=stdin_text, timeout=TIME_LIMIT)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            out, err = process.communicate()
            late = f"stopped after {TIME_LIMIT} seconds. "
        return subprocess.CompletedProcess(command, process.returncode, out, late + err)

    def write(self, path: Path, text: str, age_days: float = 0) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if age_days:
            when = time.time() - age_days * DAY
            os.utime(path, (when, when))

    def old_chats(self) -> str:
        """Write invented old chats for this agent and return its --chats name."""
        cookie = (
            "Why is the login cookie gone after the payment page of the shop?",
            f"The login cookie of the shop was lost because SameSite was on Strict, see {self.piece}.",
        )
        when = time.time() - 3 * DAY
        name = "00000001-1111-4222-8333-444444444444"
        day = stamp(when)
        if self.agent == "claude":
            shared = {"sessionId": name, "cwd": "/work/shop", "version": "2.0.0", "isSidechain": False}
            rows = (
                {**shared, "type": "user", "uuid": "a", "parentUuid": None, "timestamp": day, "message": {"role": "user", "content": cookie[0]}},
                {**shared, "type": "assistant", "uuid": "b", "parentUuid": "a", "timestamp": day, "message": {"role": "assistant", "content": [{"type": "text", "text": cookie[1]}]}},
            )
            self.write(self.home / ".claude" / "projects" / "-work-shop" / f"{name}.jsonl", json_lines(*rows), age_days=3)
            return "claude"
        if self.agent == "codex":
            rows = [{"timestamp": day, "type": "session_meta", "payload": {"id": name, "cwd": "/work/shop"}}]
            for role, kind, text in (("user", "input_text", cookie[0]), ("assistant", "output_text", cookie[1])):
                rows.append({"timestamp": day, "type": "response_item", "payload": {"type": "message", "role": role, "content": [{"type": kind, "text": text}]}})
            folder = self.home / ".codex" / "sessions" / day[:10].replace("-", "/")
            self.write(folder / f"rollout-{day[:19].replace(':', '-')}-{name}.jsonl", json_lines(*rows), age_days=3)
            return "codex"
        rows = (
            {"sessionId": name, "projectHash": "old", "startTime": day, "lastUpdated": day, "kind": "main"},
            {"id": "a", "timestamp": day, "type": "user", "content": [{"text": cookie[0]}]},
            {"id": "b", "timestamp": day, "type": "gemini", "content": cookie[1]},
        )
        file = f"session-{day[:16].replace(':', '-')}-{name[:8]}.jsonl"
        self.write(self.home / ".gemini" / "tmp" / "old-shop" / "chats" / file, json_lines(*rows), age_days=3)
        return "gemini-cli"

    def own_settings(self) -> None:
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

    def add_plugin(self) -> None:
        program = str(self.bin / self.agent)
        if self.agent == "claude":
            r1 = self.start(program, "plugin", "marketplace", "add", str(self.repo_copy))
            r2 = self.start(program, "plugin", "install", "beehaus@beehaus")
            self.check("plugin added with documented commands", r1.returncode == 0 and r2.returncode == 0, r1.stdout + r1.stderr + r2.stdout + r2.stderr)
        elif self.agent == "codex":
            r1 = self.start(program, "plugin", "marketplace", "add", str(self.repo_copy))
            r2 = self.start(program, "plugin", "add", "beehaus@beehaus")
            self.check("plugin added with documented commands", r1.returncode == 0 and r2.returncode == 0, r1.stdout + r1.stderr + r2.stdout + r2.stderr)
        else:
            r1 = self.start(program, "extensions", "install", str(self.repo_copy), "--consent", stdin_text="y\n")
            self.check("plugin added with documented commands", r1.returncode == 0, r1.stdout + r1.stderr)

    def ask(self, question: str) -> subprocess.CompletedProcess[str]:
        program = str(self.bin / self.agent)
        if self.agent == "claude":
            return self.start(program, "-p", question, "--allowedTools", "mcp__plugin_beehaus_beehaus")
        if self.agent == "codex":
            return self.start(program, "exec", "--sandbox", "read-only", question)
        # In non-interactive -p mode, Gemini CLI omits unapproved extension MCP tools unless allowed.
        return self.start(program, "--skip-trust", "--approval-mode", "yolo", "-p", question)

    def run_all(self) -> int:
        version = self.start(str(self.bin / self.agent), "--version")
        print(f"{self.agent} {version.stdout.strip() or version.stderr.strip()}, Python {sys.version.split()[0]}, home={self.home}")
        self.check("no beehaus on PATH", shutil.which("beehaus", path=self.env["PATH"]) is None)
        self.check("home path contains a space", " " in str(self.home))

        chat_kind = self.old_chats()
        self.own_settings()
        self.add_plugin()

        # Step 2: model calls search before setup and gets NOT_CONFIGURED with <command> setup --show
        first = self.ask(self.question)
        self.check("first turn runs to its end", first.returncode == 0, first.stderr[-400:] + first.stdout[-200:])
        first_results = [_joined(res) for seen in self.model.requests for res in seen.results]
        show_cmd = ""
        for text in first_results:
            # Parse JSON payload if wrapped, so escaped quotes in JSON don't confuse extraction
            for candidate in self._extract_messages(text):
                match = NOT_CONFIGURED_RE.search(candidate)
                if match:
                    show_cmd = match.group("cmd")
                    break
            if show_cmd:
                break
        self.check("search before setup returns NOT_CONFIGURED with setup --show command", bool(show_cmd), str(first_results[-1:]))
        if not show_cmd:
            return self._finish()
        print(f"        extracted command: {show_cmd}", flush=True)
        self.check("extracted command is quoted start script, not bare beehaus", not show_cmd.startswith("beehaus "), show_cmd)

        # Step 3: run the exact command in sh, verify unchanged last line refuses, then substitute answers and run
        shown = self.start("/bin/sh", "-c", show_cmd)
        self.check("extracted setup --show command runs in sh", shown.returncode == 0, shown.stderr + shown.stdout)
        self.check("setup --show lists the invented chat", f"{chat_kind} (" in shown.stdout, shown.stdout)
        last_line = shown.stdout.strip().splitlines()[-1] if shown.stdout.strip() else ""
        print(f"        setup --show last line: {last_line}", flush=True)
        self.check("last line has CHATS placeholder", "--chats CHATS" in last_line, last_line)

        unchanged = self.start("/bin/sh", "-c", last_line)
        self.check("running the last line unchanged stops without configuring", unchanged.returncode != 0 and not (self.home / ".config" / "beehaus" / "config.json").exists(), unchanged.stderr)

        filled = last_line.replace("CHATS", chat_kind)
        if "MONTHS" in filled:
            filled = filled.replace("MONTHS", "12")
        print(f"        person answers, running: {filled}", flush=True)
        ran_setup = self.start("/bin/sh", "-c", filled)
        self.check("filled setup command runs cleanly in sh", ran_setup.returncode == 0, ran_setup.stderr + ran_setup.stdout)

        # Step 4: model calls search again and finds the invented chat
        before_count = len(self.model.requests)
        second = self.ask(self.question)
        self.check("second turn runs to its end", second.returncode == 0, second.stderr[-400:] + second.stdout[-200:])
        second_results = [_joined(res) for seen in self.model.requests[before_count:] for res in seen.results]
        self.check("search after setup returns the invented chat", any(self.piece in text for text in second_results), str(second_results[-1:]))
        final = FakeModel.final_answer(self.piece)
        self.check("final answer quotes the invented chat", final in second.stdout, second.stdout[-300:])
        if self.agent == "claude":
            self._check_claude_bash()
        return self._finish()

    def _check_claude_bash(self) -> None:
        before = len(self.model.requests)
        self.model.bash_command = "command -v beehaus; beehaus --version; beehaus status"
        try:
            proc = self.start(str(self.bin / "claude"), "-p", "Check beehaus in Bash.", "--allowedTools", "Bash")
        finally:
            self.model.bash_command = None
        self.check("claude Bash check runs to its end", proc.returncode == 0, proc.stderr[-400:] + proc.stdout[-200:])
        out = "\n".join(_joined(res) for seen in self.model.requests[before:] for res in seen.results)
        expected_bin = str(self.repo_copy / "bin" / "beehaus")
        self.check(
            "beehaus in Claude Bash runs plugin bin/beehaus and shows the index",
            expected_bin in out and "beehaus " in out and bool(re.search(r"Files:\s*[1-9]\d*", out)),
            out,
        )

    @staticmethod
    def _extract_messages(text: str) -> list[str]:
        candidates = [text]
        for match in re.finditer(r"\{[^{}]*\"NOT_CONFIGURED\"[^{}]*\}", text):
            try:
                obj = json.loads(match.group(0))
                if isinstance(obj, dict) and isinstance(obj.get("message"), str):
                    candidates.insert(0, obj["message"])
            except ValueError:
                pass
        return candidates

    def _finish(self) -> int:
        wanted = sorted(set(self.refuser.wanted))
        print(f"        It also wanted to go to: {', '.join(wanted) or 'nowhere'}")
        print("All is well." if not self.failed else f"{self.failed} FAILED")
        self.model.close()
        return 1 if self.failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a real agent through the Beehaus plugin setup flow.")
    parser.add_argument("agent", choices=("claude", "codex", "gemini"))
    parser.add_argument("--npm", required=True, type=Path, help="the folder of npm install --prefix")
    given = parser.parse_args()
    if sys.platform == "darwin":
        parser.error("this does not run on a Mac")
    folder = Path(tempfile.mkdtemp(dir="/tmp", prefix="beehaus plugin ")).resolve()
    try:
        return PluginRun(given.agent, given.npm.resolve(), folder).run_all()
    finally:
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
