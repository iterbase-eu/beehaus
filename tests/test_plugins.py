"""Tests for agent plugin manifests, texts, versions, and the plugin start script."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from beehaus import __version__, register
from install_helper import LAUNCHER, find_python_part, make_release


def _note_body() -> str:
    """Return AGENT_NOTE without its HTML comment markers."""
    lines = register.AGENT_NOTE.splitlines()
    assert lines[0] == register.AGENT_NOTE_START
    assert lines[-1] == register.AGENT_NOTE_END
    return "\n".join(lines[1:-1])


def _split_frontmatter(text: str) -> tuple[str, str]:
    match = re.match(r"^---\n(.*?)\n---\n\n?(.*)$", text, re.DOTALL)
    assert match is not None, "missing YAML frontmatter"
    return match.group(1), match.group(2).strip()


class ClaudePluginFilesTest(unittest.TestCase):
    def test_manifests_are_valid_and_versions_match_package(self) -> None:
        plugin_path = REPO_ROOT / ".claude-plugin" / "plugin.json"
        market_path = REPO_ROOT / ".claude-plugin" / "marketplace.json"
        # Keep .mcp.json out of the root: Claude Code treats it as a project MCP config for anyone opening this repo.
        self.assertFalse((REPO_ROOT / ".mcp.json").exists())

        plugin = json.loads(plugin_path.read_text(encoding="utf-8"))
        market = json.loads(market_path.read_text(encoding="utf-8"))

        self.assertEqual(plugin["name"], "beehaus")
        self.assertEqual(plugin["version"], __version__)
        self.assertEqual(market["name"], "beehaus")
        self.assertEqual(market["version"], __version__)
        self.assertEqual(len(market["plugins"]), 1)
        entry = market["plugins"][0]
        self.assertEqual(entry["name"], plugin["name"])
        self.assertEqual(entry["source"], "./")
        self.assertTrue((REPO_ROOT / entry["source"]).is_dir())

        server = plugin["mcpServers"]["beehaus"]
        cmd_rel = server["command"].removeprefix("${CLAUDE_PLUGIN_ROOT}/")
        self.assertNotEqual(cmd_rel, server["command"])
        script_path = REPO_ROOT / cmd_rel
        self.assertTrue(script_path.is_file(), f"missing MCP command: {script_path}")
        self.assertTrue(os.access(script_path, os.X_OK), f"not executable: {script_path}")
        self.assertEqual(server["args"], ["serve"])

    def test_find_python_matches_tools_launcher_and_bin_has_only_beehaus(self) -> None:
        plugin_script = (REPO_ROOT / "scripts" / "beehaus.sh").read_text(encoding="utf-8")
        self.assertEqual(find_python_part(plugin_script), find_python_part(LAUNCHER))
        self.assertIn(" -I ", plugin_script)
        self.assertEqual([p.name for p in (REPO_ROOT / "bin").iterdir()], ["beehaus"])

    def test_skill_text_matches_agent_note(self) -> None:
        skill_path = REPO_ROOT / "skills" / "search" / "SKILL.md"
        front, body = _split_frontmatter(skill_path.read_text(encoding="utf-8"))
        self.assertIn("name: search", front)
        self.assertIn("description:", front)
        self.assertIn("set up Beehaus", front)
        note_part, setup_part = body.rsplit("\n\n", 1)
        self.assertEqual(note_part, _note_body())
        self.assertEqual(
            setup_part,
            "To set Beehaus up, or to change what it reads, call the tool status. "
            "The field setup in its answer is a command: run it, ask the person what it says, "
            "then run the line that it prints with their answers.",
        )

    def test_setup_command_exists_and_requires_user_invocation(self) -> None:
        cmd_path = REPO_ROOT / "commands" / "setup.md"
        front, body = _split_frontmatter(cmd_path.read_text(encoding="utf-8"))
        self.assertIn("disable-model-invocation: true", front)
        self.assertIn("setup --show", body)

    def test_no_recall_hook_bundled(self) -> None:
        self.assertFalse((REPO_ROOT / "hooks" / "hooks.json").exists())


class GeminiExtensionFilesTest(unittest.TestCase):
    def test_manifest_and_context_file_are_valid_and_in_sync(self) -> None:
        manifest_path = REPO_ROOT / "gemini-extension.json"
        # Keep GEMINI.md out of the root: Gemini CLI loads it as project context for anyone opening this repo.
        self.assertFalse((REPO_ROOT / "GEMINI.md").exists())
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(data["name"], "beehaus")
        self.assertEqual(data["version"], __version__)
        self.assertTrue(data.get("description"))

        ctx_name = data["contextFileName"]
        self.assertEqual(ctx_name, "docs/AGENT_NOTE.md")
        ctx_path = REPO_ROOT / ctx_name
        self.assertTrue(ctx_path.is_file(), f"missing context file: {ctx_path}")
        self.assertEqual(ctx_path.read_text(encoding="utf-8").strip(), _note_body())

        server = data["mcpServers"]["beehaus"]
        cmd_rel = server["command"].removeprefix("${extensionPath}/")
        self.assertNotEqual(cmd_rel, server["command"])
        script_path = REPO_ROOT / cmd_rel
        self.assertTrue(script_path.is_file(), f"missing MCP command: {script_path}")
        self.assertTrue(os.access(script_path, os.X_OK), f"not executable: {script_path}")
        self.assertEqual(server["args"], ["serve"])


class CodexPluginFilesTest(unittest.TestCase):
    def test_portable_agent_plugin_and_codex_marketplace_are_valid(self) -> None:
        plugin = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
        mcp = json.loads((REPO_ROOT / "mcp.json").read_text(encoding="utf-8"))
        market = json.loads((REPO_ROOT / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))

        self.assertEqual(plugin["$schema"], "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json")
        self.assertEqual(plugin["name"], "beehaus")
        self.assertEqual(plugin["version"], __version__)
        self.assertIn("com.openai", plugin["extensions"])

        self.assertEqual(mcp["$schema"], "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json")
        server = mcp["mcpServers"]["beehaus"]
        self.assertEqual(server["type"], "stdio")
        self.assertTrue(server["command"].startswith("./"))
        script_path = REPO_ROOT / server["command"]
        self.assertTrue(script_path.is_file(), f"missing MCP command: {script_path}")
        self.assertTrue(os.access(script_path, os.X_OK), f"not executable: {script_path}")
        self.assertEqual(server["args"], ["serve"])

        self.assertEqual(market["name"], "beehaus")
        self.assertEqual(len(market["plugins"]), 1)
        entry = market["plugins"][0]
        self.assertEqual(entry["name"], "beehaus")
        self.assertEqual(entry["source"]["source"], "local")
        self.assertEqual(entry["source"]["path"], "./")
        self.assertTrue((REPO_ROOT / entry["source"]["path"]).is_dir())


class ReleaseManifestVersionTest(unittest.TestCase):
    def test_make_release_stamps_all_plugin_manifests_and_matches_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copy_root = Path(tmp)
            for rel in make_release.PLUGIN_VERSION_FILES:
                src = REPO_ROOT / rel
                dst = copy_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

            # Stamping current version keeps every manifest byte-identical
            make_release.stamp_plugin_manifests(__version__, root=copy_root)
            for rel in make_release.PLUGIN_VERSION_FILES:
                self.assertEqual(
                    (copy_root / rel).read_text(encoding="utf-8"),
                    (REPO_ROOT / rel).read_text(encoding="utf-8"),
                    f"formatting or version drift in {rel}",
                )

            # Stamping a new version updates every version field cleanly
            make_release.stamp_plugin_manifests("9.8.7", root=copy_root)
            self.assertEqual(json.loads((copy_root / ".claude-plugin/plugin.json").read_text("utf-8"))["version"], "9.8.7")
            self.assertEqual(json.loads((copy_root / ".claude-plugin/marketplace.json").read_text("utf-8"))["version"], "9.8.7")
            self.assertEqual(json.loads((copy_root / "gemini-extension.json").read_text("utf-8"))["version"], "9.8.7")
            self.assertEqual(json.loads((copy_root / "plugin.json").read_text("utf-8"))["version"], "9.8.7")

    def test_first_run_after_a_new_version_number_packs_the_new_number(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(REPO_ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", "dist", "tests"))
            for name in ("src/beehaus/__init__.py", "pyproject.toml"):
                text = (repo / name).read_text(encoding="utf-8")
                (repo / name).write_text(text.replace(f'"{__version__}"', '"9.8.7"'), encoding="utf-8")
            archive = repo / "dist" / "beehaus-9.8.7.tar.gz"
            runs = []
            for _ in range(2):
                subprocess.run([sys.executable, "-B", str(repo / "tools" / "make_release.py")], check=True, capture_output=True)
                runs.append(archive.read_bytes())
            with tarfile.open(archive) as tar:
                manifest = json.load(tar.extractfile("beehaus-9.8.7/gemini-extension.json"))
            self.assertEqual(manifest["version"], "9.8.7")
            self.assertEqual(runs[0], runs[1])


class PluginStartScriptTest(unittest.TestCase):
    def _copy_plugin_to(self, target: Path) -> Path:
        shutil.copytree(REPO_ROOT / "src", target / "src", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(REPO_ROOT / "scripts", target / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
        script = target / "scripts" / "beehaus.sh"
        script.chmod(0o755)
        return script

    def _minimal_env(self, base: Path, python_exe: str) -> dict[str, str]:
        home = base / "home"
        py_bin = base / "py bin"
        tools = base / "tools"
        home.mkdir(parents=True, exist_ok=True)
        py_bin.mkdir(parents=True, exist_ok=True)
        tools.mkdir(parents=True, exist_ok=True)
        py_wrapper = py_bin / "python3"
        py_wrapper.write_text(f"#!/bin/sh\nexec {shlex.quote(python_exe)} \"$@\"\n", encoding="utf-8")
        py_wrapper.chmod(0o755)
        for name in ("dirname", "basename", "readlink", "uname"):
            real = shutil.which(name, path="/usr/bin:/bin")
            if real:
                link = tools / name
                if not link.exists():
                    link.symlink_to(real)
        return {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(base / "cfg"),
            "XDG_DATA_HOME": str(base / "data"),
            "PATH": f"{py_bin}:{tools}:/usr/bin:/bin",
            "LANG": "C.UTF-8",
        }

    def test_start_script_runs_from_folder_with_spaces_isolated_without_beehaus_in_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh plugin ") as tmp:
            base = Path(tmp).resolve()
            plugin_dir = base / "My Plugin Folder (1)"
            script = self._copy_plugin_to(plugin_dir)
            env = self._minimal_env(base, sys.executable)

            # Hostile cwd and PYTHONPATH must be ignored by -I
            hostile = base / "hostile cwd"
            hostile.mkdir()
            pwn = base / "pwned"
            (hostile / "sitecustomize.py").write_text(
                f"open({str(pwn)!r}, 'w').write('x')\n",
                encoding="utf-8",
            )
            env["PYTHONPATH"] = str(hostile)

            ver = subprocess.run(
                [str(script), "--version"],
                cwd=str(hostile),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertEqual(ver.stdout.strip(), f"beehaus {__version__}")
            self.assertFalse(pwn.exists(), "sitecustomize.py ran despite -I")

            # MCP stdio handshake works without beehaus on PATH
            reqs = (
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                + "\n"
            )
            served = subprocess.run(
                [str(script), "serve"],
                input=reqs,
                cwd=str(hostile),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(served.returncode, 0, served.stderr)
            replies = [json.loads(line) for line in served.stdout.splitlines()]
            self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "beehaus")
            self.assertEqual(replies[0]["result"]["serverInfo"]["version"], __version__)
            tool_names = [tool["name"] for tool in replies[1]["result"]["tools"]]
            self.assertEqual(tool_names, ["search", "read", "timeline", "status"])

    def test_setup_show_and_not_configured_guidance(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh show ") as tmp:
            base = Path(tmp).resolve()
            plugin_dir = base / "plugin dir"
            script = self._copy_plugin_to(plugin_dir)
            env = self._minimal_env(base, sys.executable)
            home = Path(env["HOME"])

            chat_dir = home / ".claude" / "projects" / "-work-shop"
            chat_dir.mkdir(parents=True)
            (chat_dir / "c1.jsonl").write_text(
                json.dumps({"type": "user", "message": {"content": "Fix login cookie"}}) + "\n",
                encoding="utf-8",
            )

            # Even if a different executable named 'beehaus' is on PATH, <command> uses the quoted start script
            fake_bin = base / "fake bin"
            fake_bin.mkdir()
            fake_beehaus = fake_bin / "beehaus"
            fake_beehaus.write_text("#!/bin/sh\necho other program\n", encoding="utf-8")
            fake_beehaus.chmod(0o755)
            env_with_other = dict(env)
            env_with_other["PATH"] = f"{fake_bin}:{env['PATH']}"

            quoted_script = shlex.quote(str(script))

            # MCP search and status before setup return NOT_CONFIGURED and status.setup with quoted start script
            reqs = (
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                + "\n"
                + json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "search", "arguments": {"query": "login cookie"}},
                    }
                )
                + "\n"
                + json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "status", "arguments": {}},
                    }
                )
                + "\n"
            )
            served = subprocess.run(
                [str(script), "serve"],
                input=reqs,
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(served.returncode, 0, served.stderr)
            replies = [json.loads(line) for line in served.stdout.splitlines()]
            status_tool = next(t for t in replies[1]["result"]["tools"] if t["name"] == "status")
            self.assertIn("setup", status_tool["description"])
            err_payload = json.loads(replies[2]["result"]["content"][0]["text"])
            self.assertEqual(err_payload["error"], "NOT_CONFIGURED")
            expected_msg = (
                "Beehaus is not set up yet and has read nothing. "
                f"Offer to set it up: run {quoted_script} setup --show, "
                "ask the person what it says, then run the command it prints."
            )
            self.assertEqual(err_payload["message"], expected_msg)
            status_before = json.loads(replies[3]["result"]["content"][0]["text"])
            self.assertFalse(status_before["configured"])
            self.assertEqual(status_before["setup"], f"{quoted_script} setup --show")

            # setup --show prints plain text, writes nothing, and ends with a template command
            proc = subprocess.run(
                [str(script), "setup", "--show"],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("claude (Claude Code): 1 chat in ~/.claude/projects (not read yet)", proc.stdout)
            self.assertIn("No chats found for: codex, antigravity, gemini-cli.", proc.stdout)
            self.assertNotIn("To stop reading one of them:", proc.stdout)
            self.assertIn("30 days", proc.stdout)
            self.assertIn("--no-chats", proc.stdout)
            self.assertIn("--add-folder", proc.stdout)
            last_line = proc.stdout.strip().splitlines()[-1]
            self.assertEqual(last_line, f"{quoted_script} setup --yes --chats CHATS --keep-months MONTHS")
            self.assertFalse(Path(env["XDG_CONFIG_HOME"]).exists())
            self.assertFalse(Path(env["XDG_DATA_HOME"]).exists())

            # Running the last line unchanged refuses clearly and writes nothing
            unchanged = subprocess.run(
                ["/bin/sh", "-c", last_line],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(unchanged.returncode, 0)
            self.assertIn("MONTHS", unchanged.stderr)
            self.assertIn("Nothing was changed", unchanged.stderr)
            self.assertFalse(Path(env["XDG_CONFIG_HOME"]).exists())
            self.assertFalse(Path(env["XDG_DATA_HOME"]).exists())

            # Running with CHATS still unreplaced also refuses clearly and writes nothing
            unchanged_chats = subprocess.run(
                ["/bin/sh", "-c", last_line.replace("MONTHS", "12")],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(unchanged_chats.returncode, 0)
            self.assertIn("CHATS", unchanged_chats.stderr)
            self.assertIn("Nothing was changed", unchanged_chats.stderr)
            self.assertFalse(Path(env["XDG_CONFIG_HOME"]).exists())
            self.assertFalse(Path(env["XDG_DATA_HOME"]).exists())

            # When PATH resolves 'beehaus' to this exact start script, <command> is 'beehaus'
            real_bin = base / "real bin"
            real_bin.mkdir()
            (real_bin / "beehaus").symlink_to(script)
            env_with_same = dict(env)
            env_with_same["PATH"] = f"{real_bin}:{env['PATH']}"
            proc_same = subprocess.run(
                [str(script), "setup", "--show"],
                cwd=str(base),
                env=env_with_same,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_same.returncode, 0, proc_same.stderr)
            self.assertEqual(
                proc_same.stdout.strip().splitlines()[-1],
                "beehaus setup --yes --chats CHATS --keep-months MONTHS",
            )

            # Replacing placeholders in the last line runs setup cleanly
            filled = last_line.replace("CHATS", "claude").replace("MONTHS", "no")
            done = subprocess.run(
                ["/bin/sh", "-c", filled],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            st = subprocess.run(
                [str(script), "status"],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(st.returncode, 0, st.stderr)
            self.assertNotIn("deletes chats after", st.stdout)

            # After setup with --keep-months no, setup --show marks claude already read, shows remove hint, and omits --keep-months
            after = subprocess.run(
                [str(script), "setup", "--show"],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(after.returncode, 0, after.stderr)
            self.assertIn("claude (Claude Code): 1 chat in ~/.claude/projects (already read)", after.stdout)
            self.assertIn(f"To stop reading one of them: {quoted_script} remove FOLDER", after.stdout)
            self.assertNotIn("30 days", after.stdout)
            after_last = after.stdout.strip().splitlines()[-1]
            self.assertEqual(after_last, f"{quoted_script} setup --yes --chats CHATS")

            # MCP status after setup still carries the setup field
            status_reqs = (
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "status", "arguments": {}}})
                + "\n"
            )
            served_after = subprocess.run(
                [str(script), "serve"],
                input=status_reqs,
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(served_after.returncode, 0, served_after.stderr)
            status_after = json.loads(json.loads(served_after.stdout.splitlines()[1])["result"]["content"][0]["text"])
            self.assertTrue(status_after["configured"])
            self.assertEqual(status_after["setup"], f"{quoted_script} setup --show")

            # Running that shorter last line unchanged also stops clearly without modifying config
            cfg_file = Path(env["XDG_CONFIG_HOME"]) / "beehaus" / "config.json"
            before_cfg = cfg_file.read_bytes()
            unchanged_short = subprocess.run(
                ["/bin/sh", "-c", after_last],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(unchanged_short.returncode, 0)
            self.assertIn("CHATS", unchanged_short.stderr)
            self.assertEqual(cfg_file.read_bytes(), before_cfg)

            # Removing a chat folder via '<command> remove FOLDER' stops reading it and purges its hits
            removed = subprocess.run(
                ["/bin/sh", "-c", f"{quoted_script} remove ~/.claude/projects"],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(removed.returncode, 0, removed.stderr + removed.stdout)
            after_remove = subprocess.run(
                [str(script), "setup", "--show"],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(after_remove.returncode, 0, after_remove.stderr)
            self.assertIn("claude (Claude Code): 1 chat in ~/.claude/projects (not read yet)", after_remove.stdout)
            self.assertNotIn("To stop reading one of them:", after_remove.stdout)
            hit_check = subprocess.run(
                [str(script), "search", "login cookie", "--json"],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(hit_check.returncode, 0, hit_check.stderr)
            self.assertEqual(json.loads(hit_check.stdout)["results"], [])

            # Uninstall from plugin removes config and data, leaving plugin files intact
            un = subprocess.run(
                [str(script), "uninstall", "--yes"],
                cwd=str(base),
                env=env_with_other,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(un.returncode, 0, un.stderr)
            self.assertNotIn("Remove program folder", un.stdout)
            self.assertTrue(script.is_file())
            self.assertTrue((plugin_dir / "src" / "beehaus" / "__init__.py").is_file())
            self.assertFalse((Path(env["XDG_CONFIG_HOME"]) / "beehaus").exists())
            self.assertFalse((Path(env["XDG_DATA_HOME"]) / "beehaus").exists())

    def test_unpacked_release_archive_works_as_gemini_extension(self) -> None:
        import io

        archive_bytes = make_release.build_archive(make_release.release_files(), __version__)
        with tempfile.TemporaryDirectory(prefix="bh archive ") as tmp:
            base = Path(tmp).resolve()
            dest = base / "ext folder"
            dest.mkdir()
            with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
                members = tar.getmembers()
                for member in members:
                    expected_mode = 0o755 if member.name.endswith("/scripts/beehaus.sh") else 0o644
                    self.assertEqual(member.mode, expected_mode, f"wrong mode on {member.name}")
                tar.extractall(dest)

            # Mirror Gemini CLI's downloadFromGitHubRelease: move the single top folder up one level
            top_dirs = [entry for entry in dest.iterdir() if entry.is_dir()]
            self.assertEqual(len(top_dirs), 1)
            top = top_dirs[0]
            self.assertTrue((top / "gemini-extension.json").is_file())
            for item in list(top.iterdir()):
                item.rename(dest / item.name)
            top.rmdir()

            script = dest / "scripts" / "beehaus.sh"
            self.assertTrue(script.is_file())
            self.assertTrue(os.access(script, os.X_OK))
            self.assertTrue((dest / "beehaus" / "__init__.py").is_file())
            self.assertFalse((dest / "src").exists())

            env = self._minimal_env(base, sys.executable)
            ver = subprocess.run(
                [str(script), "--version"],
                cwd=str(base),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertEqual(ver.stdout.strip(), f"beehaus {__version__}")

            hello = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
            served = subprocess.run(
                [str(script), "serve"],
                input=hello,
                cwd=str(base),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(served.returncode, 0, served.stderr)
            reply = json.loads(served.stdout.splitlines()[0])
            self.assertEqual(reply["result"]["serverInfo"]["name"], "beehaus")
            self.assertEqual(reply["result"]["serverInfo"]["version"], __version__)


if __name__ == "__main__":
    unittest.main()
