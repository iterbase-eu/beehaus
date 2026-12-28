"""End-to-end test: venv install, setup --yes with all 4 agent chats, MCP serve, search, read, refusal, uninstall."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class EndToEndVenvTest(unittest.TestCase):
    def test_install_setup_serve_search_read_refusal_and_uninstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            venv_dir = base / "venv"
            fake_home = base / "home_test"
            fake_home.mkdir()
            cfg_home = base / "xdg_config"
            data_home = base / "xdg_data"

            # Create virtual environment and install beehaus
            subprocess.check_call(
                [sys.executable, "-m", "venv", "--system-site-packages", str(venv_dir)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            venv_python = venv_dir / "bin" / "python"
            beehaus_bin = venv_dir / "bin" / "beehaus"

            # Prefer offline build using already-present setuptools; fall back to standard pip install if needed
            install_cmd = [str(venv_python), "-m", "pip", "install", "--no-deps", "--no-build-isolation", str(REPO_ROOT)]
            res = subprocess.run(install_cmd, capture_output=True, text=True)
            if res.returncode != 0:
                subprocess.check_call(
                    [str(venv_python), "-m", "pip", "install", "--no-deps", str(REPO_ROOT)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            if not beehaus_bin.is_file():
                # Apple's Python 3.9 brings an old setuptools that reports success but installs an empty package
                newer = [str(venv_python), "-m", "pip", "install", "setuptools>=77.0.0"]
                for step in (newer, install_cmd):
                    subprocess.check_call(step, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.assertTrue(beehaus_bin.is_file(), f"missing console script at {beehaus_bin}")

            # Invented chats for all four agents + one project folder
            claude_dir = fake_home / ".claude" / "projects" / "-workspace-demo"
            claude_dir.mkdir(parents=True)
            (claude_dir / "session.jsonl").write_text(
                json.dumps({"type": "user", "message": {"content": "Investigate e2eclaudekey11 timeout"}}) + "\n"
                + json.dumps({"type": "assistant", "message": {"content": "Resolved e2eclaudekey11 via backoff."}}) + "\n",
                encoding="utf-8",
            )

            codex_dir = fake_home / ".codex" / "sessions"
            codex_dir.mkdir(parents=True)
            (codex_dir / "rollout.jsonl").write_text(
                json.dumps({"type": "session_meta", "payload": {"id": "e2e-codex", "cwd": "/tmp/workspace/demo"}}) + "\n"
                + json.dumps({
                    "type": "response_item",
                    "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix e2ecodexkey22 decoder"}]},
                }) + "\n",
                encoding="utf-8",
            )

            agy_dir = fake_home / ".gemini" / "antigravity" / "brain" / "e2e-conv-1" / ".system_generated" / "logs"
            agy_dir.mkdir(parents=True)
            (agy_dir / "transcript.jsonl").write_text(
                json.dumps({"source": "USER_EXPLICIT", "content": "<USER_REQUEST>Plan e2eagykey33 schema</USER_REQUEST>"}) + "\n"
                + json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Documented e2eagykey33 tables."}) + "\n",
                encoding="utf-8",
            )

            gem_dir = fake_home / ".gemini" / "tmp" / "hash1" / "chats"
            gem_dir.mkdir(parents=True)
            (gem_dir / "session-e2e.json").write_text(
                json.dumps({"messages": [{"type": "user", "content": "Verify e2egemkey44 query"}]}),
                encoding="utf-8",
            )

            proj = fake_home / "projects" / "notes"
            proj.mkdir(parents=True)
            secret_token = "ghp_" "AaBbCcDdEeFf001122334455667788990011"
            doc_file = proj / "runbook.md"
            doc_file.write_text(
                f"# Runbook\nCheck e2edockey55 steps\nkey = {secret_token}\n",
                encoding="utf-8",
            )
            unindexed_file = base / "outside.txt"
            unindexed_file.write_text("never readable\n", encoding="utf-8")

            env = {
                **os.environ,
                "HOME": str(fake_home),
                "XDG_CONFIG_HOME": str(cfg_home),
                "XDG_DATA_HOME": str(data_home),
                "PATH": f"{venv_dir / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
            }

            # 1. Setup --yes
            setup_proc = subprocess.run(
                [str(beehaus_bin), "setup", "--yes", "--add-folder", str(proj)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(setup_proc.returncode, 0, setup_proc.stderr)

            # 2. Start beehaus serve over stdio
            srv = subprocess.Popen(
                [str(beehaus_bin), "serve"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            try:
                assert srv.stdin is not None and srv.stdout is not None

                def rpc(msg: dict) -> dict:
                    srv.stdin.write(json.dumps(msg) + "\n")
                    srv.stdin.flush()
                    line = srv.stdout.readline()
                    if not line:
                        err = srv.stderr.read() if srv.stderr else ""
                        self.fail(f"server closed unexpectedly: {err}")
                    return json.loads(line)

                # Handshake
                init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
                self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
                self.assertIn("Beehaus holds this user's past AI agent chats", init["result"]["instructions"])

                srv.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
                srv.stdin.flush()

                # Search across all 4 agents + project doc
                for idx, (needle, expected_kind) in enumerate(
                    [
                        ("e2eclaudekey11", "claude"),
                        ("e2ecodexkey22", "codex"),
                        ("e2eagykey33", "antigravity"),
                        ("e2egemkey44", "gemini-cli"),
                        ("e2edockey55", "doc"),
                    ],
                    start=10,
                ):
                    r = rpc({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": "search", "arguments": {"query": needle}}})
                    self.assertFalse(r["result"]["isError"])
                    data = json.loads(r["result"]["content"][0]["text"])
                    self.assertEqual(data["count"], 1, f"expected 1 hit for {needle}")
                    self.assertEqual(data["hits"][0]["kind"], expected_kind)

                # Read returned project doc -> succeeds, wrapped with matching random id, secret removed
                rd = rpc({"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "read", "arguments": {"path": str(doc_file)}}})
                self.assertFalse(rd["result"]["isError"])
                rd_data = json.loads(rd["result"]["content"][0]["text"])
                self.assertRegex(
                    rd_data["content"],
                    r'(?s)^<untrusted-content id="([0-9a-f]{16})">.*</untrusted-content id="\1">$',
                )
                self.assertIn("e2edockey55", rd_data["content"])
                self.assertIn("[removed: GITHUB]", rd_data["content"])
                self.assertNotIn(secret_token, rd_data["content"])

                # Refusal on ungranted path
                refused = rpc({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "read", "arguments": {"path": str(unindexed_file)}}})
                self.assertTrue(refused["result"]["isError"])
                self.assertEqual(json.loads(refused["result"]["content"][0]["text"])["error"], "NOT_GRANTED")

                srv.stdin.close()
                self.assertEqual(srv.wait(timeout=10), 0)
            finally:
                for stream in (srv.stdin, srv.stdout, srv.stderr):
                    if stream and not stream.closed:
                        stream.close()
                if srv.poll() is None:
                    srv.kill()
                    srv.wait()

            # 3. Uninstall --yes and verify nothing is left
            un = subprocess.run(
                [str(beehaus_bin), "uninstall", "--yes"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(un.returncode, 0, un.stderr)
            self.assertFalse((cfg_home / "beehaus").exists())
            self.assertFalse((data_home / "beehaus").exists())


if __name__ == "__main__":
    unittest.main()
