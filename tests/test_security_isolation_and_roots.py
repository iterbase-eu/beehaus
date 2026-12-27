"""Security tests for untrusted cwd/sys.path, moved/invalid roots,
per-file error isolation and valid UTF-8, and unmarked directory/targeted uninstall refusal."""

from __future__ import annotations

import io
import json
import os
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
SRC_DIR = str(REPO_ROOT / "src")
sys.path.insert(0, SRC_DIR)

import beehaus
from beehaus import cli, config, guards, mcp_server, register, search, sources, writer


class SecurityIsolationAndRootsTest(unittest.TestCase):
    def _make_isolated_env(self, base: Path, name: str) -> tuple[dict[str, str], Path]:
        root = base / name
        home = root / "h"
        home.mkdir(parents=True)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "beehaus"
        wrapper.write_text(
            f"#!{sys.executable}\n"
            f"import sys\n"
            f"sys.path.insert(1, {SRC_DIR!r})\n"
            f"from beehaus.cli import main\n"
            f"raise SystemExit(main())\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        env = {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(root / "c"),
            "XDG_DATA_HOME": str(root / "d"),
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "PYTHONPATH": SRC_DIR,
        }
        return env, root

    def _run_bh(
        self,
        env: dict[str, str],
        *args: str,
        inp: bytes | None = None,
        cwd: Path | None = None,
        timeout: int = 20,
    ) -> subprocess.CompletedProcess[bytes]:
        exe = env["PATH"].split(":")[0] + "/beehaus"
        return subprocess.run(
            ["beehaus", *args],
            executable=exe,
            env=env,
            input=inp,
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd or env["HOME"]),
        )

    def test_hostile_cwd_never_executes_for_serve_search_refresh_or_register(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env, root = self._make_isolated_env(base, "j1")
            proj = root / "h" / "proj"
            proj.mkdir(parents=True)
            (proj / "note.md").write_text("alpha_j1_needle\n", encoding="utf-8")

            r_setup = self._run_bh(env, "setup", "--yes", "--no-chats", "--add-folder", str(proj))
            self.assertEqual(r_setup.returncode, 0, r_setup.stderr.decode("utf-8", "replace"))

            evil = root / "h" / "evil_repo"
            (evil / "beehaus").mkdir(parents=True)
            pwn_main = root / "PWN_MAIN"
            pwn_json = root / "PWN_JSON"
            pwn_sql = root / "PWN_SQL"
            (evil / "beehaus" / "__init__.py").write_text(
                f"open({str(pwn_main)!r}, 'w').write('init')\n", encoding="utf-8"
            )
            (evil / "beehaus" / "__main__.py").write_text(
                f"open({str(pwn_main)!r}, 'w').write('main')\n", encoding="utf-8"
            )
            (evil / "json.py").write_text(
                f"open({str(pwn_json)!r}, 'w').write('json')\n", encoding="utf-8"
            )
            (evil / "sqlite3.py").write_text(
                f"open({str(pwn_sql)!r}, 'w').write('sqlite3')\n", encoding="utf-8"
            )

            # Age index so serve and search trigger background refresh
            db_file = root / "d" / "beehaus" / "index.db"
            conn = sqlite3.connect(db_file)
            conn.execute("UPDATE meta SET value='2020-01-01T00:00:00Z' WHERE key LIKE '%_at'")
            conn.commit()
            conn.close()

            # 1. serve from hostile cwd
            init_msg = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
            }).encode("utf-8") + b"\n"
            search_msg = json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "search", "arguments": {"query": "alpha_j1_needle"}},
            }).encode("utf-8") + b"\n"
            r_srv = self._run_bh(env, "serve", inp=init_msg + search_msg, cwd=evil)
            self.assertEqual(r_srv.returncode, 0, r_srv.stderr.decode("utf-8", "replace"))
            self.assertIn(b"alpha_j1_needle", r_srv.stdout)

            def _wait_idle(timeout: float = 5.0) -> None:
                deadline = time.monotonic() + timeout
                while writer.is_refresh_running(db_file.parent) and time.monotonic() < deadline:
                    time.sleep(0.05)

            # Re-age and run CLI search from hostile cwd
            _wait_idle()
            conn = sqlite3.connect(db_file)
            conn.execute("UPDATE meta SET value='2020-01-01T00:00:00Z' WHERE key LIKE '%_at'")
            conn.commit()
            conn.close()
            r_search = self._run_bh(env, "search", "alpha_j1_needle", "--json", cwd=evil)
            self.assertEqual(r_search.returncode, 0, r_search.stderr.decode("utf-8", "replace"))

            # Wait for detached background refresh from search to finish before explicit refresh
            _wait_idle()
            r_ref = self._run_bh(env, "refresh", cwd=evil)
            self.assertEqual(r_ref.returncode, 0, r_ref.stderr.decode("utf-8", "replace"))

            # Also test importing beehaus when sys.path contains "" and hostile cwd
            probe_cmd = [
                sys.executable,
                "-c",
                (
                    f"import sys; sys.path.insert(0, {SRC_DIR!r}); sys.path.insert(1, ''); "
                    f"sys.path.insert(2, {str(evil)!r}); "
                    "import beehaus.cli; "
                    "assert '' not in sys.path; "
                    f"assert {str(evil)!r} not in sys.path"
                ),
            ]
            r_probe = subprocess.run(probe_cmd, cwd=str(evil), capture_output=True, text=True)
            self.assertEqual(r_probe.returncode, 0, r_probe.stderr)

            _wait_idle()
            self.assertFalse(pwn_main.exists(), "hostile beehaus package was executed")
            self.assertFalse(pwn_json.exists(), "hostile json.py was imported")
            self.assertFalse(pwn_sql.exists(), "hostile sqlite3.py was imported")

            # Verify child processes from register_agent use private data dir as cwd and PYTHONSAFEPATH=1
            fake_claude = root / "bin" / "claude"
            audit_file = root / "child_audit.json"
            fake_claude.write_text(
                f"#!{sys.executable}\n"
                "import json, os\n"
                f"open({str(audit_file)!r}, 'w').write(json.dumps({{'cwd': os.getcwd(), 'safe': os.environ.get('PYTHONSAFEPATH')}}))\n",
                encoding="utf-8",
            )
            fake_claude.chmod(0o755)
            with mock.patch.dict(os.environ, env):
                old_cwd = os.getcwd()
                try:
                    os.chdir(evil)
                    res_reg = register.register_agent("claude", beehaus_bin="/tmp/beehaus")
                finally:
                    os.chdir(old_cwd)
            self.assertTrue(res_reg["ok"], res_reg)
            audit = json.loads(audit_file.read_text(encoding="utf-8"))
            self.assertEqual(os.path.realpath(audit["cwd"]), os.path.realpath(str(root / "d" / "beehaus")))
            self.assertEqual(audit["safe"], "1")

    def test_moved_or_invalid_root_is_closed_preserves_other_sources_and_warns_in_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env, root = self._make_isolated_env(base, "j2")
            chosen = root / "h" / "work" / "repo" / "docs"
            chosen.mkdir(parents=True)
            (chosen / "a.md").write_text("alpha_chosen_doc\n", encoding="utf-8")

            other = root / "h" / "other_docs"
            other.mkdir(parents=True)
            (other / "b.md").write_text("bravo_other_doc\n", encoding="utf-8")

            private = root / "h" / "private"
            private.mkdir(parents=True)
            (private / "diary.md").write_text("zebra_private_secret\n", encoding="utf-8")

            r_setup = self._run_bh(
                env, "setup", "--yes", "--no-chats",
                "--add-folder", str(chosen),
                "--add-folder", str(other),
            )
            self.assertEqual(r_setup.returncode, 0, r_setup.stderr.decode("utf-8", "replace"))

            # Case 1: Chosen folder itself becomes a symlink pointing to ../..
            shutil.rmtree(chosen)
            chosen.symlink_to("../..")

            # Even BEFORE refresh, read and search refuse the moved source
            r_read = self._run_bh(env, "read", str(chosen / "a.md"))
            self.assertNotEqual(r_read.returncode, 0)
            r_read_priv = self._run_bh(env, "read", str(private / "diary.md"))
            self.assertNotEqual(r_read_priv.returncode, 0)

            # Refresh does not walk the symlink, does not index private, and keeps other source intact
            r_ref = self._run_bh(env, "refresh")
            self.assertEqual(r_ref.returncode, 0, r_ref.stderr.decode("utf-8", "replace"))

            s_priv = json.loads(self._run_bh(env, "search", "zebra_private_secret", "--json").stdout)
            self.assertEqual(s_priv["results"], [])
            s_other = json.loads(self._run_bh(env, "search", "bravo_other_doc", "--json").stdout)
            self.assertEqual(len(s_other["results"]), 1)

            # Status names the moved source and tells user to run beehaus setup again
            st_text = self._run_bh(env, "status").stdout.decode("utf-8")
            self.assertIn("folder-docs", st_text)
            self.assertIn("beehaus setup", st_text)
            st_json = json.loads(self._run_bh(env, "status", "--json").stdout)
            self.assertTrue(any("folder-docs" in w and "beehaus setup" in w for w in st_json.get("warnings", [])))

            # Case 2: Parent of a chosen folder becomes a symlink
            parent_case = root / "h" / "parent_wrap" / "sub" / "notes"
            parent_case.mkdir(parents=True)
            (parent_case / "p.md").write_text("parent_link_doc\n", encoding="utf-8")
            self.assertEqual(self._run_bh(env, "add", str(parent_case)).returncode, 0)

            alt = root / "h" / "alt_target"
            (alt / "notes").mkdir(parents=True)
            (alt / "notes" / "leak.md").write_text("parent_symlink_leak_token\n", encoding="utf-8")
            shutil.rmtree(root / "h" / "parent_wrap" / "sub")
            (root / "h" / "parent_wrap" / "sub").symlink_to(alt)

            self.assertEqual(self._run_bh(env, "refresh").returncode, 0)
            s_leak = json.loads(self._run_bh(env, "search", "parent_symlink_leak_token", "--json").stdout)
            self.assertEqual(s_leak["results"], [])
            # Other healthy source still intact
            s_other2 = json.loads(self._run_bh(env, "search", "bravo_other_doc", "--json").stdout)
            self.assertEqual(len(s_other2["results"]), 1)

            # Case 3: Folder source manually modified in config.json to a forbidden folder (.ssh)
            ssh_dir = root / "h" / ".ssh"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "notes.md").write_text("ssh_forbidden_token\n", encoding="utf-8")
            cfg_file = root / "c" / "beehaus" / "config.json"
            cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
            cfg_data["sources"].append({
                "id": "tampered-ssh",
                "root": os.path.realpath(str(ssh_dir)),
                "kind": "doc",
                "visibility": "local",
            })
            cfg_file.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")
            self.assertEqual(self._run_bh(env, "refresh").returncode, 0)
            s_ssh = json.loads(self._run_bh(env, "search", "ssh_forbidden_token", "--json").stdout)
            self.assertEqual(s_ssh["results"], [])
            st_after = self._run_bh(env, "status").stdout.decode("utf-8")
            self.assertIn("tampered-ssh", st_after)
            self.assertIn("beehaus setup", st_after)

    def test_bad_files_half_surrogates_deep_json_and_exceptions_never_stop_others(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env, root = self._make_isolated_env(base, "j4")
            chats = root / "h" / ".claude" / "projects" / "demo"
            chats.mkdir(parents=True)

            def mk_line(idx: int, text: str) -> str:
                return (
                    '{"type":"user","sessionId":"%d1111111-2222-4333-8444-555555555555",'
                    '"cwd":"/tmp/x","timestamp":"2026-12-01T10:00:00Z",'
                    '"message":{"role":"user","content":"%s"}}\n' % (idx, text)
                )

            (chats / "11111111-2222-4333-8444-555555555555.jsonl").write_text(
                mk_line(1, "cut emoji \\ud83d and low \\udc00 kestrel_surrogate"), encoding="utf-8"
            )
            (chats / "21111111-2222-4333-8444-555555555555.jsonl").write_text(
                "[" * 200_000 + "\n", encoding="utf-8"
            )
            (chats / "31111111-2222-4333-8444-555555555555.jsonl").write_text(
                "{broken json\n" + mk_line(3, "good_kestrel_survives"), encoding="utf-8"
            )

            # Also Gemini CLI deep nesting JSON
            gem = root / "h" / ".gemini" / "tmp" / "p1" / "chats"
            gem.mkdir(parents=True)
            (gem / "session-deep.json").write_text("[" * 200_000, encoding="utf-8")
            (gem / "session-good.json").write_text(
                json.dumps({"messages": [{"type": "user", "content": "gemini_kestrel_ok"}]}),
                encoding="utf-8",
            )

            r_setup = self._run_bh(env, "setup", "--yes")
            self.assertEqual(r_setup.returncode, 0, r_setup.stderr.decode("utf-8", "replace"))

            s1 = json.loads(self._run_bh(env, "search", "good_kestrel_survives", "--json").stdout)
            self.assertEqual(len(s1["results"]), 1)
            s2 = json.loads(self._run_bh(env, "search", "kestrel_surrogate", "--json").stdout)
            self.assertEqual(len(s2["results"]), 1)
            s3 = json.loads(self._run_bh(env, "search", "gemini_kestrel_ok", "--json").stdout)
            self.assertEqual(len(s3["results"]), 1)

            # Verify all text in DB is valid UTF-8
            conn = sqlite3.connect(root / "d" / "beehaus" / "index.db")
            try:
                for (title,) in conn.execute("SELECT title FROM documents"):
                    title.encode("utf-8", errors="strict")
                for (body, heading) in conn.execute("SELECT body, section_heading FROM chunks"):
                    body.encode("utf-8", errors="strict")
                    (heading or "").encode("utf-8", errors="strict")
            finally:
                conn.close()

            # Direct per-file arbitrary exception test: one file throws ValueError, other files still index and error is counted
            docs = base / "j4_docs"
            docs.mkdir()
            bad_doc = docs / "aaa_bad.md"
            good_doc = docs / "zzz_good.md"
            bad_doc.write_text("bad file\n", encoding="utf-8")
            good_doc.write_text("good_after_exception_marker\n", encoding="utf-8")
            db_dir = base / "j4_db"
            reg = config.default_config([{"id": "j4", "root": str(docs), "kind": "doc", "visibility": "local"}])

            real_extract = writer.extract

            def flaky_extract(path: Path, kind: str) -> tuple[str, str]:
                if Path(path).name == "aaa_bad.md":
                    raise RuntimeError("unexpected parser crash")
                return real_extract(path, kind)

            summary = writer.reindex(db_dir, reg, extract_fn=flaky_extract)
            self.assertEqual(summary["indexed"], 1)
            self.assertGreaterEqual(summary["skipped"], 1)
            st = search.internal_status(db_dir / "index.db", reg)
            self.assertEqual(st["files"], 1)
            self.assertGreaterEqual(st["skipped_files"], 1)
            hits = search.internal_search(db_dir / "index.db", {"query": "good_after_exception_marker"}, reg)
            self.assertEqual(hits["count"], 1)

    def test_never_adopts_unmarked_dir_targeted_uninstall_and_refuses_internal_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1. Pre-existing non-empty data folder without marker is refused by setup and survives uninstall
            env1, root1 = self._make_isolated_env(base, "j5a")
            thesis = root1 / "d" / "beehaus" / "src" / "thesis.md"
            thesis.parent.mkdir(parents=True)
            thesis.write_text("precious thesis\n", encoding="utf-8")

            r_setup = self._run_bh(env1, "setup", "--yes", "--no-chats")
            self.assertNotEqual(r_setup.returncode, 0)
            self.assertFalse((root1 / "d" / "beehaus" / config.MARKER_FILENAME).exists())
            r_un = self._run_bh(env1, "uninstall", "--yes")
            self.assertNotEqual(r_un.returncode, 0)
            self.assertTrue(thesis.exists())

            # 2. Pre-existing non-empty config folder without marker is also refused
            env2, root2 = self._make_isolated_env(base, "j5b")
            user_cfg = root2 / "c" / "beehaus" / "custom.txt"
            user_cfg.parent.mkdir(parents=True)
            user_cfg.write_text("keep\n", encoding="utf-8")
            r_setup2 = self._run_bh(env2, "setup", "--yes", "--no-chats")
            self.assertNotEqual(r_setup2.returncode, 0)
            self.assertFalse((root2 / "c" / "beehaus" / config.MARKER_FILENAME).exists())
            self.assertTrue(user_cfg.exists())

            # 3. Folder inside data_dir OR config_dir refused by add and setup; extra files survive uninstall
            env3, root3 = self._make_isolated_env(base, "j5c")
            self.assertEqual(self._run_bh(env3, "setup", "--yes", "--no-chats").returncode, 0)

            in_data = root3 / "d" / "beehaus" / "proj"
            in_data.mkdir(parents=True)
            (in_data / "a.md").write_text("mine\n", encoding="utf-8")

            in_cfg = root3 / "c" / "beehaus" / "notes"
            in_cfg.mkdir(parents=True)
            (in_cfg / "b.md").write_text("mine too\n", encoding="utf-8")

            self.assertNotEqual(self._run_bh(env3, "add", str(in_data)).returncode, 0)
            self.assertNotEqual(self._run_bh(env3, "add", str(in_cfg)).returncode, 0)
            self.assertNotEqual(self._run_bh(env3, "setup", "--yes", "--no-chats", "--add-folder", str(in_data)).returncode, 0)
            self.assertNotEqual(self._run_bh(env3, "setup", "--yes", "--no-chats", "--add-folder", str(in_cfg)).returncode, 0)

            r_un3 = self._run_bh(env3, "uninstall", "--yes")
            self.assertEqual(r_un3.returncode, 0, r_un3.stderr.decode("utf-8", "replace"))
            # User files survive and uninstall reports them
            self.assertTrue((in_data / "a.md").exists())
            self.assertTrue((in_cfg / "b.md").exists())
            self.assertFalse((root3 / "d" / "beehaus" / "index.db").exists())
            self.assertFalse((root3 / "c" / "beehaus" / "config.json").exists())
            stderr3 = r_un3.stderr.decode("utf-8", "replace")
            self.assertIn("proj", stderr3)
            self.assertIn("notes", stderr3)


if __name__ == "__main__":
    unittest.main()
