"""Tests for symlinked roots and TMPDIR, odd files and skipped counts, and private folders."""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import cli, config, guards, policy, search, sources, writer


class SymlinksOddFilesPrivateFoldersTest(unittest.TestCase):
    def test_symlinked_home_agent_dirs_and_project_root_index_but_inner_links_never_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_home = base / "real_home"
            real_home.mkdir()
            link_home = base / "link_home"
            link_home.symlink_to(real_home)

            # Symlinked .claude, .codex, .gemini pointing to separate real storage
            real_agents = base / "real_agents"
            (real_agents / "claude_store" / "projects" / "-work-demo").mkdir(parents=True)
            (real_agents / "claude_store" / "projects" / "-work-demo" / "c.jsonl").write_text(
                json.dumps({"type": "user", "message": {"content": "symclaude11 message"}}) + "\n",
                encoding="utf-8",
            )
            (real_home / ".claude").symlink_to(real_agents / "claude_store")

            (real_agents / "codex_store" / "sessions").mkdir(parents=True)
            (real_agents / "codex_store" / "sessions" / "s.jsonl").write_text(
                json.dumps({"type": "session_meta", "payload": {"id": "sc1", "cwd": "/tmp/demo"}}) + "\n"
                + json.dumps({
                    "type": "response_item",
                    "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "symcodex22 message"}]},
                }) + "\n",
                encoding="utf-8",
            )
            (real_home / ".codex").symlink_to(real_agents / "codex_store")

            agy_logs = real_agents / "gemini_store" / "antigravity" / "brain" / "conv-sym" / ".system_generated" / "logs"
            agy_logs.mkdir(parents=True)
            (agy_logs / "transcript.jsonl").write_text(
                json.dumps({"source": "USER_EXPLICIT", "content": "<USER_REQUEST>symagy33 task</USER_REQUEST>"}) + "\n",
                encoding="utf-8",
            )
            gem_chats = real_agents / "gemini_store" / "tmp" / "proj" / "chats"
            gem_chats.mkdir(parents=True)
            (gem_chats / "session-1.json").write_text(
                json.dumps({"messages": [{"type": "user", "content": "symgem44 question"}]}),
                encoding="utf-8",
            )
            (real_home / ".gemini").symlink_to(real_agents / "gemini_store")

            # Symlinked project folder with an inner symlink that MUST NOT be followed
            real_proj = base / "real_proj"
            real_proj.mkdir()
            (real_proj / "real.md").write_text("symproj55 visible note\n", encoding="utf-8")
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.md").write_text("symoutside66 must never index\n", encoding="utf-8")
            (real_proj / "inner_file_link.md").symlink_to(outside / "secret.md")
            (real_proj / "inner_dir_link").symlink_to(outside)

            link_proj = base / "link_proj"
            link_proj.symlink_to(real_proj)

            cfg_home = base / "cfg"
            data_home = base / "data"
            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(link_home),
                    "XDG_CONFIG_HOME": str(cfg_home),
                    "XDG_DATA_HOME": str(data_home),
                },
            ):
                with mock.patch("sys.stdout", io.StringIO()):
                    rc = cli.main(["setup", "--yes", "--add-folder", str(link_proj)])
                self.assertEqual(rc, 0)

                saved_cfg = config.load_config()
                assert saved_cfg is not None
                for src in saved_cfg["sources"]:
                    self.assertEqual(src["root"], os.path.realpath(src["root"]))

                db_file = config.data_dir() / "index.db"
                for needle in ("symclaude11", "symcodex22", "symagy33", "symgem44", "symproj55"):
                    res = search.internal_search(db_file, {"query": needle}, saved_cfg)
                    self.assertEqual(res["count"], 1, f"missing hit for {needle}")

                # Inner symlink was never indexed
                leaked = search.internal_search(db_file, {"query": "symoutside66"}, saved_cfg)
                self.assertEqual(leaked["count"], 0)

                # Guarded read accepts symlinked root path but rejects inner symlink
                session = guards.ReadSession()
                r_proj = search.internal_search(db_file, {"query": "symproj55"}, saved_cfg)
                session.grant_from_results(r_proj["results"], generation_id=r_proj["generation_id"], policy_version=1)
                rd = guards.read_guarded(str(link_proj / "real.md"), session=session, registry=saved_cfg, db_dir=config.data_dir())
                self.assertIn("symproj55", rd["content"])

                with self.assertRaises(guards.GuardError) as ctx:
                    guards.read_guarded(
                        str(link_proj / "inner_file_link.md"),
                        session=session,
                        registry=saved_cfg,
                        db_dir=config.data_dir(),
                        require_session=False,
                    )
                self.assertEqual(ctx.exception.code, "SYMLINK_REJECTED")

    def test_linked_tmpdir_runner_and_targeted_checks(self):
        runner = REPO_ROOT / "tests" / "run_linked.sh"
        self.assertTrue(runner.is_file(), "tests/run_linked.sh must exist")
        self.assertTrue(os.access(runner, os.X_OK), "tests/run_linked.sh must be executable")
        script_text = runner.read_text(encoding="utf-8")
        self.assertIn("unittest discover -s tests", script_text)
        self.assertIn("TMPDIR=", script_text)

        if os.environ.get("BEEHAUS_IN_SYMTMP_TEST") == "1":
            return
        with tempfile.TemporaryDirectory(prefix="bh-SymTmp-Outer-") as outer:
            real_tmp = Path(outer) / "Real_Tmp"
            real_tmp.mkdir()
            link_tmp = Path(outer) / "Link_Tmp"
            link_tmp.symlink_to(real_tmp)
            env = dict(os.environ, TMPDIR=str(link_tmp), BEEHAUS_IN_SYMTMP_TEST="1")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "unittest",
                    "tests.test_symlinks_odd_private.SymlinksOddFilesPrivateFoldersTest."
                    "test_symlinked_home_agent_dirs_and_project_root_index_but_inner_links_never_followed",
                    "tests.test_security_filenames_forget_and_locks.SecurityFilenamesForgetAndLocksTest."
                    "test_identity_comparison_case_insensitive_and_forget_on_disk_casing",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)

    def test_odd_files_are_skipped_counted_and_reported_by_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proj = base / "proj"
            proj.mkdir()
            cfg_home = base / "cfg"
            data_home = base / "data"

            (proj / "good.md").write_text("goododdfile99 survives intact\n", encoding="utf-8")
            # 1. Invalid UTF-8 filename (macOS refuses non-UTF-8 names; skip only this file if refused)
            bad_name_created = False
            bad_name = os.fsencode(str(proj)) + b"/bad\xffname.md"
            try:
                with open(bad_name, "w", encoding="utf-8") as handle:
                    handle.write("badname content\n")
                bad_name_created = True
            except OSError:
                bad_name_created = False
            # 2. Unreadable file
            unreadable = proj / "unreadable.md"
            unreadable.write_text("cannot read\n", encoding="utf-8")
            unreadable.chmod(0o000)
            # 3. Named pipe (FIFO)
            os.mkfifo(proj / "fifo.md")
            # 4. Unix domain socket
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock_path = str(proj / "sock.md")
            try:
                sock.bind(sock_path)
            except OSError:
                sock.close()
                sock = None
            # 5. Symlink loop inside root
            (proj / "loop").symlink_to(proj)

            try:
                with mock.patch.dict(
                    os.environ,
                    {
                        "HOME": str(base),
                        "XDG_CONFIG_HOME": str(cfg_home),
                        "XDG_DATA_HOME": str(data_home),
                    },
                ):
                    with mock.patch("sys.stdout", io.StringIO()):
                        rc = cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(proj)])
                    self.assertEqual(rc, 0)

                    # Refresh also completes without failing
                    ref_out = io.StringIO()
                    with mock.patch("sys.stdout", ref_out):
                        rc2 = cli.main(["refresh"])
                    self.assertEqual(rc2, 0)
                    ref_data = json.loads(ref_out.getvalue())
                    expected_min_skipped = 2 + int(bad_name_created) + int(sock is not None)
                    self.assertGreaterEqual(ref_data["skipped"], expected_min_skipped)

                    # Status JSON and human output report skipped_files
                    st_json = io.StringIO()
                    with mock.patch("sys.stdout", st_json):
                        self.assertEqual(cli.main(["status", "--json"]), 0)
                    st_data = json.loads(st_json.getvalue())
                    self.assertEqual(st_data["files"], 1)
                    self.assertGreaterEqual(st_data["skipped_files"], expected_min_skipped)

                    st_text = io.StringIO()
                    with mock.patch("sys.stdout", st_text):
                        self.assertEqual(cli.main(["status"]), 0)
                    self.assertIn(f"Skipped: {st_data['skipped_files']}", st_text.getvalue())
            finally:
                unreadable.chmod(0o644)
                if sock is not None:
                    sock.close()

    def test_private_folders_and_subfolders_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_home = base / "home_u"
            fake_home.mkdir()
            cfg_home = base / "cfg"
            data_home = base / "data"

            private_names = [".ssh", ".gnupg", ".aws", ".kube", ".docker", ".password-store"]
            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(fake_home),
                    "XDG_CONFIG_HOME": str(cfg_home),
                    "XDG_DATA_HOME": str(data_home),
                },
            ):
                for name in private_names:
                    folder = fake_home / name
                    sub = folder / "nested" / "sub"
                    sub.mkdir(parents=True)
                    (folder / "notes.md").write_text("private content\n", encoding="utf-8")

                    with self.assertRaises(ValueError) as ctx1:
                        config.validate_project_folder(folder, home=fake_home, beehaus_data_dir=data_home / "beehaus")
                    self.assertIn(name, str(ctx1.exception))

                    with self.assertRaises(ValueError) as ctx2:
                        config.validate_project_folder(sub, home=fake_home, beehaus_data_dir=data_home / "beehaus")
                    self.assertIn(name, str(ctx2.exception))

                    err_buf = io.StringIO()
                    with mock.patch("sys.stderr", err_buf):
                        rc = cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(folder)])
                    self.assertEqual(rc, 2)
                    self.assertIn(name, err_buf.getvalue())

                # Symlink pointing into a private folder is also refused
                link_priv = fake_home / "innocent_link"
                link_priv.symlink_to(fake_home / ".ssh")
                with self.assertRaises(ValueError):
                    config.validate_project_folder(link_priv, home=fake_home, beehaus_data_dir=data_home / "beehaus")

                # Policy also refuses files inside private folders nested under an allowed project
                proj = fake_home / "work"
                proj.mkdir()
                reg = config.default_config([sources.make_folder_source(proj)])
                for name in private_names:
                    self.assertFalse(policy.policy(proj / name / "file.md", reg)["ok"])


if __name__ == "__main__":
    unittest.main()
