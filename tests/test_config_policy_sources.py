"""Tests for config, XDG isolation, permissions, folder validation, policy, and source discovery."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import config, policy, sources


class ConfigPolicySourcesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.fake_home = self.base / "userhome"
        self.fake_home.mkdir()
        self.cfg_root = self.base / "xdg_config"
        self.data_root = self.base / "xdg_data"
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.fake_home),
                "XDG_CONFIG_HOME": str(self.cfg_root),
                "XDG_DATA_HOME": str(self.data_root),
            },
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_config_save_load_permissions_and_marker(self):
        cfg = config.default_config()
        saved = config.save_config(cfg)
        self.assertEqual(saved, self.cfg_root / "beehaus" / "config.json")
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(saved.parent.stat().st_mode), 0o700)
        self.assertTrue(config.has_valid_marker(saved.parent))

        loaded = config.load_config()
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded["schema_version"], 1)
        self.assertEqual(loaded["sources"], [])

    def test_validate_project_folder_refuses_root_home_and_data_parents(self):
        with self.assertRaises(ValueError):
            config.validate_project_folder("/")
        with self.assertRaises(ValueError):
            config.validate_project_folder(self.fake_home)
        # Contains data_dir (self.base contains xdg_data/beehaus)
        with self.assertRaises(ValueError):
            config.validate_project_folder(self.base)
        self.data_root.mkdir(parents=True)
        with self.assertRaises(ValueError):
            config.validate_project_folder(self.data_root)

        proj = self.fake_home / "projects" / "alpha"
        proj.mkdir(parents=True)
        resolved = config.validate_project_folder(proj)
        self.assertEqual(resolved, proj.resolve())

    def test_require_fts5_exits_2_when_missing(self):
        import io
        buf = io.StringIO()
        with mock.patch.object(config, "has_fts5", return_value=False), mock.patch("sys.stderr", buf):
            with self.assertRaises(SystemExit) as ctx:
                config.require_fts5()
            self.assertEqual(ctx.exception.code, 2)
        self.assertIn("FTS5", buf.getvalue())

    def test_discover_all_four_agent_chat_sources(self):
        # 1. Claude Code
        claude_dir = self.fake_home / ".claude" / "projects" / "-workspace-alpha"
        claude_dir.mkdir(parents=True)
        (claude_dir / "chat1.jsonl").write_text('{"type":"user","message":{"content":"hi"}}\n', encoding="utf-8")

        # 2. Codex (sessions + archived_sessions)
        codex_sess = self.fake_home / ".codex" / "sessions" / "2026"
        codex_arch = self.fake_home / ".codex" / "archived_sessions"
        codex_sess.mkdir(parents=True)
        codex_arch.mkdir(parents=True)
        (codex_sess / "r1.jsonl").write_text("{}\n", encoding="utf-8")
        (codex_arch / "r2.jsonl").write_text("{}\n", encoding="utf-8")

        # 3. Antigravity
        agy_logs = (
            self.fake_home
            / ".gemini"
            / "antigravity"
            / "brain"
            / "11111111-2222-4333-8444-555555555555"
            / ".system_generated"
            / "logs"
        )
        agy_logs.mkdir(parents=True)
        (agy_logs / "transcript.jsonl").write_text("{}\n", encoding="utf-8")
        (agy_logs / "transcript_full.jsonl").write_text("{}\n", encoding="utf-8")

        # 4. Gemini CLI
        gem_chats = self.fake_home / ".gemini" / "tmp" / "proj1" / "chats"
        gem_chats.mkdir(parents=True)
        (gem_chats / "session-2026-05-01.json").write_text('{"messages":[]}', encoding="utf-8")
        (self.fake_home / ".gemini" / "tmp" / "proj1" / "state.json").write_text("{}", encoding="utf-8")

        found = {item["kind"]: item for item in sources.discover_chat_sources(self.fake_home)}
        self.assertEqual(found["claude"]["file_count"], 1)
        self.assertEqual(found["codex"]["file_count"], 2)
        self.assertEqual(found["antigravity"]["file_count"], 1)
        self.assertEqual(found["gemini-cli"]["file_count"], 1)

    def test_policy_rejects_secrets_backups_worktrees_and_forgotten(self):
        docs = self.fake_home / "docs"
        docs.mkdir()
        reg = config.default_config([sources.make_folder_source(docs)])

        self.assertTrue(policy.policy(docs / "guide.md", reg)["ok"])
        self.assertFalse(policy.policy(docs / ".env", reg)["ok"])
        self.assertFalse(policy.policy(docs / "project-secrets.md", reg)["ok"])
        self.assertFalse(policy.policy(docs / "id_ed25519", reg)["ok"])
        self.assertFalse(policy.policy(docs / ".ssh" / "config.md", reg)["ok"])
        self.assertFalse(policy.policy(docs / ".codex-worktrees" / "a" / "x.md", reg)["ok"])
        self.assertFalse(policy.policy(docs / "sub.bak" / "x.md", reg)["ok"])
        self.assertFalse(policy.policy(docs / ".tmp-run" / "x.md", reg)["ok"])
        self.assertFalse(policy.policy(docs / "app" / "data" / "dump.json", reg)["ok"])
        self.assertTrue(policy.policy(docs / "docs" / "data" / "schema.json", reg)["ok"])

        # Cache respects in-place mutation
        f = docs / "mutable.md"
        f.write_text("hello\n", encoding="utf-8")
        self.assertTrue(policy.policy(f, reg)["ok"])
        reg["deny_segments"].append("mutable.md")
        self.assertFalse(policy.policy(f, reg)["ok"])
        reg["deny_segments"].pop()
        self.assertTrue(policy.policy(f, reg)["ok"])

        # Forgotten tombstone blocks file and directory subtrees
        db_dir = self.data_root / "beehaus"
        policy.forget_path(db_dir, f)
        reg_f = policy.with_forgotten(reg, db_dir)
        verdict = policy.policy(f, reg_f)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["reason"], "operator-forgotten")
        policy.unforget_path(db_dir, f)
        reg_u = policy.with_forgotten(reg, db_dir)
        self.assertTrue(policy.policy(f, reg_u)["ok"])

    def test_antigravity_canonical_policy_only_allows_transcript_jsonl(self):
        brain = self.fake_home / ".gemini" / "antigravity" / "brain"
        specs = {s["source"]["kind"]: s["source"] for s in sources.chat_source_specs(self.fake_home)}
        reg = config.default_config([specs["antigravity"]])
        uid = "11111111-2222-4333-8444-555555555555"
        ok = policy.policy(brain / uid / ".system_generated" / "logs" / "transcript.jsonl", reg)
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["kind"], "antigravity")
        self.assertTrue(
            policy.policy(brain / "conv-1" / ".system_generated" / "logs" / "transcript.jsonl", reg)["ok"]
        )
        self.assertFalse(
            policy.policy(brain / uid / ".system_generated" / "logs" / "transcript_full.jsonl", reg)["ok"]
        )
        self.assertFalse(
            policy.policy(brain / uid / ".system_generated" / "steps" / "1" / "output.txt", reg)["ok"]
        )
        self.assertFalse(policy.policy(brain / uid / "walkthrough.md", reg)["ok"])


if __name__ == "__main__":
    unittest.main()
