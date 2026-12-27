"""Tests for transcript extraction, chunking, and incremental SQLite FTS5 indexing."""

from __future__ import annotations

from contextlib import closing
import fcntl
import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import config, extract, policy, search, sources, writer


class ExtractAndWriterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.root = self.dir / "docs"
        self.root.mkdir()
        self.db_dir = self.dir / "db"
        self.db = self.db_dir / "index.db"
        self.doc = self.root / "a.md"
        self.doc.write_text("old needle\n", encoding="utf-8")
        self.reg = config.default_config([{"id": "fixture", "root": str(self.root), "kind": "doc", "visibility": "local"}])

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self, sql):
        with closing(writer.connect(self.db)) as db:
            return db.execute(sql).fetchall()

    def meta(self):
        return dict(self.rows("SELECT key, value FROM meta"))

    def test_untrusted_echo_stripping_across_all_four_agents(self):
        zws = "\u200b"
        tx_dir = self.dir / "tx"
        tx_dir.mkdir()

        claude_file = tx_dir / "c.jsonl"
        claude_file.write_text(
            "\n".join([
                json.dumps({"type": "user", "message": {"content": f"real user <untrusted-content>echo1</untrusted-content{zws}> tail"}}),
                json.dumps({"type": "assistant", "message": {"content": "<untrusted-content>echo2</untrusted-content> real reply"}}),
            ]) + "\n",
            encoding="utf-8",
        )
        _, c_text = extract.extract(claude_file, "claude")
        self.assertIn("real user", c_text)
        self.assertIn("real reply", c_text)
        self.assertNotIn("echo1", c_text)
        self.assertNotIn("echo2", c_text)

        codex_file = tx_dir / "x.jsonl"
        codex_file.write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "s1", "cwd": "/tmp/workspace/app"}}),
                json.dumps({
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": "user",
                        "content": [{"type": "input_text", "text": f"debug port <untrusted-content>echo3</untrusted-content{zws}>"}],
                    },
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        _, x_text = extract.extract(codex_file, "codex")
        self.assertIn("debug port", x_text)
        self.assertNotIn("echo3", x_text)

        agy_file = tx_dir / "a.jsonl"
        agy_file.write_text(
            "\n".join([
                json.dumps({"source": "USER_EXPLICIT", "content": f"<USER_REQUEST>investigate sync</USER_REQUEST><untrusted-content>echo4</untrusted-content{zws}>"}),
                json.dumps({"source": "MODEL", "content": "model reply <untrusted-content>echo5</untrusted-content>"}),
            ]) + "\n",
            encoding="utf-8",
        )
        _, a_text = extract.extract(agy_file, "antigravity")
        self.assertIn("investigate sync", a_text)
        self.assertIn("model reply", a_text)
        self.assertNotIn("echo4", a_text)
        self.assertNotIn("echo5", a_text)

        gem_file = tx_dir / "session-1.json"
        gem_file.write_text(
            json.dumps({
                "messages": [
                    {"type": "user", "content": f"check gemini <untrusted-content>echo6</untrusted-content{zws}>"},
                    {"type": "gemini", "content": [{"text": "gemini answer <untrusted-content>echo7</untrusted-content>"}]},
                ]
            }),
            encoding="utf-8",
        )
        _, g_text = extract.extract(gem_file, "gemini-cli")
        self.assertIn("check gemini", g_text)
        self.assertIn("gemini answer", g_text)
        self.assertNotIn("echo6", g_text)
        self.assertNotIn("echo7", g_text)

    def test_claude_codex_antigravity_gemini_human_titles_and_filters(self):
        proj = self.dir / "projects" / "-Users-alice-myproj"
        proj.mkdir(parents=True)
        with_summary = proj / "u1.jsonl"
        with_summary.write_text(
            "\n".join([
                json.dumps({"type": "user", "message": {"content": "first prompt"}}),
                json.dumps({"type": "summary", "summary": "Fix   token\nrefresh loop"}),
                json.dumps({"type": "tool", "message": {"content": "omit tool payload"}}),
            ]) + "\n",
            encoding="utf-8",
        )
        t1, body1 = extract.extract(with_summary, "claude")
        self.assertEqual(t1, "Fix token refresh loop [myproj]")
        self.assertNotIn("omit tool payload", body1)

        with_boiler = proj / "u2.jsonl"
        with_boiler.write_text(
            "\n".join([
                json.dumps({"type": "user", "message": {"content": "<command-message>/status</command-message>"}}),
                json.dumps({"type": "user", "message": {"content": "<ide_selection>x</ide_selection>\nInvestigate cache bug"}}),
            ]) + "\n",
            encoding="utf-8",
        )
        t2, _ = extract.extract(with_boiler, "claude")
        self.assertEqual(t2, "Investigate cache bug [myproj]")

        # Codex: keeps realtime input, drops harness wrappers, guardian, and imports
        codex_root = self.dir / "codex_home"
        sessions = codex_root / "sessions"
        sessions.mkdir(parents=True)
        (codex_root / "external_agent_session_imports.json").write_text(
            json.dumps({"records": [{"imported_thread_id": "imported-1"}]}),
            encoding="utf-8",
        )

        def turn(role, text):
            kind = "output_text" if role == "assistant" else "input_text"
            return json.dumps({
                "type": "response_item",
                "payload": {"type": "message", "role": role, "content": [{"type": kind, "text": text}]},
            })

        work = sessions / "r1.jsonl"
        work.write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "real-1", "cwd": "/tmp/work/audio"}}),
                turn("user", "<environment_context>omit env</environment_context>"),
                turn("user", "<realtime_delegation><input>Refactor audio pipeline</input><transcript_delta>omit delta</transcript_delta></realtime_delegation>"),
                turn("developer", "omit dev"),
                turn("assistant", "Done refactoring."),
            ]) + "\n",
            encoding="utf-8",
        )
        ct, cb = extract.extract(work, "codex")
        self.assertEqual(ct, "Refactor audio pipeline [audio]")
        self.assertIn("Done refactoring.", cb)
        self.assertNotIn("omit env", cb)
        self.assertNotIn("omit delta", cb)
        self.assertNotIn("omit dev", cb)

        guardian = sessions / "g.jsonl"
        guardian.write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "g1", "thread_source": "guardian_review"}}),
                turn("user", "guardian omit"),
            ]) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(extract.extract(guardian, "codex")[1], "")

        imported = sessions / "i.jsonl"
        imported.write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "imported-1"}}),
                turn("user", "imported omit"),
            ]) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(extract.extract(imported, "codex")[1], "")

        # Antigravity: strips noise, skips MODEL:GENERIC, cleans subagent/mailbox titles
        agy = self.dir / "transcript.jsonl"
        agy.write_text(
            "\n".join([
                json.dumps({
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": "<USER_REQUEST>Upgrade search ranking</USER_REQUEST><ADDITIONAL_METADATA>noise99</ADDITIONAL_METADATA>",
                }),
                json.dumps({"source": "MODEL", "type": "GENERIC", "content": "NOISY_TOOL_OUT"}),
                json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Finished ranking update."}),
            ]) + "\n",
            encoding="utf-8",
        )
        at, ab = extract.extract(agy, "antigravity")
        self.assertEqual(at, "Upgrade search ranking")
        self.assertIn("Finished ranking update.", ab)
        self.assertNotIn("noise99", ab)
        self.assertNotIn("NOISY_TOOL_OUT", ab)

    def test_chunk_text_fences_headings_and_overlap(self):
        md = "\n".join([
            "# Architecture",
            "Intro paragraph.",
            "```python",
            "# Fake heading inside backtick fence",
            "```",
            "~~~bash",
            "# Fake heading inside tilde fence",
            "~~~",
            "## Storage",
            "### SQLite FTS5",
            "Details here.",
        ]) + "\n"
        chunks = writer.chunk_text(md, max_chars=3500)
        self.assertEqual(len(chunks), 1)
        _, start_line, end_line, heading = chunks[0]
        self.assertEqual((start_line, end_line), (1, 11))
        self.assertEqual(heading, "# Architecture > ## Storage > ### SQLite FTS5")

        # Overlap across 3500 boundary
        lines = [f"filler line {i:03d} " + ("x" * 24) for i in range(1, 121)]
        lines[84] = "line 085 holds anchoralpha right before cut"
        lines[86] = "line 087 holds anchorbravo right after cut"
        big = self.root / "big.md"
        big.write_text("\n".join(lines) + "\n", encoding="utf-8")
        writer.reindex(self.db_dir, self.reg)
        res = search.internal_search(self.db, {"query": "anchoralpha anchorbravo"}, self.reg)
        self.assertEqual((res["rung"], res["relaxed"], len(res["results"])), (0, False, 1))
        self.assertLessEqual(res["results"][0]["start_line"], 85)
        self.assertGreaterEqual(res["results"][0]["end_line"], 87)

    def test_incremental_add_change_remove_noop_lock_and_permissions(self):
        first = writer.reindex(self.db_dir, self.reg)
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.db_dir.stat().st_mode), 0o700)
        self.assertTrue(config.has_valid_marker(self.db_dir))

        inode = self.db.stat().st_ino
        gen = first["generation_id"]
        no_op = writer.reindex(self.db_dir, self.reg)
        self.assertEqual((no_op["replacements"], no_op["unchanged"], no_op["generation_id"]), (0, 1, gen))

        self.doc.write_text("new needle fact\n", encoding="utf-8")
        changed = writer.reindex(self.db_dir, self.reg)
        self.assertEqual((changed["changed"], changed["replacements"]), (1, 1))
        self.assertEqual(self.db.stat().st_ino, inode)
        self.assertEqual(search.internal_search(self.db, {"query": "old"}, self.reg)["results"], [])

        second = self.root / "b.md"
        second.write_text("second needle\n", encoding="utf-8")
        self.assertEqual(writer.reindex(self.db_dir, self.reg)["added"], 1)

        self.doc.unlink()
        removed = writer.reindex(self.db_dir, self.reg)
        self.assertEqual(removed["removed"], 1)
        self.assertEqual(self.rows("SELECT count(*) FROM chunks_fts"), self.rows("SELECT count(*) FROM chunks"))

        # Exclusive writer lock
        with (self.db_dir / "writer.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(writer.WriterBusyError):
                writer.reindex(self.db_dir, self.reg)

        # Policy version change rotates generation_id
        self.reg["policy_version"] = 2
        rotated = writer.reindex(self.db_dir, self.reg)
        self.assertNotEqual(rotated["generation_id"], gen)

    def test_missing_root_and_errors_preserve_prior_rows_and_wal_concurrent_search(self):
        writer.reindex(self.db_dir, self.reg)
        before = self.rows("SELECT * FROM documents")
        self.root.rename(self.dir / "temporarily-away")
        res = writer.reindex(self.db_dir, self.reg)
        self.assertFalse(res["complete"])
        self.assertEqual(res["removed"], 0)
        self.assertEqual(self.rows("SELECT * FROM documents"), before)
        (self.dir / "temporarily-away").rename(self.root)

        # Unexpected non-file exception rolls back transaction
        self.doc.write_text("changed fact\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "boom"):
            writer.reindex(self.db_dir, self.reg, walk_fn=mock.Mock(side_effect=RuntimeError("boom")))
        self.assertEqual(self.rows("SELECT * FROM documents"), before)
        self.assertEqual(self.meta()["last_run_status"], "failed")

        # Diacritics folding + external-content FTS5
        (self.root / "pt.md").write_text("A irmã falámos ontem sobre São João.\n", encoding="utf-8")
        writer.reindex(self.db_dir, self.reg)
        tables = {r[0] for r in self.rows("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn("chunks_fts_content", tables)
        pt_res = search.internal_search(self.db, {"query": "irma falamos sao joao"}, self.reg)
        self.assertEqual((pt_res["rung"], len(pt_res["results"])), (0, 1))


if __name__ == "__main__":
    unittest.main()
