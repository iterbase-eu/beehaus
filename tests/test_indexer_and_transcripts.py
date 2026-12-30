"""Indexer, incremental writer, chunking, metadata bridge, ranking, and transcript tests."""

from __future__ import annotations

from contextlib import closing
import errno
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import config, extract, guards, policy, search, sources, writer


class IndexerAndTranscriptsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name).resolve()
        self.root = self.dir / "docs"
        self.root.mkdir()
        self.db_dir = self.dir / "db"
        self.db = self.db_dir / "index.db"
        self.reg = config.default_config([{"id": "docs", "root": str(self.root), "kind": "doc", "visibility": "local"}])

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self, sql: str):
        with closing(writer.connect(self.db)) as db:
            return db.execute(sql).fetchall()

    def meta(self):
        return dict(self.rows("SELECT key, value FROM meta"))

    def status_map(self):
        return dict(self.rows("SELECT source_id, status FROM source_status"))

    def test_scratch_and_generated_directories_pruned_by_walk(self):
        note = self.root / "service" / "audit" / "review.md"
        note.parent.mkdir(parents=True)
        note.write_text("canonical note\n", encoding="utf-8")
        gen = self.root / "service" / "scratch" / "review.md"
        gen.parent.mkdir(parents=True)
        gen.write_text("generated clone\n", encoding="utf-8")
        paths, _ = sources.walk_source(self.reg["sources"][0], self.reg)
        self.assertEqual(paths, [note])

    def test_antigravity_original_exception_is_exact_and_rejects_scratch(self):
        workspace = self.dir / "workspace"
        brain = workspace / "brain"
        uid = "12345678-1234-1234-1234-123456789012"
        original = brain / uid / ".system_generated" / "logs" / "transcript.jsonl"
        original.parent.mkdir(parents=True)
        original.write_text(json.dumps({"source": "USER_EXPLICIT", "content": "original fact"}) + "\n", encoding="utf-8")
        other = original.with_name("history.jsonl")
        other.write_text(original.read_text(encoding="utf-8"), encoding="utf-8")
        scratch = brain / uid / "scratch" / "config.yaml"
        scratch.parent.mkdir()
        scratch.write_text("generated: true\n", encoding="utf-8")
        ws_docs = workspace / "docs"
        ws_docs.mkdir(parents=True)
        (ws_docs / "note.md").write_text("project note\n", encoding="utf-8")
        reg = config.default_config([
            {"id": "projects", "root": str(workspace), "kind": "doc", "visibility": "local"},
            {
                "id": "original",
                "root": str(brain),
                "kind": "antigravity",
                "transcript": True,
                "canonical_original": True,
                "include_patterns": ["*/.system_generated/logs/transcript.jsonl"],
                "visibility": "private",
            },
        ])
        paths, _ = sources.walk_source(reg["sources"][1], reg)
        self.assertEqual(paths, [original])
        self.assertFalse(policy.policy(other, reg)["ok"])
        self.assertFalse(policy.policy(scratch, reg)["ok"])
        self.assertTrue(writer.reindex(self.db_dir, reg)["complete"])
        rd = guards.read_guarded(str(original), session=None, registry=reg, db_dir=self.db_dir, require_session=False)
        self.assertEqual(rd["content_kind"], "normalized_conversation")
        self.assertIn("original fact", rd["content"])

    def test_codex_sources_index_conversations_and_deny_secrets_and_guardian(self):
        codex_root = self.dir / "codex_home"
        (codex_root / "sessions" / "2026" / "09" / "14").mkdir(parents=True)
        (codex_root / "archived_sessions").mkdir(parents=True)
        (codex_root / "tmp").mkdir(parents=True)

        def rollout(where: Path, name: str, meta: dict, turns: list[tuple[str, str]]) -> Path:
            p = where / name
            lines = [json.dumps({"type": "session_meta", "payload": meta})]
            for role, text in turns:
                lines.append(json.dumps({
                    "type": "response_item",
                    "payload": {
                        "type": "message",
                        "role": role,
                        "content": [{"type": "input_text" if role == "user" else "output_text", "text": text}],
                    },
                }))
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return p

        live = rollout(codex_root / "sessions" / "2026" / "09" / "14", "rollout-live.jsonl", {"id": "t-live"}, [("user", "codexneedle live")])
        archived = rollout(codex_root / "archived_sessions", "rollout-old.jsonl", {"id": "t-old"}, [("assistant", "codexneedle archived")])
        guardian = rollout(codex_root / "sessions" / "2026" / "09" / "14", "rollout-g.jsonl", {"id": "t-g", "thread_source": "guardian_review"}, [("user", "codexneedle guardian")])
        (codex_root / "auth.json").write_text('{"OPENAI_API_KEY": "YOUR_KEY"}', encoding="utf-8")
        (codex_root / "session_index.jsonl").write_text('{"type":"index"}\n', encoding="utf-8")
        (codex_root / "tmp" / "rollout-s.jsonl").write_text('{"type":"session_meta","payload":{"id":"s"}}\n', encoding="utf-8")

        src = {
            "id": "codex-chats",
            "root": str(codex_root),
            "kind": "codex",
            "transcript": True,
            "optional": True,
            "visibility": "private",
            "include_dirs": ["sessions", "archived_sessions"],
            "include_patterns": [
                "sessions/*.jsonl",
                "sessions/**/*.jsonl",
                "archived_sessions/*.jsonl",
                "archived_sessions/**/*.jsonl",
            ],
        }
        reg = config.default_config([src])
        for denied in (codex_root / "auth.json", codex_root / "session_index.jsonl", codex_root / "tmp" / "rollout-s.jsonl"):
            self.assertFalse(policy.policy(denied, reg)["ok"])
        self.assertEqual(policy.policy(codex_root / "auth.json", reg)["reason"], "secret-shaped-name")
        self.assertTrue(writer.reindex(self.db_dir, reg)["complete"])
        hits = search.internal_search(self.db, {"query": "codexneedle", "kinds": ["codex"]}, reg)["results"]
        self.assertEqual({h["path"] for h in hits}, {str(live), str(archived)})
        rd = guards.read_guarded(str(live), session=None, registry=reg, db_dir=self.db_dir, require_session=False)
        self.assertEqual((rd["kind"], rd["content_kind"]), ("codex", "normalized_conversation"))
        with self.assertRaises(guards.GuardError):
            guards.read_guarded(str(guardian), session=None, registry=reg, db_dir=self.db_dir, require_session=False)

    def test_include_dirs_narrow_walk_skips_unlisted_subdirs(self):
        root = self.dir / "agent_cfg"
        (root / "rules").mkdir(parents=True)
        (root / "skills" / "tool").mkdir(parents=True)
        (root / "cache" / "blob").mkdir(parents=True)
        wanted = {root / "README.md", root / "rules" / "one.md", root / "skills" / "tool" / "SKILL.md"}
        for p in wanted:
            p.write_text("# ok\n", encoding="utf-8")
        (root / "cache" / "blob" / "skip.md").write_text("# skip\n", encoding="utf-8")
        src = {
            "id": "narrow",
            "root": str(root),
            "kind": "doc",
            "include_dirs": ["rules", "skills"],
            "include_patterns": ["README.md", "rules/*.md", "skills/**/*.md"],
            "visibility": "local",
        }
        reg = config.default_config([src])
        paths, exclusions = sources.walk_source(src, reg)
        self.assertEqual(set(paths), wanted)
        self.assertFalse(any("/cache" in p for _, p in exclusions))

    def test_codex_spoken_delegation_attachments_and_subagent_kept(self):
        sessions = self.dir / "codex_sp" / "sessions"
        sessions.mkdir(parents=True)

        def turn(role: str, text: str) -> str:
            kind = "output_text" if role == "assistant" else "input_text"
            return json.dumps({
                "type": "response_item",
                "payload": {"type": "message", "role": role, "content": [{"type": kind, "text": text}]},
            })

        rollout = sessions / "speech.jsonl"
        rollout.write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "sp1", "source": "vscode"}}),
                turn("user", "<realtime_delegation>\n<input>keep spoken prompt</input>\n<transcript_delta>omit delta</transcript_delta>\n</realtime_delegation>"),
                turn("user", "<realtime_delegation>\n<transcript_delta>omit no input</transcript_delta>\n</realtime_delegation>"),
                turn("user", "\n# Files pasted by the user:\nkeep pasted request"),
                turn("user", "\n# Response annotations:\nkeep annotation request"),
                turn("user", "# AGENTS.md instructions omit"),
                turn("user", "<recommended_plugins> omit"),
                turn("assistant", "<realtime_delegation> assistant text stays"),
                json.dumps({"type": "response_item", "payload": {"type": "reasoning", "summary": "omit reasoning"}}),
                json.dumps({"type": "response_item", "payload": {"type": "function_call", "arguments": "omit call"}}),
                json.dumps({"type": "event_msg", "payload": {"message": "omit event"}}),
            ]) + "\n",
            encoding="utf-8",
        )
        _, text = extract.extract(rollout, "codex")
        for present in ("keep spoken prompt", "keep pasted request", "keep annotation request", "assistant text stays"):
            self.assertIn(present, text)
        for absent in ("omit delta", "omit no input", "AGENTS.md", "recommended_plugins", "omit reasoning", "omit call", "omit event"):
            self.assertNotIn(absent, text)

        sub = sessions / "sub.jsonl"
        sub.write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "sub1", "thread_source": "subagent", "source": {"subagent": {"thread_spawn": {"parent_thread_id": "sp1"}}}}}),
                turn("assistant", "sub-agent work is real work"),
            ]) + "\n",
            encoding="utf-8",
        )
        self.assertIn("sub-agent work is real work", extract.extract(sub, "codex")[1])

    def test_root_filter_does_not_widen_to_sibling(self):
        sibling = self.dir / "docs-other"
        sibling.mkdir()
        (self.root / "a.md").write_text("siblingneedle\n", encoding="utf-8")
        (sibling / "b.md").write_text("siblingneedle\n", encoding="utf-8")
        reg = config.default_config([
            {"id": "one", "root": str(self.root), "kind": "doc", "visibility": "local"},
            {"id": "two", "root": str(sibling), "kind": "doc", "visibility": "local"},
        ])
        writer.reindex(self.db_dir, reg)
        res = search.internal_search(self.db, {"query": "siblingneedle", "folder": str(self.root)}, reg)
        self.assertEqual([r["path"] for r in res["results"]], [str(self.root / "a.md")])

    def test_empty_document_and_retiring_legacy_empty_chunk(self):
        (self.root / "a.md").write_text("nonempty\n", encoding="utf-8")
        empty = self.root / "empty.md"
        empty.write_text("", encoding="utf-8")
        first = writer.reindex(self.db_dir, self.reg)
        empty_id = self.rows("SELECT id FROM documents WHERE path LIKE '%/empty.md'")[0][0]
        self.assertEqual(self.rows("SELECT count(*) FROM chunks WHERE document_id=%d" % empty_id), [(0,)])

        # Simulate legacy empty chunk row and verify next incremental run retires it
        conn = sqlite3.connect(self.db)
        cid = conn.execute("INSERT INTO chunks(document_id, ordinal, body) VALUES(?, 0, '')", (empty_id,)).lastrowid
        conn.execute("INSERT INTO chunks_fts(rowid, body) VALUES(?, '')", (cid,))
        conn.commit()
        conn.close()

        retired = writer.reindex(self.db_dir, self.reg)
        self.assertEqual((retired["empty_chunks_removed"], retired["unchanged"], retired["replacements"]), (1, 2, 0))
        self.assertEqual(retired["generation_id"], first["generation_id"])
        self.assertGreater(retired["write_seq"], first["write_seq"])
        self.assertEqual(self.rows("SELECT count(*) FROM chunks WHERE body=''"), [(0,)])

        empty.write_text("filled needle\n", encoding="utf-8")
        self.assertEqual(writer.reindex(self.db_dir, self.reg)["replacements"], 1)
        empty.write_text("", encoding="utf-8")
        self.assertEqual(writer.reindex(self.db_dir, self.reg)["replacements"], 1)
        self.assertEqual(search.internal_search(self.db, {"query": "filled"}, self.reg)["results"], [])

    def test_unreadable_walk_and_changed_file_never_purge_and_full_rebuild_shadow(self):
        doc = self.root / "keep.md"
        doc.write_text("initial fact\n", encoding="utf-8")
        writer.reindex(self.db_dir, self.reg)
        before = self.rows("SELECT * FROM documents")

        res1 = writer.reindex(self.db_dir, self.reg, walk_fn=lambda s, r: ([], [("walk-error", s["root"])]))
        self.assertFalse(res1["complete"])
        self.assertEqual(self.rows("SELECT * FROM documents"), before)

        doc.write_text("changed but unreadable\n", encoding="utf-8")
        res2 = writer.reindex(self.db_dir, self.reg, extract_fn=mock.Mock(side_effect=OSError("unreadable")))
        self.assertFalse(res2["complete"])
        self.assertEqual(res2["removed"], 0)
        self.assertEqual(self.rows("SELECT * FROM documents"), before)

        with self.assertRaisesRegex(RuntimeError, "FULL_REBUILD_TARGET_EXISTS"):
            writer.reindex(self.db_dir, self.reg, full=True)
        shadow = self.dir / "shadow_db"
        self.assertTrue(writer.reindex(shadow, self.reg, full=True)["complete"])

    def test_wal_search_answers_while_incremental_run_holds_spilled_pages(self):
        doc = self.root / "bulk.md"
        doc.write_text("old needle\n", encoding="utf-8")
        writer.reindex(self.db_dir, self.reg)
        late = self.dir / "late"
        late.mkdir()
        (late / "z.md").write_text("late text\n", encoding="utf-8")
        self.reg["sources"].append({"id": "late", "root": str(late), "kind": "doc", "visibility": "local"})
        doc.write_text(" ".join("bulk%d" % n for n in range(40000)) + " needle\n", encoding="utf-8")
        answers = []

        def small_cache(path, write=False):
            conn = writer.connect(path, write)
            if write:
                conn.execute("PRAGMA cache_size=1")
            return conn

        def hook_extract(path, kind):
            if Path(path).parent == late:
                answers.append([row["path"] for row in search.internal_search(self.db, {"query": "needle"}, self.reg)["results"]])
            return extract.extract(path, kind)

        self.assertEqual(writer.reindex(self.db_dir, self.reg, connect_fn=small_cache, extract_fn=hook_extract)["added"], 1)
        self.assertEqual(answers, [[str(doc)]])
        self.assertEqual(self.rows("PRAGMA journal_mode"), [("wal",)])

    def test_overlapping_sources_policy_version_optional_and_empty_root(self):
        projects = self.dir / "proj_chat"
        memory = projects / "work" / "memory"
        memory.mkdir(parents=True)
        note = memory / "fact.md"
        note.write_text("overlapneedle memory\n", encoding="utf-8")
        chat = projects / "work" / "chat.jsonl"
        chat.write_text(json.dumps({"type": "assistant", "message": {"content": "overlapneedle chat"}}) + "\n", encoding="utf-8")

        opt_dir = self.dir / "optional_src"
        reg = config.default_config([
            {"id": "conv", "root": str(projects), "kind": "claude", "transcript": True, "visibility": "private"},
            {"id": "mem", "root": str(projects), "kind": "doc", "include_patterns": ["*/memory/*.md"], "visibility": "private"},
            {"id": "opt", "root": str(opt_dir), "kind": "doc", "optional": True, "visibility": "local"},
        ])
        first = writer.reindex(self.db_dir, reg)
        self.assertTrue(first["complete"])
        self.assertEqual(first["indexed"], 2)
        self.assertEqual(self.status_map()["opt"], "missing_optional")

        # Populate optional source -> becomes complete
        opt_dir.mkdir()
        (opt_dir / "o.md").write_text("optional appeared\n", encoding="utf-8")
        second = writer.reindex(self.db_dir, reg)
        self.assertTrue(second["complete"])
        self.assertEqual(self.status_map()["opt"], "complete")

        # Search does not modify index.db bytes
        before_bytes = self.db.read_bytes()
        res = search.internal_search(self.db, {"query": "overlapneedle"}, reg)
        self.assertEqual({r["source_id"] for r in res["results"]}, {"conv", "mem"})
        self.assertEqual(self.db.read_bytes(), before_bytes)

        # Policy version bump re-extracts unchanged files
        reg["policy_version"] = 2
        bumped = writer.reindex(self.db_dir, reg, extract_fn=lambda p, k: (p.name, "" if p.name == "chat.jsonl" else "reextracted fact"))
        self.assertEqual(bumped["unchanged"], 0)
        self.assertEqual(bumped["removed"], 1)

        # Empty non-optional root protects prior rows
        prior_docs = self.rows("SELECT path FROM documents ORDER BY path")
        with mock.patch("os.scandir", side_effect=OSError(errno.EIO, "io error")):
            io_res = writer.reindex(self.db_dir, reg)
        self.assertFalse(io_res["complete"])
        self.assertEqual(io_res["removed"], 0)
        self.assertEqual(self.rows("SELECT path FROM documents ORDER BY path"), prior_docs)

    def test_large_transcript_windows_and_bounded_documents(self):
        tx_dir = self.dir / "tx_win"
        tx_dir.mkdir()
        chat = tx_dir / "chat.jsonl"
        chat.write_text(
            "".join(json.dumps({"type": "assistant", "message": {"content": f"line {n}"}}) + "\n" for n in range(1, 13)),
            encoding="utf-8",
        )
        padding = json.dumps({"type": "tool", "message": {"content": "x" * (5 * 1024 * 1024)}}) + "\n"
        huge = tx_dir / "huge.jsonl"
        huge.write_text(
            padding + json.dumps({"type": "assistant", "message": {"content": "needle past five mebibytes"}}) + "\n",
            encoding="utf-8",
        )
        oversized = self.root / "oversized.md"
        oversized.write_text("d" * (5 * 1024 * 1024 + 1), encoding="utf-8")

        reg = config.default_config([
            {"id": "docs", "root": str(self.root), "kind": "doc", "visibility": "local"},
            {"id": "tx", "root": str(tx_dir), "kind": "claude", "transcript": True, "visibility": "private"},
        ])
        writer.reindex(self.db_dir, reg)

        whole = guards.read_guarded(str(chat), session=None, registry=reg, db_dir=self.db_dir, require_session=False)
        self.assertEqual((whole["offset"], whole["limit_lines"], whole["total_lines"], whole["has_more"]), (1, 200, 12, False))
        win = guards.read_guarded(str(chat), session=None, registry=reg, db_dir=self.db_dir, offset=3, limit_lines=2, require_session=False)
        self.assertEqual(win["content"], "line 3\nline 4")
        self.assertTrue(win["has_more"])
        past = guards.read_guarded(str(chat), session=None, registry=reg, db_dir=self.db_dir, offset=99, limit_lines=5, require_session=False)
        self.assertEqual((past["content"], past["returned_lines"], past["has_more"]), ("", 0, False))
        clamped = guards.read_guarded(str(chat), session=None, registry=reg, db_dir=self.db_dir, offset=0, limit_lines=99999, require_session=False)
        self.assertEqual((clamped["offset"], clamped["limit_lines"]), (1, 2000))

        large = guards.read_guarded(str(huge), session=None, registry=reg, db_dir=self.db_dir, require_session=False)
        self.assertEqual(large["content"], "needle past five mebibytes")

        with self.assertRaises(guards.GuardError) as ctx:
            guards.read_guarded(str(oversized), session=None, registry=reg, db_dir=self.db_dir, require_session=False)
        self.assertEqual(ctx.exception.code, "FILE_TOO_LARGE")

    def test_chunk_split_preference_markdown_only_headings_and_migration(self):
        # Heading split preference & fence preservation
        part1 = "# Intro\n" + ("alpha line of prose " * 4 + "\n") * 34
        part2 = "## Second Section\n" + ("beta line of prose " * 4 + "\n") * 25
        chunks = writer.chunk_text(part1 + part2, max_chars=3500, overlap_chars=200)
        self.assertGreaterEqual(len(chunks), 2)
        self.assertNotIn("## Second Section", chunks[0][0])
        self.assertEqual(chunks[0][3], "# Intro")
        self.assertEqual(chunks[1][3], "# Intro > ## Second Section")

        prefix = "prose line\n" * 280
        fence = "```python\n" + ("code_var = 1234567890\n" * 25) + "```\n"
        fchunks = writer.chunk_text(prefix + fence + ("after fence\n" * 50), max_chars=3500, overlap_chars=100)
        self.assertEqual(fchunks[0][0], prefix)

        # Markdown-only section headings (not .sh, .yml, or transcripts)
        (self.root / "deploy.sh").write_text("#!/bin/sh\n# shell comment\necho shellm71\n", encoding="utf-8")
        (self.root / "cfg.yml").write_text("# yaml comment\nsvc: yamlm72\n", encoding="utf-8")
        (self.root / "guide.md").write_text("# Real Heading\nmdm73\n", encoding="utf-8")
        tx_dir = self.dir / "tx_h"
        tx_dir.mkdir()
        (tx_dir / "s.jsonl").write_text(json.dumps({"type": "user", "message": {"content": "# Tx hash\ntxm74"}}) + "\n", encoding="utf-8")
        reg = config.default_config([
            {"id": "docs", "root": str(self.root), "kind": "doc", "visibility": "local"},
            {"id": "tx", "root": str(tx_dir), "kind": "claude", "transcript": True, "visibility": "private"},
        ])
        writer.reindex(self.db_dir, reg)
        self.assertNotIn("section_heading", search.internal_search(self.db, {"query": "shellm71"}, reg)["results"][0])
        self.assertNotIn("section_heading", search.internal_search(self.db, {"query": "yamlm72"}, reg)["results"][0])
        self.assertNotIn("section_heading", search.internal_search(self.db, {"query": "txm74"}, reg)["results"][0])
        self.assertEqual(search.internal_search(self.db, {"query": "mdm73"}, reg)["results"][0]["section_heading"], "# Real Heading")

        # Legacy DB migration adds section_heading and docs_fts
        mig_db_path = self.dir / "legacy.db"
        ldb = sqlite3.connect(mig_db_path)
        ldb.executescript(f"""
            CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE documents(id INTEGER PRIMARY KEY, path TEXT UNIQUE, source_id TEXT,
              kind TEXT, title TEXT, mtime_ns INTEGER, sha256 TEXT, visibility TEXT);
            CREATE TABLE chunks(id INTEGER PRIMARY KEY, document_id INTEGER, ordinal INTEGER, body TEXT,
              start_line INTEGER, end_line INTEGER);
            {writer.FTS_DDL};
            CREATE TABLE exclusions(reason TEXT, path TEXT);
        """)
        ldb.execute("INSERT INTO documents VALUES(1,?,'docs','doc','guide.md',1000,'aa','local')", (str(self.root / "guide.md"),))
        ldb.commit()
        writer.migrate(ldb)
        self.assertIn("section_heading", {r[1] for r in ldb.execute("PRAGMA table_info(chunks)")})
        self.assertEqual(ldb.execute("SELECT count(*) FROM docs_fts").fetchone()[0], 1)
        ldb.close()

    def test_metadata_bridge_stopwords_cap_empty_filter_short_circuit_and_max_per_doc(self):
        for i in range(12):
            sub = self.root / f"grp{i:02d}"
            sub.mkdir()
            (sub / f"file{i:02d}.md").write_text(f"bodyonly{i:02d} sharedfiller\n", encoding="utf-8")
        wg = self.root / "wireguard"
        wg.mkdir()
        (wg / "cfg.md").write_text("ListenPort = 51820\n", encoding="utf-8")

        sec1 = "# One\nmultichunkneedle sec1\n" + ("filler alpha line " * 4 + "\n") * 50
        sec2 = "# Two\nmultichunkneedle sec2\n" + ("filler bravo line " * 4 + "\n") * 50
        sec3 = "# Three\nmultichunkneedle sec3\n" + ("filler charlie line " * 4 + "\n") * 20
        body = sec1 + sec2 + sec3
        (self.root / "p" / "bin").mkdir(parents=True)
        (self.root / "p" / "bin" / "multi.md").write_text(body, encoding="utf-8")
        canon = self.root / "multi.md"
        canon.write_text(body, encoding="utf-8")
        writer.reindex(self.db_dir, self.reg)

        # Stopword + path + body bridges at rung 0
        r_stop = search.internal_search(self.db, {"query": "the wireguard x in 51820"}, self.reg)
        self.assertEqual((r_stop["rung"], r_stop["relaxed"]), (0, False))
        self.assertEqual([Path(r["path"]).name for r in r_stop["results"]], ["cfg.md"])

        # Multi-group bridge caps SQL statements <= BRIDGE_MAX_CHUNKS_SQL
        logged: list[tuple[str, list]] = []

        class Recording(sqlite3.Connection):
            def execute(self, sql, parameters=()):
                logged.append((sql, list(parameters)))
                return super().execute(sql, parameters)

        many_q = " ".join(f"grp{i:02d}" for i in range(10)) + " zzzabsent99"
        with mock.patch.object(search, "connect", lambda p, write=False: sqlite3.connect(f"file:{p}?mode=ro", uri=True, factory=Recording)):
            search.internal_search(self.db, {"query": many_q, "ranking": "hybrid"}, self.reg)
        bridge_chunks = [s for s, _ in logged if "chunks_fts MATCH" in s and "c.document_id IN (" in s]
        self.assertLessEqual(len(bridge_chunks), search.BRIDGE_MAX_CHUNKS_SQL)

        # Empty-filter short-circuit avoids docs_fts / bh_vocab
        logged.clear()
        with mock.patch.object(search, "connect", lambda p, write=False: sqlite3.connect(f"file:{p}?mode=ro", uri=True, factory=Recording)):
            r_empty = search.internal_search(
                self.db,
                {"query": "bodyonly00 nonmatch99", "folder": str(self.root / "no_such_dir"), "ranking": "hybrid"},
                self.reg,
            )
        self.assertEqual((r_empty["rung"], r_empty["relaxed"], r_empty["results"]), (0, False, []))
        self.assertEqual(sum(1 for s, _ in logged if "chunks_fts MATCH" in s), 1)
        self.assertEqual(sum(1 for s, _ in logged if "docs_fts MATCH" in s or "bh_vocab" in s), 0)

        # max_per_doc validation, dedup to canonical path, and clamping to 3
        with self.assertRaises(ValueError):
            search.internal_search(self.db, {"query": "multichunkneedle", "max_per_doc": True}, self.reg)
        r2 = search.internal_search(self.db, {"query": "multichunkneedle", "ranking": "hybrid", "max_per_doc": 2, "limit": 10}, self.reg)
        self.assertEqual(len(r2["results"]), 2)
        self.assertTrue(all(h["path"] == str(canon) for h in r2["results"]))
        r2_rec = search.internal_search(self.db, {"query": "multichunkneedle", "ranking": "recent", "max_per_doc": 2, "limit": 10}, self.reg)
        self.assertEqual(len(r2_rec["results"]), 2)
        self.assertTrue(all(h["path"] == str(canon) for h in r2_rec["results"]))
        r99 = search.internal_search(self.db, {"query": "multichunkneedle", "ranking": "hybrid", "max_per_doc": 99, "limit": 10}, self.reg)
        self.assertLessEqual(len(r99["results"]), 3)

    def test_recent_ranking_outside_top_40_bm25_anchor_rung_8_and_allowed_hit_symlink(self):
        now = time.time()
        for i in range(50):
            f = self.root / f"dense_{i:02d}.md"
            f.write_text(f"recencyneedle recencyneedle recencyneedle pad{i:02d}\n", encoding="utf-8")
            os.utime(f, (now - 86400 * (10 + i), now - 86400 * (10 + i)))
        newest = self.root / "newest_low_bm25.md"
        newest.write_text(("paddingword " * 400) + "recencyneedle unique_tail\n", encoding="utf-8")
        os.utime(newest, (now - 5, now - 5))

        (self.root / "report.md").write_text("tool_helper opinion summary from evaluation\n", encoding="utf-8")
        (self.root / "other1.md").write_text("feedback useful noise without anchor\n", encoding="utf-8")

        writer.reindex(self.db_dir, self.reg)
        bm25 = search.internal_search(self.db, {"query": "recencyneedle", "ranking": "bm25", "limit": 10}, self.reg)
        self.assertNotIn("newest_low_bm25.md", [Path(r["path"]).name for r in bm25["results"]])
        recent = search.internal_search(self.db, {"query": "recencyneedle", "ranking": "recent", "limit": 5}, self.reg)
        self.assertEqual(Path(recent["results"][0]["path"]).name, "newest_low_bm25.md")

        # Step 6 joins remaining words with OR; both docs pass the weight floor
        r6 = search.internal_search(self.db, {"query": "tool_helper feedback opinion useful noise", "ranking": "bm25"}, self.reg)
        self.assertEqual(r6["rung"], 6)
        self.assertTrue(r6["relaxed"])
        self.assertEqual({Path(r["path"]).name for r in r6["results"]}, {"report.md", "other1.md"})

        # _allowed_hit rejects symlink pointing to denied secret target
        secret = self.dir / ".env"
        secret.write_text("SECRET=YOUR_KEY\n", encoding="utf-8")
        link = self.root / "escape.md"
        link.symlink_to(secret)
        self.assertFalse(search._allowed_hit(str(link), self.reg))

    def test_antigravity_mailbox_subagent_and_empty_titles(self):
        agy_dir = self.dir / "agy_titles"
        agy_dir.mkdir()
        mb = agy_dir / "mailbox.jsonl"
        mb.write_text(
            "\n".join([
                json.dumps({
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": (
                        "<USER_REQUEST>\n"
                        "MAILBOX-CONTRACT (token task-w1-02-deadbeef - header survives):\n"
                        "your VERY LAST action is writing a status JSON.\n"
                        "CANARY: your first VISIBLE reply must open with RULES-LOADED-v1.\n\n"
                        "Audit webhook retry backoff logic in billing service\n"
                        "</USER_REQUEST>"
                    ),
                }),
                json.dumps({"source": "MODEL", "type": "GENERIC", "content": "NOISY_TOOL_STDOUT_9999"}),
                json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "RULES-LOADED-v1\nVerified backoff jitter."}),
            ]) + "\n",
            encoding="utf-8",
        )
        t1, body1 = extract.extract(mb, "antigravity")
        self.assertEqual(t1, "Audit webhook retry backoff logic in billing service [task-w1-02-deadbeef]")
        self.assertNotIn("NOISY_TOOL_STDOUT_9999", body1)

        sub = agy_dir / "subagent.jsonl"
        sub.write_text(
            "\n".join([
                json.dumps({"source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>\n[Message] content=[swarm] new board message #1\n</SYSTEM_MESSAGE>"}),
                json.dumps({"source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>\n[Message] content=You have just started. Your assignment (recorded as #1):\nImplement hybrid ranking and timeline\n</SYSTEM_MESSAGE>"}),
                json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Done implementing."}),
            ]) + "\n",
            encoding="utf-8",
        )
        t2, _ = extract.extract(sub, "antigravity")
        self.assertEqual(t2, "Implement hybrid ranking and timeline [subagent]")

        sub2 = agy_dir / "subagent2.jsonl"
        sub2.write_text(
            "\n".join([
                json.dumps({"source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>\n[Message] content=[swarm] new board message #9\n</SYSTEM_MESSAGE>"}),
                json.dumps({"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "RULES-LOADED-v1\nInvestigating sqlite wal lock contention"}),
            ]) + "\n",
            encoding="utf-8",
        )
        t3, _ = extract.extract(sub2, "antigravity")
        self.assertEqual(t3, "Investigating sqlite wal lock contention [subagent]")

        empty_agy = agy_dir / "transcript.jsonl"
        empty_agy.write_text(json.dumps({"source": "MODEL", "type": "GENERIC", "content": "tool out"}) + "\n", encoding="utf-8")
        self.assertEqual(extract.extract(empty_agy, "antigravity"), ("transcript.jsonl", ""))


if __name__ == "__main__":
    unittest.main()
