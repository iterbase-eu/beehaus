"""Tests for search, 11-rung relaxation ladder, boolean parser, hybrid/recent ranking, timeline, and status."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import config, policy, search, writer

GRAMMAR = re.compile(r'("\w+"( \*)?| AND | OR |\(|\))+')
T5 = {"a": "alpha bravo", "b": "alpha"}
T11 = {"a": "alpha bravo charlie", "b": "delta echo"}


def quoted(tokens):
    return " AND ".join('"' + token + '"' for token in tokens)


def recording(log):
    class Recording(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            log.append((sql, list(parameters)))
            return super().execute(sql, parameters)

    def connect(path, write=False):
        return sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True, factory=Recording)

    return connect


class SearchRelaxTimelineTest(unittest.TestCase):
    def fixture(self, docs, old=()):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        root = directory / "docs"
        root.mkdir()
        for name, body in docs.items():
            (root / (name + ".md")).write_text(body, encoding="utf-8")
        for number in range(20):
            (root / ("pad%02d.md" % number)).write_text("filler%02d lorem%02d" % (number, number), encoding="utf-8")
        for name in old:
            stamp = time.time() - 30 * 86400
            os.utime(root / (name + ".md"), (stamp, stamp))
        reg = config.default_config([{"id": "fixture", "root": str(root), "kind": "doc", "visibility": "local"}])
        db_dir = directory / "db"
        writer.reindex(db_dir, reg)
        return db_dir, reg

    def run_search(self, fixture, query, **extra):
        directory, reg = fixture
        extra.setdefault("ranking", "bm25")
        return search.internal_search(directory / "index.db", {"query": query, **extra}, reg)

    def answer(self, result, rung, query_sent, stems):
        self.assertEqual((result["rung"], result["relaxed"], result["query_sent"]), (rung, rung > 0, query_sent))
        self.assertEqual([Path(row["path"]).stem for row in result["results"]], stems)

    def test_exact_empty_stopwords_and_rungs_1_to_11(self):
        self.answer(self.run_search(self.fixture({"a": "alpha bravo"}), "alpha bravo"), 0, '"alpha" AND "bravo"', ["a"])
        self.answer(self.run_search(self.fixture({"a": "alpha bravo"}), "--- !!!"), 0, "", [])
        self.answer(self.run_search(self.fixture({"a": "alpha bravo"}), "the and of"), 0, '"the" AND "and" AND "of"', [])

        # Rung 1: drop filler
        fx = self.fixture({"a": "alpha bravo"})
        self.answer(self.run_search(fx, "alpha the bravo"), 1, '"alpha" AND "bravo"', ["a"])
        self.answer(self.run_search(fx, "_ alpha"), 1, '"alpha"', ["a"])

        # Rung 1: common token (>50% chunks)
        docs = {"a": "alpha bravo"}
        docs.update({"c%02d" % n: "usual extra%02d" % n for n in range(30)})
        self.answer(self.run_search(self.fixture(docs), "alpha bravo usual"), 1, '"alpha" AND "bravo"', ["a"])

        # Rung 2: drop absent token, then step 6 fills remaining slots
        self.answer(self.run_search(self.fixture(T5), "alpha bravo zzzabsent"), 2, '"alpha" AND "bravo"', ["a", "b"])
        # Rare single surviving word passes the floor; anchor also passes
        self.answer(self.run_search(self.fixture(T5), "zzzabsent alpha"), 2, '"alpha"', ["b", "a"])
        self.answer(self.run_search(self.fixture({"k": "tool_helper note"}), "zzzabsent tool_helper"), 2, '"tool_helper"', ["k"])

        # Rung 3: explicit OR groups
        fx_or = self.fixture({"a": "beryl xeon tower", "b": "proliant elitedesk"})
        res_or3 = self.run_search(fx_or, "beryl EliteDesk OR Xeon tower")
        self.assertEqual((res_or3["rung"], res_or3["relaxed"], res_or3["query_sent"]), (3, True, '"beryl" AND ("EliteDesk" OR "Xeon") AND "tower"'))
        self.assertEqual([Path(r["path"]).stem for r in res_or3["results"]], ["a", "b"])

        # Rung 6: whole OR query
        fx_whole = self.fixture({"a": "alpha", "b": "bravo"})
        res_or = self.run_search(fx_whole, "alpha OR bravo")
        self.assertEqual((res_or["rung"], res_or["relaxed"], res_or["query_sent"]), (6, True, '"alpha" OR "bravo"'))
        self.assertEqual({Path(r["path"]).stem for r in res_or["results"]}, {"a", "b"})

        # NOT excludes operand in plain mode
        res_not = self.run_search(self.fixture({"a": "alpha gamma"}), "alpha NOT beta gamma")
        self.answer(res_not, 1, '"alpha" AND "gamma"', ["a"])
        self.assertNotIn("beta", res_not["query_sent"])

        # Rung 4: inflection / prefix, followed by step 6 partial hits
        fx_inf = self.fixture({"a": "alpha containers restarted", "b": "container", "c": "restart"})
        res_inf = self.run_search(fx_inf, "alpha container restart")
        self.assertEqual((res_inf["rung"], res_inf["relaxed"], res_inf["query_sent"]), (4, True, '"alpha" AND "container" * AND "restart" *'))
        self.assertEqual(Path(res_inf["results"][0]["path"]).stem, "a")
        self.assertEqual({Path(r["path"]).stem for r in res_inf["results"][1:]}, {"b", "c"})

        # Rung 5: top 10
        words = "amber birch cedar dingo egret fjord gecko heron ibex koala".split()
        docs5 = {"a": " ".join(words)}
        docs5.update({"l%d" % n: "lemur wren%d" % n for n in range(3)})
        self.answer(self.run_search(self.fixture(docs5), " ".join(words + ["lemur"])), 5, quoted(words), ["a"])

        # Rung 6: any remaining word with OR, ranked by BM25 with floor
        fx11 = self.fixture(T11)
        self.answer(
            self.run_search(fx11, "alpha bravo charlie delta"),
            6,
            '"alpha" OR "bravo" OR "charlie" OR "delta"',
            ["a", "b"],
        )
        self.answer(
            self.run_search(fx11, "alpha bravo charlie delta echo"),
            6,
            '"alpha" OR "bravo" OR "charlie" OR "delta" OR "echo"',
            ["a", "b"],
        )

        # Step 6 returns all floor-passing matches without pinning code identifiers
        fx_anc = self.fixture({"a": "tool_helper alpha bravo", "b": "alpha bravo charlie"})
        res_anc = self.run_search(fx_anc, "tool_helper alpha bravo charlie")
        self.assertEqual((res_anc["rung"], res_anc["relaxed"], res_anc["query_sent"]), (6, True, '"tool_helper" OR "alpha" OR "bravo" OR "charlie"'))
        self.assertEqual({Path(r["path"]).stem for r in res_anc["results"]}, {"a", "b"})

    def test_fts5_special_chars_and_bounds_and_no_fts5vocab(self):
        fx = self.fixture(T5)
        db = writer.connect(fx[0] / "index.db")
        self.addCleanup(db.close)
        for query in ('a"b c*d (e) f:g ^h -i +j NEAR(k l) {m} [n] alpha zzzabsent', "___ alpha", "NOT", '"', "*", "alpha OR"):
            self.run_search(fx, query)
            tokens = re.findall(r"\w+", query)
            for _, expr in search._relaxed_rungs(db, tokens, quoted(tokens))[0]:
                self.assertIsNotNone(GRAMMAR.fullmatch(expr), expr)
                db.execute("SELECT count(*) FROM chunks_fts WHERE chunks_fts MATCH ?", [expr]).fetchone()

        # Without fts5vocab
        t11 = self.fixture(T11)
        with mock.patch.object(search, "RELAX_VOCAB_DDL", "CREATE VIRTUAL TABLE IF NOT EXISTS temp.bh_vocab USING nosuchmodule(x)"):
            res = self.run_search(t11, "alpha bravo charlie delta")
            self.assertEqual((res["rung"], [Path(r["path"]).stem for r in res["results"]]), (6, ["a", "b"]))

        # <= 10 FTS statements after rung 0
        fx10 = self.fixture({"a": "kappa lamda", "b": "sigma omega", "c": "theta gamma", "d": "delta alpha", "e": "bravo tango"})
        tokens10 = "kappa sigma theta delta bravo lamda omega gamma alpha tango".split()
        log = []
        with mock.patch.object(search, "connect", recording(log)):
            res10 = self.run_search(fx10, " ".join(tokens10))
        self.assertEqual((res10["rung"], res10["relaxed"]), (6, True))
        self.assertEqual({Path(r["path"]).stem for r in res10["results"]}, {"a", "b", "c", "d", "e"})
        matches = [sql for sql, _ in log if "chunks_fts MATCH" in sql]
        vocab = [sql for sql, _ in log if "FROM temp.bh_vocab" in sql]
        self.assertLessEqual(len(matches) - 1 + len(vocab), 10)

    def test_boolean_parser_valid_and_invalid(self):
        fx = self.fixture({
            "one": "s350-assistant uses onnxruntime cpu",
            "two": "local-search uses sqlite fts5 draft",
            "three": "local-search uses sqlite fts5 live",
        })
        res = self.run_search(fx, "(s350-assistant OR local-search) AND NOT draft", syntax="boolean")
        self.assertEqual((res["rung"], res["relaxed"]), (0, False))
        self.assertEqual({Path(r["path"]).stem for r in res["results"]}, {"one", "three"})

        for bad in ("NOT draft", "alpha AND", "(alpha OR bravo", "()", "NEAR(alpha bravo)", "ab*", '""', '"unclosed'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.run_search(fx, bad, syntax="boolean")

    def test_docs_fts_metadata_bridge_hybrid_recent_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "docs"
            tx_root = base / "chats"
            (root / "wireguard").mkdir(parents=True)
            (root / "p" / "bin").mkdir(parents=True)
            tx_root.mkdir()
            db_dir = base / "db"

            wg = root / "wireguard" / "tunnel.md"
            wg.write_text("# Networking\n\n## Peer Setup\nListenPort = 51820\n", encoding="utf-8")

            # Duplicate copy under /bin/ vs canonical shorter path
            canon = root / "spec.md"
            canon.write_text("shared duplicate spec needle\n", encoding="utf-8")
            bin_copy = root / "p" / "bin" / "spec.md"
            bin_copy.write_text("shared duplicate spec needle\n", encoding="utf-8")

            # Hybrid ranking test files
            now = time.time()
            old_doc = root / "old_notes.md"
            old_doc.write_text("Shared keyword zephyrtoken appears once alpha.\n", encoding="utf-8")
            os.utime(old_doc, (now - 365 * 86400, now - 365 * 86400))

            new_doc = root / "new_notes.md"
            new_doc.write_text("Shared keyword zephyrtoken appears once bravo.\n", encoding="utf-8")
            os.utime(new_doc, (now - 60, now - 60))

            titled_doc = root / "zephyrtoken.md"
            titled_doc.write_text("Shared keyword zephyrtoken appears once charlie.\n", encoding="utf-8")
            os.utime(titled_doc, (now - 3600, now - 3600))

            tx_file = tx_root / "chat.jsonl"
            tx_file.write_text(
                json.dumps({"type": "assistant", "message": {"content": "Shared keyword zephyrtoken delta."}}) + "\n",
                encoding="utf-8",
            )
            os.utime(tx_file, (now - 10, now - 10))

            reg = config.default_config([
                {"id": "docs", "root": str(root), "kind": "doc", "visibility": "local"},
                {"id": "chats", "root": str(tx_root), "kind": "claude", "transcript": True, "visibility": "private"},
            ])
            writer.reindex(db_dir, reg)
            db_file = db_dir / "index.db"

            # Metadata bridge: path + body token at Rung 0
            r_path = search.internal_search(db_file, {"query": "wireguard 51820"}, reg)
            self.assertEqual((r_path["rung"], r_path["relaxed"]), (0, False))
            self.assertEqual([r["path"] for r in r_path["results"]], [str(wg.resolve())])

            # Dedup prefers canonical over /bin/
            r_dup = search.internal_search(db_file, {"query": "shared duplicate spec"}, reg)
            self.assertEqual([r["path"] for r in r_dup["results"]], [str(canon.resolve())])

            # Recent orders by mtime DESC
            r_rec = search.internal_search(db_file, {"query": "zephyrtoken", "ranking": "recent"}, reg)
            self.assertEqual(
                [Path(r["path"]).name for r in r_rec["results"]],
                ["chat.jsonl", "new_notes.md", "zephyrtoken.md", "old_notes.md"],
            )

            # Hybrid boosts title and recency and doc over chat
            r_hyb = search.internal_search(db_file, {"query": "zephyrtoken", "ranking": "hybrid"}, reg)
            names = [Path(r["path"]).name for r in r_hyb["results"]]
            self.assertLess(names.index("zephyrtoken.md"), names.index("new_notes.md"))
            self.assertLess(names.index("new_notes.md"), names.index("old_notes.md"))
            self.assertLess(names.index("new_notes.md"), names.index("chat.jsonl"))

            # chats filter
            r_only = search.internal_search(db_file, {"query": "zephyrtoken", "chats": "only"}, reg)
            self.assertEqual([Path(r["path"]).name for r in r_only["results"]], ["chat.jsonl"])
            r_excl = search.internal_search(db_file, {"query": "zephyrtoken", "chats": "exclude"}, reg)
            self.assertNotIn("chat.jsonl", [Path(r["path"]).name for r in r_excl["results"]])

            # Status
            st = search.internal_status(db_file, reg)
            self.assertTrue(st["indexed"])
            self.assertEqual(st["files_by_kind"]["claude"], 1)
            self.assertEqual(st["files_by_kind"]["doc"], 6)
            self.assertEqual(len(st["folders"]), 2)

    def test_timeline_around_path_around_time_since_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "docs"
            root.mkdir()
            db_dir = base / "db"
            now = time.time()
            f_center = root / "center.md"
            f_near = root / "near.md"
            f_far = root / "far.md"
            for f, offset in ((f_center, -7200), (f_near, -7000), (f_far, -200000)):
                f.write_text(f"body {f.name}\n", encoding="utf-8")
                os.utime(f, (now + offset, now + offset))
            reg = config.default_config([{"id": "docs", "root": str(root), "kind": "doc", "visibility": "local"}])
            writer.reindex(db_dir, reg)
            db_file = db_dir / "index.db"

            tl = search.internal_timeline(db_file, {"around_path": str(f_center), "window": "1h"}, reg)
            self.assertEqual([Path(r["path"]).name for r in tl["results"]], ["center.md", "near.md"])
            self.assertEqual(tl["results"][0]["delta_seconds"], 0.0)

            # Forgotten around_path returns empty and purges index immediately
            policy.forget_path(db_dir, f_center)
            tl_f = search.internal_timeline(db_file, {"around_path": str(f_center)}, reg)
            self.assertEqual(tl_f["results"], [])
            policy.unforget_path(db_dir, f_center)
            writer.reindex(db_dir, reg)

            # around_time with strict ISO-8601
            center_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 7000))
            tl_iso = search.internal_timeline(db_file, {"around_time": center_iso, "window": "10m"}, reg)
            self.assertEqual([Path(r["path"]).name for r in tl_iso["results"]], ["near.md", "center.md"])

            # Reject impossible calendar date
            with self.assertRaises(ValueError):
                search.internal_timeline(db_file, {"around_time": "2026-02-29"}, reg)

            # Default recent 24h
            tl_def = search.internal_timeline(db_file, {}, reg)
            self.assertEqual([Path(r["path"]).name for r in tl_def["results"]], ["near.md", "center.md"])


if __name__ == "__main__":
    unittest.main()
