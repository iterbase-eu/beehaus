"""Search relaxation, FTS5 ordering, snippet-walk, repeat-collapse, and copy-dedup tests."""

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

from beehaus import config, guards, search, writer

GRAMMAR = re.compile(r'("\w+"( \*)?| AND | OR |\(|\))+')
T5 = {"a": "alpha bravo", "b": "alpha"}
T11 = {"a": "alpha bravo charlie", "b": "delta echo"}
SNIPPET_RE = re.compile(r"snippet\(chunks_fts,0,'([^']*)','([^']*)','\.\.\.',32\)")


def quoted(tokens: list[str]) -> str:
    return " AND ".join('"' + token + '"' for token in tokens)


def recording(log: list[tuple[str, list]]):
    class Recording(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            log.append((sql, list(parameters)))
            return super().execute(sql, parameters)

    def connect(path, write=False):
        return sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True, factory=Recording)

    return connect


def counting_snippets(calls: list):
    class Counting(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            rewritten = SNIPPET_RE.sub(lambda m: f"counted({m.group(0)})", sql)
            return super().execute(rewritten, parameters)

    def connect(path, write=False):
        db = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True, factory=Counting)
        db.create_function("counted", 1, lambda value: calls.append(value) or value)
        return db

    return connect


def temp_files_open():
    fds = Path("/proc/self/fd")
    if not fds.is_dir():
        return None
    names = []
    for fd in fds.iterdir():
        try:
            names.append(os.readlink(fd))
        except OSError:
            pass
    return [name for name in names if "etilqs_" in name]


class SearchRelaxOrderingTest(unittest.TestCase):
    def fixture(self, docs: dict[str, str], old: tuple[str, ...] = ()):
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
        reg = config.default_config([{"id": "fixture", "root": str(root.resolve()), "kind": "doc", "visibility": "local"}])
        db_dir = directory / "db"
        writer.reindex(db_dir, reg)
        return db_dir, reg

    def run_search(self, fixture, query: str, **extra):
        directory, reg = fixture
        extra.setdefault("ranking", "bm25")
        return search.internal_search(directory / "index.db", {"query": query, **extra}, reg)

    def connect(self, directory: Path):
        db = writer.connect(directory / "index.db")
        self.addCleanup(db.close)
        return db

    def answer(self, result: dict, rung: int, query_sent: str, stems: list[str]):
        self.assertEqual((result["rung"], result["relaxed"], result["query_sent"]), (rung, rung > 0, query_sent))
        self.assertEqual([Path(row["path"]).stem for row in result["results"]], stems)

    def test_bare_operator_words(self):
        fx = self.fixture({"a": "alpha", "b": "bravo"})
        for query in ("alpha OR bravo", '"alpha" "OR" "bravo"'):
            res = self.run_search(fx, query)
            self.assertEqual((res["rung"], res["relaxed"], res["query_sent"]), (11, True, '"alpha" OR "bravo"'))
            self.assertEqual({Path(row["path"]).stem for row in res["results"]}, {"a", "b"})
        self.answer(self.run_search(fx, "zzzabsent OR alpha"), 11, '"alpha"', ["a"])
        self.answer(self.run_search(fx, "alpha AND bravo"), 0, '"alpha" AND "AND" AND "bravo"', [])
        self.answer(self.run_search(fx, "NEAR alpha NOT bravo"), 1, '"alpha"', ["a"])

    def test_a_whole_sentence_finds_the_only_chat_of_a_new_user(self):
        # No padding files here: in an index this small every word is in more than half of the passages.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "docs"
            root.mkdir()
            (root / "shop.md").write_text(
                "the login on the shop is broken, the browser throws the cookie away\n", encoding="utf-8"
            )
            reg = config.default_config(
                [{"id": "fixture", "root": str(root.resolve()), "kind": "doc", "visibility": "local"}]
            )
            writer.reindex(Path(tmp) / "db", reg)
            res = self.run_search((Path(tmp) / "db", reg), "how did we fix the login cookie on the shop")
            self.answer(res, 2, '"login" AND "cookie" AND "shop"', ["shop"])

    def test_coverage_ranks_rows_missing_a_common_token_first(self):
        docs = {"a": "rareone raretwo shared", "b": "shared usual rareone"}
        docs.update({"c%d" % n: "shared usual extra%d" % n for n in range(10)})
        self.answer(
            self.run_search(self.fixture(docs), "rareone raretwo shared usual"),
            6,
            '(("rareone" OR "raretwo") AND "shared" AND "usual") OR ("rareone" AND "raretwo" AND ("shared" OR "usual"))',
            ["a", "b"],
        )

    def test_hyphenated_query(self):
        fx = self.fixture({"a": "panel-gateway relay"})
        for query in ('"panel" "gateway" "zzzabsent"', "panel-gateway zzzabsent"):
            self.answer(self.run_search(fx, query), 2, '"panel" AND "gateway"', ["a"])

    def test_non_ascii_token_counts_as_present(self):
        fx = self.fixture({"a": "caf\u00e9 lait"})
        self.answer(self.run_search(fx, "caf\u00e9 lait zzzabsent"), 2, '"caf\u00e9" AND "lait"', ["a"])
        self.answer(self.run_search(fx, "caf\u00e9 zzzabsent"), 0, '"caf\u00e9" AND "zzzabsent"', [])

    def test_every_relaxed_expression_fits_the_bound(self):
        tokens = ["tok%02d" % n + "x" * 37 for n in range(10)]
        directory, _ = self.fixture({"d%d" % n: tok for n, tok in enumerate(tokens)})
        plan = search._relaxed_rungs(self.connect(directory), tokens, quoted(tokens))
        self.assertEqual([step for step, _ in plan], [7, 8, 9, 10])
        self.assertTrue(all(len(expr) <= 1900 for _, expr in plan))

    def test_filters_apply_at_every_rung(self):
        fx = self.fixture(T5)
        self.answer(self.run_search(fx, "alpha bravo zzzabsent"), 2, '"alpha" AND "bravo"', ["a"])
        for extra in ({"kinds": ["claude"]}, {"ext": "txt"}, {"root": str(fx[0] / "elsewhere")}):
            with self.subTest(filters=sorted(extra)):
                self.answer(self.run_search(fx, "alpha bravo zzzabsent", **extra), 0, '"alpha" AND "bravo" AND "zzzabsent"', [])
        aged = self.fixture(T5, old=("a",))
        self.answer(self.run_search(aged, "alpha bravo zzzabsent", since_seconds=3600), 0, '"alpha" AND "bravo" AND "zzzabsent"', [])
        self.answer(self.run_search(aged, "alpha bravo zzzabsent"), 2, '"alpha" AND "bravo"', ["a"])

    def test_policy_applies_at_relaxed_rungs(self):
        fx = self.fixture({"a": "alpha bravo", "c": "alpha bravo charlie"})
        res = self.run_search(fx, "alpha bravo zzzabsent")
        self.assertEqual((res["rung"], res["relaxed"], res["query_sent"]), (2, True, '"alpha" AND "bravo"'))
        self.assertEqual({Path(row["path"]).stem for row in res["results"]}, {"a", "c"})
        fx[1]["deny_segments"].append("a.md")
        self.answer(self.run_search(fx, "alpha bravo zzzabsent"), 2, '"alpha" AND "bravo"', ["c"])

    def test_relaxed_statements_let_fts5_order_rows(self):
        fx = self.fixture(T5)
        root = fx[1]["sources"][0]["root"]
        for extra in (
            {},
            {"root": root},
            {"kinds": ["doc"]},
            {"source_ids": ["fixture"]},
            {"ext": "md"},
            {"since_seconds": 3600},
            {"root": root, "kinds": ["doc"], "source_ids": ["fixture"], "ext": "md", "since_seconds": 3600},
        ):
            with self.subTest(filters=sorted(extra)):
                log: list[tuple[str, list]] = []
                with mock.patch.object(search, "connect", recording(log)):
                    self.answer(self.run_search(fx, "alpha bravo zzzabsent", **extra), 2, '"alpha" AND "bravo"', ["a"])
                matches = [(sql, params) for sql, params in log if "chunks_fts MATCH" in sql]
                self.assertGreater(len(matches), 1)
                self.assertTrue(all(sql.endswith(" ORDER BY rank") for sql, _ in matches))
                db = self.connect(fx[0])
                for sql, params in matches:
                    plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql, params)]
                    self.assertFalse(any("USE TEMP B-TREE FOR ORDER BY" in detail for detail in plan), plan)

    def _same_as_old_rung_zero(self, fx, query: str, **extra):
        log: list[tuple[str, list]] = []
        with mock.patch.object(search, "connect", recording(log)):
            res = self.run_search(fx, query, **extra)
        sql, params = next((s, p) for s, p in log if "chunks_fts MATCH" in s)
        self.assertTrue(sql.endswith(" ORDER BY rank"))
        db = self.connect(fx[0])
        plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql, params)]
        self.assertFalse(any("USE TEMP B-TREE FOR ORDER BY" in detail for detail in plan), plan)
        old = db.execute(sql[: -len(" ORDER BY rank")] + " ORDER BY bm25(chunks_fts)", params)
        old = search._collect(old, min(max(int(extra.get("limit", 10)), 1), 50), fx[1])
        m_snip = SNIPPET_RE.search(sql)
        assert m_snip is not None
        hl_open, hl_close = m_snip.group(1), m_snip.group(2)
        self.assertEqual(res["rung"], 0)
        self.assertEqual(
            [(row["path"], row["snippet"]) for row in res["results"]],
            [(row[0], guards.clean_highlighted_snippet(row[2] or "", hl_open, hl_close)) for row in old],
        )
        return res

    def test_rung_zero_ties_keep_rowid_order(self):
        fx = self.fixture({"z%d" % n: "tieword shared z%d" % n for n in range(4)})
        directory, reg = fx
        for n in range(4):
            (Path(reg["sources"][0]["root"]) / ("a%d.md" % n)).write_text("tieword shared a%d" % n, encoding="utf-8")
        writer.reindex(directory, reg)
        db = self.connect(directory)
        scores = {score for score, in db.execute("SELECT bm25(chunks_fts) FROM chunks_fts WHERE chunks_fts MATCH 'tieword'")}
        order = [
            Path(path).stem
            for path, in db.execute(
                "SELECT d.path FROM chunks c JOIN documents d ON d.id=c.document_id WHERE c.body LIKE 'tieword%' ORDER BY c.id"
            )
        ]
        self.assertEqual((len(scores), len(order), sorted(order[:4])), (1, 8, ["z0", "z1", "z2", "z3"]))
        for limit in (3, 8):
            with self.subTest(limit=limit):
                self.answer(self._same_as_old_rung_zero(fx, "tieword", limit=limit), 0, '"tieword"', order[:limit])

    def test_rung_zero_walks_past_policy_denied_top_rows(self):
        docs = {"d%02d" % n: "needle needle d%02d" % n for n in range(12)}
        docs.update({
            "dense": "needle " * 1100,
            "k0": "needle alpha",
            "k1": "needle alpha bravo charlie",
            "k2": "needle alpha bravo charlie delta echo foxtrot",
        })
        fx = self.fixture(docs)
        ranked = [Path(row["path"]).stem for row in self.run_search(fx, "needle", limit=50)["results"]]
        self.assertEqual((set(ranked[:13]), ranked[13:]), ({"d%02d" % n for n in range(12)} | {"dense"}, ["k0", "k1", "k2"]))
        fx[1]["deny_segments"].extend(["dense.md"] + ["d%02d.md" % n for n in range(12)])
        for limit, stems in ((1, ["k0"]), (2, ["k0", "k1"]), (10, ["k0", "k1", "k2"])):
            with self.subTest(limit=limit):
                self.answer(self._same_as_old_rung_zero(fx, "needle", limit=limit), 0, '"needle"', stems)

    def test_rung_zero_filters(self):
        fx = self.fixture(
            {"a": "needle one", "b": "needle one two three four", "c": "needle one two three four five"},
            old=("b",),
        )
        directory, reg = fx
        root = Path(reg["sources"][0]["root"])
        (root / "sub").mkdir()
        (root / "sub" / "d.md").write_text("needle one two three", encoding="utf-8")
        (root / "e.txt").write_text("needle one two", encoding="utf-8")
        writer.reindex(directory, reg)
        cases = (
            ({}, ["a", "e", "d", "b", "c"]),
            ({"root": str(root / "sub")}, ["d"]),
            ({"ext": "txt"}, ["e"]),
            ({"since_seconds": 3600}, ["a", "e", "d", "c"]),
            ({"since_seconds": 3600, "limit": 2}, ["a", "e"]),
            ({"kinds": ["doc"], "source_ids": ["fixture"]}, ["a", "e", "d", "b", "c"]),
            ({"kind": "claude"}, []),
            ({"root": str(root), "ext": "md", "since_seconds": 3600}, ["a", "d", "c"]),
        )
        for extra, stems in cases:
            with self.subTest(filters=sorted(extra)):
                self.answer(self._same_as_old_rung_zero(fx, "needle", **extra), 0, '"needle"', stems)

    def test_rung_zero_ties_keep_rowid_order_when_sort_spills_to_disk(self):
        fx = self.fixture({"t00000": "tieword shared body"})
        directory, reg = fx
        root = reg["sources"][0]["root"]
        w = sqlite3.connect(directory / "index.db")
        with w:
            doc_id = w.execute("SELECT max(id) FROM documents").fetchone()[0]
            chunk_id = w.execute("SELECT max(id) FROM chunks").fetchone()[0]
            extra = range(1, 80000)
            w.executemany(
                "INSERT INTO documents(id,path,source_id,kind,title,mtime_ns,sha256,visibility) VALUES(?,?,'fixture','doc','t',0,?,'local')",
                ((doc_id + n, "%s/t%05d.md" % (root, n), "%064x" % n) for n in extra),
            )
            w.executemany(
                "INSERT INTO chunks(id,document_id,ordinal,body) VALUES(?,?,0,'tieword shared body')",
                ((chunk_id + n, doc_id + n) for n in extra),
            )
            w.executemany(
                "INSERT INTO chunks_fts(rowid,body) VALUES(?,'tieword shared body')",
                ((chunk_id + n,) for n in extra),
            )
        w.close()
        db = self.connect(directory)
        scores = [score for score, in db.execute("SELECT bm25(chunks_fts) FROM chunks_fts WHERE chunks_fts MATCH 'tieword'")]
        self.assertEqual((len(set(scores)), len(scores)), (1, 80000))
        order = [
            Path(path).stem
            for path, in db.execute(
                "SELECT d.path FROM chunks c JOIN documents d ON d.id=c.document_id WHERE c.body='tieword shared body' ORDER BY c.id LIMIT 50"
            )
        ]
        self.assertEqual(order[:2], ["t00000", "t00001"])
        spilled = []
        real_policy = search.policy

        def small_cache(path, write=False):
            conn = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True)
            conn.execute("PRAGMA cache_size=1")
            return conn

        def observing(path, registry):
            if not spilled:
                spilled.append(temp_files_open())
            return real_policy(path, registry)

        with mock.patch.object(search, "connect", small_cache), mock.patch.object(search, "policy", observing):
            res = self.run_search(fx, "tieword", limit=50)
        self.answer(res, 0, '"tieword"', order)
        if spilled[0] is not None:
            self.assertTrue(spilled[0], "the sort did not spill; raise the row count")

    def test_rung_zero_snippets_only_the_rows_it_walks(self):
        fx = self.fixture({"n%02d" % n: "needle body %d" % n for n in range(30)})
        walk = [Path(row["path"]).stem for row in self.run_search(fx, "needle", limit=50)["results"]]
        self.assertEqual(len(walk), 30)
        for limit in (1, 3, 30):
            with self.subTest(limit=limit):
                calls: list = []
                with mock.patch.object(search, "connect", counting_snippets(calls)):
                    res = self.run_search(fx, "needle", limit=limit)
                self.assertEqual((len(res["results"]), len(calls)), (limit, min(limit + 1, 30)))
        denied = set(walk[:12:2])
        fx[1]["deny_segments"].extend(stem + ".md" for stem in denied)
        walked = [n for n, stem in enumerate(walk) if stem not in denied][2] + 1
        calls = []
        with mock.patch.object(search, "connect", counting_snippets(calls)):
            res = self.run_search(fx, "needle", limit=3)
        self.assertEqual(
            ([Path(row["path"]).stem for row in res["results"]], len(calls)),
            ([stem for stem in walk if stem not in denied][:3], walked + 1),
        )

    def test_repeated_word_collapses_to_single_query(self):
        sentence = "Preface words here. Alpha beta needle " + " ".join("fill%02d" % n for n in range(29)) + " needle tail"
        fx = self.fixture({
            "a": "needle alpha " * 3,
            "b": "needle alpha needle",
            "c": "needle " * 40 + "alpha",
            "d": "alpha only",
            "e": "Needle ALPHA",
            "f": "alpha_x marker alpha x",
            "s": sentence,
        })
        for query, sent in (
            ("needle " * 60, '"needle"'),
            ("NEEDLE needle", '"NEEDLE"'),
            ("alpha_x alpha_x", '"alpha_x"'),
            ("alpha_x ALPHA_X alpha__x", '"alpha_x"'),
        ):
            with self.subTest(query=query[:30]):
                log: list[tuple[str, list]] = []
                with mock.patch.object(search, "connect", recording(log)):
                    res = self.run_search(fx, query, limit=50)
                self.assertEqual((res["rung"], res["query_sent"]), (0, sent))
                single = self.run_search(fx, " ".join(re.findall(r'"(\w+)"', sent)), limit=50)
                self.assertEqual(res["results"], single["results"])
                sql, params = next((s, p) for s, p in log if "chunks_fts MATCH" in s)
                old = self.connect(fx[0]).execute(sql, [quoted(re.findall(r"\w+", query))] + params[1:])
                old = search._collect(old, 50, fx[1])
                self.assertEqual([row["path"] for row in res["results"]], [row[0] for row in old])

        for query in ("needle alpha needle alpha", "needle needle alpha", "alpha needle needle alpha"):
            self.assertEqual(search._rung_zero_tokens(query.split()), query.split())
        self.assertEqual(search._rung_zero_tokens(["a", "b"]), ["a", "b"])
        self.assertEqual(search._rung_zero_tokens(["_", "_"]), ["_", "_"])
        self.assertEqual(search._rung_zero_tokens([]), [])

    def test_non_ascii_repeats_are_never_collapsed(self):
        upper, lower = "\u037f", "\u03f3"
        fx = self.fixture({
            "upper": upper + " only",
            "lower": lower + " only",
            "both": upper + " " + lower + " both",
            "needle": "needle " * 3,
        })
        db = self.connect(fx[0])
        db.execute("CREATE VIRTUAL TABLE temp.bh_terms USING fts5vocab(main, chunks_fts, row)")
        self.assertEqual(
            {term for term, in db.execute("SELECT term FROM temp.bh_terms WHERE term IN (?, ?)", (upper, lower))},
            {upper, lower},
        )
        self.answer(self.run_search(fx, upper + " " + lower), 0, '"%s" AND "%s"' % (upper, lower), ["both"])
        self.answer(self.run_search(fx, upper + " " + upper), 0, '"%s" AND "%s"' % (upper, upper), ["upper", "both"])
        log: list[tuple[str, list]] = []
        with mock.patch.object(search, "connect", recording(log)):
            self.assertEqual(self.run_search(fx, "needle needle %s %s" % (upper, upper))["rung"], 1)
        first = next(params[0] for sql, params in log if "chunks_fts MATCH" in sql)
        self.assertEqual(first, '"needle" AND "needle" AND "%s" AND "%s"' % (upper, upper))
        self.assertEqual(search._rung_zero_tokens([upper, lower]), [upper, lower])
        self.assertEqual(search._rung_zero_tokens(["\u00df", "\u1e9e"]), ["\u00df", "\u1e9e"])
        self.assertEqual(search._rung_zero_tokens(["a", "a"]), ["a"])

    def test_search_closes_its_connection(self):
        fx = self.fixture(T5)
        opened, closed = [], []

        class Tracked(sqlite3.Connection):
            def close(self):
                closed.append(self)
                super().close()

        def connect(path, write=False):
            opened.append(sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True, factory=Tracked))
            return opened[-1]

        with mock.patch.object(search, "connect", connect):
            self.run_search(fx, "")
            self.run_search(fx, "alpha")
            self.run_search(fx, "alpha bravo zzzabsent")
            with mock.patch.object(search, "_collect", side_effect=sqlite3.OperationalError("boom")), self.assertRaises(sqlite3.OperationalError):
                self.run_search(fx, "alpha")
        self.assertEqual((len(opened), closed), (4, opened))

    def _dedup_fixture(self, tmp: str):
        base = Path(tmp).resolve()
        docs = base / "docs"
        orig_tx = base / "tx"
        mirror_tx = base / "mirror-transcripts-long"
        reg = config.default_config([
            {"id": "projects", "root": str(docs), "kind": "doc", "visibility": "local"},
            {"id": "tx-orig", "root": str(orig_tx), "kind": "claude", "transcript": True, "visibility": "private"},
            {"id": "tx-mirror", "root": str(mirror_tx), "kind": "claude", "transcript": True, "visibility": "private"},
        ])
        bin_copy = docs / "p" / "bin" / "spec.md"
        alt_bin = docs / "alt" / "bin" / "spec.md"
        alt_src = docs / "alt" / "src" / "spec.md"
        for target in (bin_copy, alt_bin, alt_src):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("shared duplicate needle spec", encoding="utf-8")
        tx_body = json.dumps({"type": "assistant", "message": {"content": "shared transcript needle"}}) + "\n"
        mirror_chat = mirror_tx / "chat.jsonl"
        mirror_chat.parent.mkdir(parents=True, exist_ok=True)
        mirror_chat.write_text(tx_body, encoding="utf-8")
        writer.reindex(base / "db", reg)

        canonical = docs / "app" / "spec.md"
        longer_clean = docs / "app-archive-longer" / "spec.md"
        obj_copy = docs / "p" / "obj" / "spec.md"
        distinct_two = docs / "app" / "two.md"
        distinct_three = docs / "app" / "three.md"
        for target in (canonical, longer_clean, obj_copy):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("shared duplicate needle spec", encoding="utf-8")
        distinct_two.write_text("second distinct needle", encoding="utf-8")
        distinct_three.write_text("third distinct needle", encoding="utf-8")
        orig_chat = orig_tx / "chat.jsonl"
        orig_chat.parent.mkdir(parents=True, exist_ok=True)
        orig_chat.write_text(tx_body, encoding="utf-8")
        writer.reindex(base / "db", reg)
        return base / "db" / "index.db", reg, {
            "docs": docs,
            "canonical": canonical,
            "alt_src": alt_src,
            "distinct_two": distinct_two,
            "distinct_three": distinct_three,
            "orig_chat": orig_chat,
            "mirror_tx": mirror_tx,
            "mirror_chat": mirror_chat,
        }

    def test_identical_docs_collapse_and_canonical_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            database, reg, paths = self._dedup_fixture(tmp)
            hits = search.internal_search(database, {"query": "shared duplicate spec", "limit": 10, "ranking": "bm25"}, reg)["results"]
            top_one = search.internal_search(database, {"query": "shared duplicate spec", "limit": 1, "ranking": "bm25"}, reg)["results"]
            tx_hits = search.internal_search(database, {"query": "shared transcript needle", "limit": 10, "ranking": "bm25"}, reg)["results"]
            self.assertEqual([r["path"] for r in hits], [str(paths["canonical"])])
            self.assertEqual([r["path"] for r in top_one], [str(paths["canonical"])])
            self.assertEqual([r["path"] for r in tx_hits], [str(paths["orig_chat"])])

    def test_scoped_root_search_dedups_within_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            database, reg, paths = self._dedup_fixture(tmp)
            scoped = search.internal_search(
                database,
                {"query": "shared duplicate spec", "folder": str(paths["docs"] / "alt"), "limit": 10, "ranking": "bm25"},
                reg,
            )["results"]
            tx_scoped = search.internal_search(
                database,
                {"query": "shared transcript needle", "folder": str(paths["mirror_tx"]), "limit": 10, "ranking": "bm25"},
                reg,
            )["results"]
            self.assertEqual([r["path"] for r in scoped], [str(paths["alt_src"])])
            self.assertEqual([r["path"] for r in tx_scoped], [str(paths["mirror_chat"])])

    def test_distinct_docs_fill_remaining_slots_up_to_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            database, reg, paths = self._dedup_fixture(tmp)
            filled = search.internal_search(database, {"query": "needle", "kinds": ["doc"], "limit": 3, "ranking": "bm25"}, reg)["results"]
            self.assertEqual(
                {r["path"] for r in filled},
                {str(paths["canonical"]), str(paths["distinct_two"]), str(paths["distinct_three"])},
            )

    def test_plural_query_finds_singular_only_index_on_rung_4(self):
        fx = self.fixture({"a": "the docker container crashed"})
        self.answer(self.run_search(fx, "containers"), 4, '"container" *', ["a"])
        self.answer(self.run_search(fx, "docker containers"), 4, '"docker" * AND "container" *', ["a"])

    def test_singular_query_finds_plural_only_index_on_rung_4(self):
        fx = self.fixture({"a": "the docker containers crashed"})
        self.answer(self.run_search(fx, "container"), 4, '"container" *', ["a"])
        self.answer(self.run_search(fx, "docker container"), 4, '"docker" * AND "container" *', ["a"])

    def test_other_ending_stays_in_step_3_or_group(self):
        fx = self.fixture({"a": "beryl xeon tower", "b": "the docker container crashed"})
        tokens = re.findall(r"\w+", "beryl containers OR xeon tower")
        plan = dict(search._relaxed_rungs(self.connect(fx[0]), tokens, quoted(tokens)))
        self.assertEqual(plan.get(3), '"beryl" AND ("containers" OR "xeon") AND "tower"')
        self.answer(
            self.run_search(fx, "beryl containers OR xeon tower"),
            3,
            '"beryl" AND ("containers" OR "xeon") AND "tower"',
            ["a"],
        )

    def test_step_2_drops_only_truly_absent_word_and_matches_on_step_4(self):
        fx = self.fixture({"a": "the docker container crashed"})
        tokens = re.findall(r"\w+", "zzzabsent docker containers")
        plan = dict(search._relaxed_rungs(self.connect(fx[0]), tokens, quoted(tokens)))
        self.assertEqual(plan.get(2), '"docker" AND "containers"')
        self.assertEqual(plan.get(4), '"docker" * AND "container" *')
        self.answer(
            self.run_search(fx, "zzzabsent docker containers"),
            4,
            '"docker" * AND "container" *',
            ["a"],
        )

    def test_snippet_highlights_matched_words_on_step_4(self):
        fx_sing = self.fixture({"a": "the docker container crashed"})
        res_sing = self.run_search(fx_sing, "zzzabsent docker containers")
        self.assertEqual(res_sing["rung"], 4)
        self.assertEqual(len(res_sing["results"]), 1)
        self.assertEqual(re.findall(r"\[\[([^\]]+)\]\]", res_sing["results"][0]["snippet"]), ["docker", "container"])

        fx_plur = self.fixture({"a": "the docker containers crashed"})
        res_plur = self.run_search(fx_plur, "docker container")
        self.assertEqual(res_plur["rung"], 4)
        self.assertEqual(len(res_plur["results"]), 1)
        self.assertEqual(re.findall(r"\[\[([^\]]+)\]\]", res_plur["results"][0]["snippet"]), ["docker", "containers"])

    def test_one_word_left_answers_in_a_small_index(self):
        fx = self.fixture({"a": "the login on the shop is broken", "b": "alpha bravo"})
        self.answer(self.run_search(fx, "login zzzabsent"), 2, '"login"', ["a"])

    def test_one_frequent_word_left_stays_without_answer(self):
        frequent = search.RELAX_LONE_MAX_CHUNKS + 1
        texts = {f"a{i}": f"login number{i}" for i in range(frequent)}
        texts.update({f"b{i}": f"alpha number{i}" for i in range(2 * frequent)})
        fx = self.fixture(texts)
        self.assertEqual(self.run_search(fx, "login zzzabsent")["results"], [])
        self.assertEqual(self.run_search(fx, "login")["rung"], 0)


if __name__ == "__main__":
    unittest.main()
