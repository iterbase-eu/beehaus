"""Tests for the 7-step fill-to-limit staircase, weight floor, missing words, recent step 6, and CLI/MCP output."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from beehaus import config, mcp_server, search, writer


class SearchStairsTest(unittest.TestCase):
    def make_index(
        self,
        docs: dict[str, str],
        *,
        pad: int = 20,
        mtimes: dict[str, float] | None = None,
        chats: dict[str, list[dict[str, str]]] | None = None,
    ) -> tuple[Path, Path, dict]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        docs_root = base / "docs"
        docs_root.mkdir()
        for rel, body in docs.items():
            target = docs_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        for n in range(pad):
            (docs_root / f"pad{n:02d}.md").write_text(f"filler{n:02d} lorem{n:02d}\n", encoding="utf-8")
        sources = [{"id": "docs", "root": str(docs_root), "kind": "doc", "visibility": "local"}]

        if chats:
            chats_root = base / "chats" / "proj"
            chats_root.mkdir(parents=True)
            for name, turns in chats.items():
                chat_path = chats_root / name
                lines = []
                for idx, turn in enumerate(turns):
                    role = turn["role"]
                    lines.append(
                        json.dumps(
                            {
                                "type": role,
                                "message": {"role": role, "content": turn["content"]},
                                "uuid": f"{name}-{idx}",
                            }
                        )
                    )
                chat_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            sources.append(
                {
                    "id": "chats",
                    "root": str((base / "chats").resolve()),
                    "kind": "claude",
                    "transcript": True,
                    "visibility": "private",
                }
            )

        if mtimes:
            for rel, stamp in mtimes.items():
                cand = docs_root / rel
                if not cand.exists() and chats:
                    cand = base / "chats" / "proj" / rel
                os.utime(cand, (stamp, stamp))

        reg = config.default_config(sources)
        db_dir = base / "db"
        writer.reindex(db_dir, reg)
        return base, db_dir, reg

    def test_two_of_four_found_even_when_another_has_all_four(self) -> None:
        _, db_dir, reg = self.make_index(
            {
                "all_four.md": "alpha bravo charlie delta\n",
                "right_two.md": "alpha bravo\n",
            }
        )
        for ranking in ("hybrid", "bm25"):
            with self.subTest(ranking=ranking):
                res = search.internal_search(
                    db_dir / "index.db",
                    {"query": "alpha bravo charlie delta", "limit": 5, "ranking": ranking},
                    reg,
                )
                names = [Path(h["path"]).name for h in res["results"]]
                self.assertEqual(names, ["all_four.md", "right_two.md"])
                self.assertEqual((res["rung"], res["relaxed"]), (0, False))
                self.assertNotIn("missing", res["results"][0])
                self.assertEqual(res["results"][1].get("missing"), ["charlie", "delta"])

    def test_earlier_step_always_stands_before_later_step(self) -> None:
        now = time.time()
        _, db_dir, reg = self.make_index(
            {
                "step0_old.md": "alpha the bravo charlie\n",
                "step1_mid.md": "alpha bravo charlie\n",
                "step6_alpha_bravo.md": "alpha bravo\n",
            },
            mtimes={
                "step0_old.md": now - 365 * 86400,
                "step1_mid.md": now - 10 * 86400,
                "step6_alpha_bravo.md": now - 5,
            },
        )
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "alpha the bravo charlie", "limit": 10, "ranking": "hybrid"},
            reg,
        )
        names = [Path(h["path"]).name for h in res["results"]]
        self.assertEqual(names, ["step0_old.md", "step1_mid.md", "step6_alpha_bravo.md"])
        self.assertEqual((res["rung"], res["relaxed"]), (0, False))
        self.assertNotIn("missing", res["results"][0])
        self.assertNotIn("missing", res["results"][1])
        self.assertEqual(res["results"][2].get("missing"), ["charlie"])

    def test_no_chat_twice_including_duplicate_file_copies(self) -> None:
        _, db_dir, reg = self.make_index(
            {
                "app/spec.md": "alpha bravo charlie delta\n",
                "p/bin/spec.md": "alpha bravo charlie delta\n",
                "other.md": "alpha bravo\n",
            }
        )
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "alpha bravo charlie delta", "limit": 10, "ranking": "hybrid"},
            reg,
        )
        rel_paths = [Path(h["path"]).relative_to(Path(reg["sources"][0]["root"])).as_posix() for h in res["results"]]
        self.assertEqual(rel_paths, ["app/spec.md", "other.md"])

    def test_nothing_found_when_only_everyday_word_fits(self) -> None:
        # "commonword" appears in 14 of 30 docs (< 50% so step 1 keeps it, below 1/4 floor vs absent "rareneedle").
        docs = {f"c{n:02d}.md": f"commonword note{n:02d}\n" for n in range(14)}
        _, db_dir, reg = self.make_index(docs, pad=16)
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "rareneedle commonword", "limit": 10, "ranking": "hybrid"},
            reg,
        )
        self.assertEqual(res["results"], [])
        self.assertEqual((res["rung"], res["relaxed"]), (0, False))

    def test_small_index_three_notes_stay_on_step_two(self) -> None:
        # Three notes all with "login" and "cookie", no padding; "fix" is nowhere.
        _, db_dir, reg = self.make_index(
            {
                "n1.md": "login cookie one\n",
                "n2.md": "login cookie two\n",
                "n3.md": "login cookie three\n",
            },
            pad=0,
        )
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "login cookie fix", "limit": 10, "ranking": "hybrid"},
            reg,
        )
        self.assertEqual(res["rung"], 2)
        self.assertEqual({Path(h["path"]).name for h in res["results"]}, {"n1.md", "n2.md", "n3.md"})
        for hit in res["results"]:
            self.assertEqual(hit.get("missing"), ["fix"])

    def test_floor_checks_each_passage_before_chat_gets_slot(self) -> None:
        # Passage 1 repeats an everyday word (below floor); passage 2 holds rare query words (above floor).
        docs = {f"e{n:02d}.md": f"everydayword extra{n:02d}\n" for n in range(14)}
        filler = ("spacerword " * 40 + "\n") * 12
        docs["target.md"] = ("everydayword " * 30) + "\n" + filler + "rarealpha rarebravo\n"
        _, db_dir, reg = self.make_index(docs, pad=16)
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "rarealpha rarebravo everydayword zzzabsent", "limit": 10, "ranking": "bm25"},
            reg,
        )
        names = [Path(h["path"]).name for h in res["results"]]
        self.assertEqual(names, ["target.md"])
        self.assertEqual(res["results"][0].get("missing"), ["everydayword", "zzzabsent"])

    def test_missing_with_ending_accent_and_title_word(self) -> None:
        # Ending on step 4: "containers" finds "container" and is not listed in missing.
        _, db_dir_end, reg_end = self.make_index({"a.md": "the docker container crashed\n"})
        r_end = search.internal_search(
            db_dir_end / "index.db",
            {"query": "zzzabsent docker containers", "limit": 5, "ranking": "bm25"},
            reg_end,
        )
        self.assertEqual(r_end["rung"], 4)
        self.assertEqual([Path(h["path"]).name for h in r_end["results"]], ["a.md"])
        self.assertEqual(r_end["results"][0].get("missing"), ["zzzabsent"])

        # Accent and uppercase: "Café" matches "cafe" via FTS5 folding and is not listed in missing.
        _, db_dir_acc, reg_acc = self.make_index({"a.md": "cafe lait\n"})
        r_acc = search.internal_search(
            db_dir_acc / "index.db",
            {"query": "Caf\u00e9 Lait MissingWord", "limit": 5, "ranking": "bm25"},
            reg_acc,
        )
        self.assertEqual([Path(h["path"]).name for h in r_acc["results"]], ["a.md"])
        self.assertEqual(r_acc["results"][0].get("missing"), ["MissingWord"])

        # Word in path/title via metadata bridge is not listed in missing.
        _, db_dir_title, reg_title = self.make_index(
            {"wireguard/tunnel.md": "# Networking\n\nListenPort = 51820\n"},
            chats={
                "c1.jsonl": [
                    {"role": "user", "content": "wireguard setup guide"},
                    {"role": "assistant", "content": ("fillerword " * 80 + "\n") * 8 + "ListenPort = 51820"},
                ]
            },
        )
        r_title = search.internal_search(
            db_dir_title / "index.db",
            {"query": "wireguard 51820", "limit": 5, "ranking": "bm25"},
            reg_title,
        )
        self.assertEqual(r_title["rung"], 0)
        self.assertEqual({Path(h["path"]).name for h in r_title["results"]}, {"tunnel.md", "c1.jsonl"})
        for hit in r_title["results"]:
            self.assertNotIn("missing", hit)

    def test_missing_names_the_five_rarest_words_of_a_long_question(self) -> None:
        docs = {"right.md": "rarealpha rarebravo\n"}
        docs.update({f"o{n}.md": f"oftenone oftentwo note{n}\n" for n in range(9)})
        _, db_dir, reg = self.make_index(docs)
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "oftenone nowhere1 rarealpha nowhere2 oftentwo nowhere3 rarebravo nowhere4 nowhere5", "limit": 1},
            reg,
        )
        self.assertEqual([Path(h["path"]).name for h in res["results"]], ["right.md"])
        self.assertEqual(res["results"][0]["missing"], ["nowhere1", "nowhere2", "nowhere3", "nowhere4", "nowhere5"])

    def test_answers_to_the_agent_waste_no_characters(self) -> None:
        base, db_dir, reg = self.make_index({"cafe.md": "caf\u00e9 lait 100\u20ac\n"})
        cfg_dir = base / "cfg"
        config.save_config(reg, cfg_dir)
        server = mcp_server.BeehausMcpServer(cfg_dir=cfg_dir, db_dir=db_dir)
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "cafe lait"}}}
        reply = server.handle_message(json.dumps(call))
        assert isinstance(reply, dict)
        text = reply["result"]["content"][0]["text"]
        self.assertIn("[[caf\u00e9]] [[lait]] 100\u20ac", text)
        self.assertEqual(text, json.dumps(json.loads(text), ensure_ascii=False, separators=(",", ":")))

    def test_more_of_the_question_beats_one_word_that_stands_there_often(self) -> None:
        _, db_dir, reg = self.make_index(
            {
                "often.md": "rarealpha " * 6 + "\n",
                "more.md": "rarealpha rarebravo " + "spacerword " * 25 + "\n",
                "third.md": "rarecharlie " + "otherword " * 90 + "\n",
            }
        )

        def order(ranking: str) -> list[str]:
            request = {"query": "rarealpha rarebravo rarecharlie", "limit": 2, "ranking": ranking}
            res = search.internal_search(db_dir / "index.db", request, reg)
            self.assertEqual(res["rung"], 6)
            return [Path(h["path"]).name for h in res["results"]]

        self.assertEqual(order("bm25"), ["more.md", "often.md"])
        self.assertEqual(order("hybrid"), ["more.md", "often.md"])

    def test_the_hit_shows_the_passage_that_has_the_most_of_the_question(self) -> None:
        one = "# One\n\n" + "rarealpha " * 20 + "wordbefore " * 350
        two = "# Two\n\nrarealpha rarebravo " + "spacerword " * 25
        third = "rarecharlie " + "otherword " * 90
        _, db_dir, reg = self.make_index({"long.md": f"{one}\n\n{two}\n", "third.md": f"{third}\n"})
        request = {"query": "rarealpha rarebravo rarecharlie", "limit": 2}
        hit = search.internal_search(db_dir / "index.db", request, reg)["results"][0]
        self.assertEqual((Path(hit["path"]).name, hit["section_heading"]), ("long.md", "# Two"))
        self.assertEqual(hit["missing"], ["rarecharlie"])

    def test_a_long_list_gets_full_too(self) -> None:
        # Every file has four passages, each with one of the two words. Files with long words have the best ones.
        files = {}
        for size in range(5, 35):
            page = "{} " + ("x" * size + " ") * (3600 // (size + 1))
            files[f"long{size:02d}.md"] = (page + page).format("rarealpha", "rarebravo") * 2 + "\n"
        _, db_dir, reg = self.make_index(files, pad=90)
        request = {"query": "rarealpha rarebravo", "limit": 30}
        res = search.internal_search(db_dir / "index.db", request, reg)
        self.assertEqual((res["rung"], len(res["results"])), (6, 30))

    def test_written_or_waives_floor(self) -> None:
        docs = {f"c{n:02d}.md": f"commonword item{n:02d}\n" for n in range(14)}
        _, db_dir, reg = self.make_index(docs, pad=16)
        r_plain = search.internal_search(
            db_dir / "index.db",
            {"query": "rareabsent commonword", "limit": 5, "ranking": "bm25"},
            reg,
        )
        self.assertEqual(r_plain["results"], [])

        r_or = search.internal_search(
            db_dir / "index.db",
            {"query": "rareabsent OR commonword", "limit": 5, "ranking": "bm25"},
            reg,
        )
        self.assertEqual(len(r_or["results"]), 5)
        for hit in r_or["results"]:
            self.assertEqual(hit.get("missing"), ["rareabsent"])

    def test_limit_one_stops_at_first_hit(self) -> None:
        _, db_dir, reg = self.make_index(
            {
                "exact.md": "alpha bravo charlie\n",
                "partial.md": "alpha bravo\n",
            }
        )
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "alpha bravo charlie", "limit": 1, "ranking": "hybrid"},
            reg,
        )
        self.assertEqual([Path(h["path"]).name for h in res["results"]], ["exact.md"])
        self.assertEqual((res["rung"], res["relaxed"]), (0, False))
        self.assertNotIn("missing", res["results"][0])

    def test_max_per_doc_three_fills_distinct_passages_across_steps(self) -> None:
        gap = ("spacerword " * 40 + "\n") * 12
        body = (
            "alpha bravo charlie delta\n"
            + gap
            + "alpha bravo secondchunk\n"
            + gap
            + "charlie delta thirdchunk\n"
        )
        _, db_dir, reg = self.make_index(
            {
                "app/multi.md": body,
                "p/bin/multi.md": body,
            }
        )
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "alpha bravo charlie delta", "limit": 10, "max_per_doc": 3, "ranking": "bm25"},
            reg,
        )
        self.assertEqual(len(res["results"]), 3)
        self.assertTrue(all(h["path"].endswith("app/multi.md") for h in res["results"]))
        spans = [(h["start_line"], h["end_line"]) for h in res["results"]]
        self.assertEqual(len(spans), len(set(spans)))
        self.assertNotIn("missing", res["results"][0])
        self.assertEqual(
            {tuple(h.get("missing") or ()) for h in res["results"][1:]},
            {("alpha", "bravo"), ("charlie", "delta")},
        )

    def test_recent_step_six_prefers_well_fitting_old_chat_over_newer_weak_chat(self) -> None:
        now = time.time()
        docs = {f"e{n:02d}.md": f"everydayword pad{n:02d}\n" for n in range(14)}
        docs["old_good.md"] = "rarealpha rarebravo\n"
        docs["new_weak.md"] = "everydayword\n"
        _, db_dir, reg = self.make_index(
            docs,
            pad=16,
            mtimes={
                "old_good.md": now - 60 * 86400,
                "new_weak.md": now - 5,
            },
        )
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "rarealpha rarebravo everydayword zzzabsent", "limit": 1, "ranking": "recent"},
            reg,
        )
        self.assertEqual(res["rung"], 6)
        self.assertEqual([Path(h["path"]).name for h in res["results"]], ["old_good.md"])

        # Also when a newer doc passes the floor with one word while an older doc has two rare words.
        docs2 = {
            "old_good.md": "rarealpha rarebravo\n",
            "new_one.md": "rarecharlie\n",
        }
        _, db_dir2, reg2 = self.make_index(
            docs2,
            pad=20,
            mtimes={
                "old_good.md": now - 30 * 86400,
                "new_one.md": now - 5,
            },
        )
        res2 = search.internal_search(
            db_dir2 / "index.db",
            {"query": "rarealpha rarebravo rarecharlie zzzabsent", "limit": 1, "ranking": "recent"},
            reg2,
        )
        self.assertEqual(res2["rung"], 6)
        self.assertEqual([Path(h["path"]).name for h in res2["results"]], ["old_good.md"])

    def test_step_six_drops_high_frequency_words_above_20000_passages(self) -> None:
        _, db_dir, reg = self.make_index(
            {
                "target.md": "rarealpha rarebravo freqword\n",
                "other.md": "raregamma\n",
            },
            pad=0,
        )
        root = reg["sources"][0]["root"]
        db_file = db_dir / "index.db"
        w = sqlite3.connect(db_file)
        with w:
            doc_id = w.execute("SELECT max(id) FROM documents").fetchone()[0]
            chunk_id = w.execute("SELECT max(id) FROM chunks").fetchone()[0]
            # 21,000 passages with freqword + 25,000 without it (so freqword < 50% of 46,002 passages).
            total_extra = 46000
            w.executemany(
                "INSERT INTO documents(id,path,source_id,kind,title,mtime_ns,sha256,visibility) "
                "VALUES(?,?,'docs','doc','t',0,?,'local')",
                ((doc_id + n, f"{root}/f{n:05d}.md", f"{n:064x}") for n in range(1, total_extra + 1)),
            )
            w.executemany(
                "INSERT INTO chunks(id,document_id,ordinal,body) VALUES(?,?,0,?)",
                (
                    (chunk_id + n, doc_id + n, "freqword pad" if n <= 21000 else "otherpad")
                    for n in range(1, total_extra + 1)
                ),
            )
            w.executemany(
                "INSERT INTO chunks_fts(rowid,body) VALUES(?,?)",
                (
                    (chunk_id + n, "freqword pad" if n <= 21000 else "otherpad")
                    for n in range(1, total_extra + 1)
                ),
            )
        w.close()

        res = search.internal_search(
            db_file,
            {"query": "rarealpha rarebravo raregamma freqword", "limit": 5, "ranking": "bm25"},
            reg,
        )
        self.assertEqual(res["rung"], 6)
        self.assertNotIn('"freqword"', res["query_sent"])
        self.assertEqual(Path(res["results"][0]["path"]).name, "target.md")
        # Floor and missing still count freqword (target.md contains it, so only raregamma is missing).
        self.assertEqual(res["results"][0].get("missing"), ["raregamma"])

    def test_mcp_and_cli_expose_missing_and_updated_descriptions(self) -> None:
        base, db_dir, reg = self.make_index(
            {
                "full.md": "alpha bravo charlie\n",
                "part.md": "alpha bravo\n",
            }
        )
        cfg_dir = base / "cfg"
        config.save_config(reg, cfg_dir)

        # MCP server: tools/list and tools/call search
        server = mcp_server.BeehausMcpServer(cfg_dir=cfg_dir, db_dir=db_dir)
        tools_reply = server.handle_message(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        assert isinstance(tools_reply, dict)
        search_tool = next(t for t in tools_reply["result"]["tools"] if t["name"] == "search")
        self.assertIn("missing", search_tool["description"])
        self.assertNotIn("11 rungs", search_tool["inputSchema"]["properties"]["query"]["description"])

        call_reply = server.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "search", "arguments": {"query": "alpha bravo charlie", "limit": 5}},
                }
            )
        )
        assert isinstance(call_reply, dict)
        payload = json.loads(call_reply["result"]["content"][0]["text"])
        self.assertEqual(len(payload["hits"]), 2)
        self.assertNotIn("missing", payload["hits"][0])
        self.assertEqual(payload["hits"][1].get("missing"), ["charlie"])

        # CLI: beehaus search --json and plain text "(without: charlie)"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(base),
            "XDG_CONFIG_HOME": str(base / "xdg_cfg"),
            "XDG_DATA_HOME": str(base / "xdg_data"),
            "XDG_CACHE_HOME": str(base / "xdg_cache"),
            "CLAUDE_CONFIG_DIR": str(base / ".claude"),
            "CODEX_HOME": str(base / ".codex"),
            "GEMINI_CLI_HOME": str(base),
            "TMPDIR": str(base / "tmp"),
            "PYTHONPATH": str(SRC_DIR),
        }
        (base / "tmp").mkdir(exist_ok=True)
        config.save_config(reg, base / "xdg_cfg" / "beehaus")
        writer.reindex(base / "xdg_data" / "beehaus", reg)

        proc_json = subprocess.run(
            [sys.executable, "-m", "beehaus", "search", "--json", "alpha bravo charlie"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        jdata = json.loads(proc_json.stdout)
        self.assertEqual(len(jdata["results"]), 2)
        self.assertNotIn("missing", jdata["results"][0])
        self.assertEqual(jdata["results"][1].get("missing"), ["charlie"])

        proc_txt = subprocess.run(
            [sys.executable, "-m", "beehaus", "search", "alpha bravo charlie"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        lines = [line for line in proc_txt.stdout.splitlines() if " [doc] " in line]
        self.assertEqual(len(lines), 2)
        self.assertNotIn("(without:", lines[0])
        self.assertTrue(lines[1].endswith("(without: charlie)"), lines[1])

    def test_boolean_syntax_unchanged(self) -> None:
        _, db_dir, reg = self.make_index({"a.md": "alpha bravo\n", "b.md": "alpha\n"})
        res = search.internal_search(
            db_dir / "index.db",
            {"query": "alpha AND bravo", "syntax": "boolean", "limit": 5},
            reg,
        )
        self.assertEqual((res["rung"], res["relaxed"]), (0, False))
        self.assertEqual([Path(h["path"]).name for h in res["results"]], ["a.md"])
        self.assertNotIn("missing", res["results"][0])


if __name__ == "__main__":
    unittest.main()
