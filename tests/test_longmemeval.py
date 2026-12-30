"""Tests for tests/longmemeval.py using two synthetic questions in LongMemEval format."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))

import longmemeval


class LongMemEvalScriptTest(unittest.TestCase):
    def _write_synthetic(self, directory: Path) -> tuple[Path, Path, str]:
        data = [
            {
                "question_id": "q_one",
                "question_type": "single-session-user",
                "question": "Which port did I open for the tunnel service?",
                "question_date": "2023/05/30 (Tue) 12:00",
                "answer": "51820",
                "answer_session_ids": ["s_tunnel"],
                "haystack_session_ids": ["s_tunnel", "s_noise1"],
                "haystack_dates": ["2023/05/20 (Sat) 09:00", "2023/05/25 (Thu) 10:00"],
                "haystack_sessions": [
                    [
                        {"role": "user", "content": "I opened port 51820 for the tunnel service today."},
                        {"role": "assistant", "content": "Noted, port 51820 is configured for the tunnel."},
                    ],
                    [
                        {"role": "user", "content": "Let us plan a quick pasta dinner for Friday."},
                        {"role": "assistant", "content": "Garlic and olive oil pasta is quick and simple."},
                    ],
                ],
            },
            {
                "question_id": "q_two",
                "question_type": "single-session-user",
                "question": "What bike tire size did I pick for winter?",
                "question_date": "2023/05/30 (Tue) 14:00",
                "answer": "38mm",
                "answer_session_ids": ["s_bike"],
                "haystack_session_ids": ["s_noise2", "s_bike"],
                "haystack_dates": ["2023/05/21 (Sun) 08:00", "2023/05/28 (Sun) 16:00"],
                "haystack_sessions": [
                    [
                        {"role": "user", "content": "How do I sharpen kitchen knives with a stone?"},
                        {"role": "assistant", "content": "Hold the blade at a steady twenty degree angle."},
                    ],
                    [
                        {"role": "user", "content": "I picked 38mm winter bike tires for the commuter."},
                        {"role": "assistant", "content": "Those 38mm tires give good grip in wet weather."},
                    ],
                ],
            },
            {
                "question_id": "q_skip_abs",
                "question_type": "single-session-user",
                "question": "What is my cat called?",
                "question_date": "2023/05/30 (Tue) 15:00",
                "answer": "Not mentioned.",
                "answer_session_ids": ["s_noise1"],
                "haystack_session_ids": ["s_noise1"],
                "haystack_dates": ["2023/05/25 (Thu) 10:00"],
                "haystack_sessions": [
                    [{"role": "user", "content": "No pets here."}, {"role": "assistant", "content": "Okay."}]
                ],
            },
        ]
        data_path = directory / "synthetic.json"
        raw = json.dumps(data).encode("utf-8")
        data_path.write_bytes(raw)
        words_path = directory / "words.jsonl"
        words_path.write_text(
            json.dumps({"id": "q_one", "q1": "port tunnel service"}) + "\n"
            + json.dumps({"id": "q_two", "q1": "bike tire winter"}) + "\n",
            encoding="utf-8",
        )
        return data_path, words_path, hashlib.sha256(raw).hexdigest()

    def test_checksum_mismatch_refuses_to_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_path, _words_path, _sha = self._write_synthetic(Path(tmp))
            err = io.StringIO()
            with redirect_stderr(err):
                rc = longmemeval.main([str(data_path)])
            self.assertEqual(rc, 2)
            self.assertIn("Wrong SHA-256", err.getvalue())

    def test_runs_single_and_together_on_two_synthetic_questions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_path, words_path, sha = self._write_synthetic(Path(tmp))
            for together, expected_indexes in ((False, "2 indexes"), (True, "1 indexes")):
                with self.subTest(together=together):
                    table = longmemeval.run(
                        data_path,
                        words_path=words_path,
                        together=together,
                        expected_sha=sha,
                    )
                    lines = table.splitlines()
                    self.assertEqual(len(lines), 6)
                    self.assertIn("2 questions", lines[0])
                    self.assertIn(expected_indexes, lines[0])
                    for row in lines[2:]:
                        self.assertIn("100.0% 100.0% 100.0% 100.0%   0.0%   0.0%", row)

    def test_bundled_words_file_has_470_answerable_entries(self) -> None:
        rows = [
            json.loads(line)
            for line in longmemeval.WORDS_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(rows), 470)
        self.assertTrue(all(set(r.keys()) == {"id", "q1"} and not r["id"].endswith("_abs") for r in rows))


if __name__ == "__main__":
    unittest.main()
