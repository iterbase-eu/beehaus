"""Tests for NFC/NFD and firmlink path handling in forget, add, and setup."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unicodedata
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from unittest import mock

import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import cli, config, guards, policy, search, writer


def _rebase_macos_prefix(
    raw_path: str,
    base_real: str,
    base_norm: str,
    firmlink_real: str,
    firmlink_norm: str,
) -> tuple[str, str | None, bool]:
    """Strip a simulated firmlink or base prefix and return (root, rel_tail, via_firmlink)."""
    ap = os.path.normpath(os.path.abspath(str(raw_path)))
    ap_key = config.fold_path_key(ap)
    for pref, via_firm in (
        (firmlink_real, True),
        (firmlink_norm, True),
        (base_real, False),
        (base_norm, False),
    ):
        pk = config.fold_path_key(pref)
        if ap_key == pk:
            return base_real, "", via_firm
        if ap_key.startswith(pk + os.sep):
            return base_real, ap[len(pref) + 1 :], via_firm
    return ap, None, False


def _resolve_macos_entry(
    raw_path: str,
    base_real: str,
    base_norm: str,
    firmlink_real: str,
    firmlink_norm: str,
    real_lexists,
) -> str:
    """Resolve a path under base using APFS-like NFC/NFD and case folding plus firmlink."""
    head, rel, _ = _rebase_macos_prefix(
        raw_path, base_real, base_norm, firmlink_real, firmlink_norm
    )
    if rel is None or not rel:
        return head
    rel_parts = Path(rel).parts
    cur = head
    for idx, part in enumerate(rel_parts):
        nxt = os.path.join(cur, part)
        if real_lexists(nxt):
            cur = nxt
            continue
        found = None
        if os.path.isdir(cur):
            want = config.fold_path_key(part)
            for entry in os.listdir(cur):
                if config.fold_path_key(entry) == want:
                    found = os.path.join(cur, entry)
                    break
        if found is None:
            return os.path.join(cur, *rel_parts[idx:])
        cur = found
    return cur


@contextmanager
def _simulated_macos_fs(base: Path) -> Iterator[Path]:
    """Simulate macOS APFS (NFC/NFD + case folding) and a /System/Volumes/Data firmlink."""
    real_samefile = os.path.samefile
    real_exists = os.path.exists
    real_lexists = os.path.lexists
    real_realpath = os.path.realpath
    real_scandir = os.scandir
    base_norm = os.path.normpath(os.path.abspath(str(base)))
    base_real = real_realpath(str(base))
    firmlink = Path(base_real) / "System" / "Volumes" / "Data"
    firmlink_real = str(firmlink)
    firmlink_norm = os.path.normpath(os.path.join(base_norm, "System", "Volumes", "Data"))

    def resolve_disk(p: str | os.PathLike[str]) -> str:
        """Resolve a simulated macOS path onto its backing disk path."""
        return _resolve_macos_entry(
            os.fspath(p), base_real, base_norm, firmlink_real, firmlink_norm, real_lexists
        )

    def mac_realpath(p: str | os.PathLike[str], *, strict: bool = False) -> str:
        """Simulate macOS os.path.realpath preserving case/form and firmlink prefix."""
        raw = os.fspath(p)
        head, rel, via_firm = _rebase_macos_prefix(
            raw, base_real, base_norm, firmlink_real, firmlink_norm
        )
        if rel is None:
            # Python 3.9 has no strict argument
            return real_realpath(raw, strict=True) if strict else real_realpath(raw)
        prefix = firmlink_real if via_firm else head
        return os.path.join(prefix, rel) if rel else prefix

    def mac_samefile(a: str | os.PathLike[str], b: str | os.PathLike[str]) -> bool:
        """Simulate os.path.samefile on the backing Linux directory."""
        return real_samefile(resolve_disk(a), resolve_disk(b))

    def mac_exists(p: str | os.PathLike[str]) -> bool:
        """Simulate os.path.exists on the backing Linux directory."""
        return real_exists(resolve_disk(p))

    def mac_lexists(p: str | os.PathLike[str]) -> bool:
        """Simulate os.path.lexists on the backing Linux directory."""
        return real_lexists(resolve_disk(p))

    def mac_scandir(p: str | os.PathLike[str] = "."):
        """Simulate os.scandir on the backing Linux directory."""
        return real_scandir(resolve_disk(p))

    with (
        mock.patch("os.path.realpath", side_effect=mac_realpath),
        mock.patch("os.path.samefile", side_effect=mac_samefile),
        mock.patch("os.path.exists", side_effect=mac_exists),
        mock.patch("os.path.lexists", side_effect=mac_lexists),
        mock.patch("os.scandir", side_effect=mac_scandir),
    ):
        yield firmlink


class PathNormalizationAndForgetTest(unittest.TestCase):
    def _env(self, base: Path) -> dict[str, str]:
        """Build an isolated environment dictionary rooted under base."""
        home = base / "Users" / "alice"
        home.mkdir(parents=True, exist_ok=True)
        return {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(base / "cfg"),
            "XDG_DATA_HOME": str(base / "data"),
        }

    def _count(self, query: str, cfg: dict) -> int:
        """Run an internal search against the active data_dir index and return hit count."""
        db_file = config.data_dir() / "index.db"
        return search.internal_search(db_file, {"query": query}, cfg)["count"]

    def _run_forget(self, target: Path | str) -> tuple[int, dict, str]:
        """Execute beehaus forget via cli.main and return (rc, json_payload, stderr_text)."""
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf), mock.patch("sys.stderr", err_buf):
            rc = cli.main(["forget", str(target)])
        return rc, json.loads(out_buf.getvalue()), err_buf.getvalue()

    def test_macos_nfd_forget_add_and_setup_normalize_to_disk_spelling(self) -> None:
        """NFC input resolves to on-disk NFD for setup, add, canonical_disk_path, and forget."""
        nfd_dir = unicodedata.normalize("NFD", "caf\u00e9")
        nfc_dir = unicodedata.normalize("NFC", "caf\u00e9")
        nfd_root = unicodedata.normalize("NFD", "r\u00e9sum\u00e9s")
        nfc_root = unicodedata.normalize("NFC", "r\u00e9sum\u00e9s")
        self.assertNotEqual(nfd_dir, nfc_dir)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            home = Path(env["HOME"])
            proj = home / "proj"
            accent_dir = proj / nfd_dir
            accent_dir.mkdir(parents=True)
            (accent_dir / "secret.md").write_text("c1_nfd_secret_needle\n", encoding="utf-8")
            (proj / "keep.md").write_text("c1_keep_visible_needle\n", encoding="utf-8")
            extra_root = home / nfd_root
            extra_root.mkdir()
            (extra_root / "cv.md").write_text("c1_extra_root_needle\n", encoding="utf-8")

            with mock.patch.dict(os.environ, env), _simulated_macos_fs(base):
                disk_path, exists = config.canonical_disk_path(proj / nfc_dir)
                self.assertTrue(exists)
                self.assertTrue(disk_path.endswith("/" + nfd_dir))
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(proj)]),
                        0,
                    )
                    self.assertEqual(cli.main(["add", str(home / nfc_root)]), 0)
                cfg = config.load_config()
                assert cfg is not None
                roots = [s["root"] for s in cfg["sources"]]
                self.assertTrue(any(r.endswith("/" + nfd_root) for r in roots), roots)

                rc_fg, payload, _ = self._run_forget(proj / nfc_dir)
                self.assertEqual(rc_fg, 0)
                self.assertTrue(payload["forgotten"].endswith("/" + nfd_dir))
                self.assertEqual(payload["purged"], 1)
                self.assertNotIn("note", payload)
                self.assertEqual(self._count("c1_nfd_secret_needle", cfg), 0)
                self.assertEqual(self._count("c1_keep_visible_needle", cfg), 1)
                with self.assertRaises(guards.GuardError) as ctx:
                    guards.read_guarded(
                        str(accent_dir / "secret.md"),
                        session=None,
                        registry=cfg,
                        db_dir=config.data_dir(),
                        require_session=False,
                    )
                self.assertEqual(ctx.exception.code, "FORGOTTEN")

    def test_macos_firmlink_forget_rebases_to_configured_root_and_hides_hits(self) -> None:
        """Forgetting via /System/Volumes/Data stores configured root in front and hides hits."""
        nfd_dir = unicodedata.normalize("NFD", "caf\u00e9")
        nfc_dir = unicodedata.normalize("NFC", "caf\u00e9")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            home = Path(env["HOME"])
            proj = home / "proj"
            accent_dir = proj / nfd_dir
            accent_dir.mkdir(parents=True)
            (accent_dir / "secret.md").write_text("c1_firmlink_secret_needle\n", encoding="utf-8")
            (proj / "stay.md").write_text("c1_firmlink_stay_needle\n", encoding="utf-8")

            with mock.patch.dict(os.environ, env), _simulated_macos_fs(base) as firmlink:
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(proj)]),
                        0,
                    )
                cfg = config.load_config()
                assert cfg is not None
                stored_root = cfg["sources"][0]["root"]
                firm_target = firmlink / "Users" / "alice" / "proj" / nfc_dir
                rc, payload, _ = self._run_forget(firm_target)
                self.assertEqual(rc, 0)
                expected_stored = os.path.join(stored_root, nfd_dir)
                self.assertEqual(payload["forgotten"], expected_stored)
                self.assertEqual(payload["purged"], 1)
                self.assertEqual(
                    policy.load_forgotten(config.data_dir()),
                    frozenset({expected_stored}),
                )
                self.assertEqual(self._count("c1_firmlink_secret_needle", cfg), 0)
                self.assertEqual(self._count("c1_firmlink_stay_needle", cfg), 1)
                raw_db = (config.data_dir() / "index.db").read_bytes()
                self.assertNotIn(b"c1_firmlink_secret_needle", raw_db)

                secret_path = os.path.join(stored_root, nfd_dir, "secret.md")
                matcher_nfc = policy.ForgottenMatcher({os.path.join(stored_root, nfc_dir)})
                self.assertTrue(matcher_nfc.matches(secret_path, already_real=True))
                matcher_firm = policy.ForgottenMatcher({str(firm_target)})
                self.assertTrue(matcher_firm.matches(secret_path, already_real=True))

    def test_forget_reports_existing_path_not_in_index_in_one_sentence(self) -> None:
        """When a forgotten path exists on disk but had nothing indexed, forget says so clearly."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            home = Path(env["HOME"])
            proj = home / "proj"
            proj.mkdir()
            (proj / "indexed.md").write_text("c1_indexed_doc\n", encoding="utf-8")
            unindexed = home / "outside_existing"
            unindexed.mkdir()
            (unindexed / "note.md").write_text("not in index\n", encoding="utf-8")

            with mock.patch.dict(os.environ, env):
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(proj)]),
                        0,
                    )
                rc, payload, err_text = self._run_forget(unindexed)
                self.assertEqual(rc, 0)
                self.assertTrue(payload["exists"])
                self.assertEqual(payload["purged"], 0)
                self.assertIn("note", payload)
                err_lines = [ln for ln in err_text.splitlines() if ln.strip()]
                self.assertEqual(len(err_lines), 1)
                self.assertIn("nothing", err_lines[0].lower())
                self.assertIn("index", err_lines[0].lower())

    def test_linux_distinct_nfc_and_nfd_folders_stay_separate(self) -> None:
        """On Linux, two folders differing only in NFC vs NFD remain two separate folders."""
        nfc_name = unicodedata.normalize("NFC", "caf\u00e9")
        nfd_name = unicodedata.normalize("NFD", "caf\u00e9")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            home = Path(env["HOME"])
            proj = home / "proj"
            nfc_dir = proj / nfc_name
            nfd_dir = proj / nfd_name
            nfc_dir.mkdir(parents=True)
            nfd_dir.mkdir(parents=True, exist_ok=True)
            if os.path.samefile(nfc_dir, nfd_dir):
                self.skipTest("filesystem folds NFC and NFD into one directory")

            (nfc_dir / "a.md").write_text("linux_nfc_only_needle\n", encoding="utf-8")
            (nfd_dir / "b.md").write_text("linux_nfd_only_needle\n", encoding="utf-8")

            with mock.patch.dict(os.environ, env):
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(proj)]),
                        0,
                    )
                cfg = config.load_config()
                assert cfg is not None
                self.assertEqual(self._count("linux_nfc_only_needle", cfg), 1)
                self.assertEqual(self._count("linux_nfd_only_needle", cfg), 1)

                rc, _, _ = self._run_forget(nfc_dir)
                self.assertEqual(rc, 0)
                self.assertEqual(self._count("linux_nfc_only_needle", cfg), 0)
                self.assertEqual(self._count("linux_nfd_only_needle", cfg), 1)

                writer.reindex(config.data_dir(), cfg)
                self.assertEqual(self._count("linux_nfc_only_needle", cfg), 0)
                self.assertEqual(self._count("linux_nfd_only_needle", cfg), 1)


if __name__ == "__main__":
    unittest.main()
