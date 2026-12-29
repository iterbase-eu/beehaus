"""Only names that look like a place for secrets are left out, not ordinary words that contain a part of them."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import config, sources

ORDINARY = (
    "android_build.md",
    "valid_ports.yaml",
    "grid_layout.md",
    "user_id_map.md",
    "prod.environment.md",
    "api.keynote.md",
)
SECRET = (
    "id_rsa.txt",
    "id_work.txt",
    "old_id_rsa.txt",
    "backup-id_ed25519.txt",
    ".env.txt",
    ".envrc.txt",
    "prod.env.txt",
    "prod.envs.yaml",
    "app.env2.txt",
    "app.envfile.txt",
    "server.key.txt",
    "server.keys2.txt",
    "ca.pem.txt",
    "credentials.md",
    "aws-credentials.md",
    "my-secrets.md",
    "auth.json",
    "authorized_keys.txt",
)


class NamesTest(unittest.TestCase):
    def test_ordinary_names_are_indexed_and_secret_ones_are_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            notes = Path(tmp).resolve() / "notes"
            notes.mkdir()
            for name in ORDINARY + SECRET:
                (notes / name).write_text("text", encoding="utf-8")
                (notes / name.upper()).write_text("text", encoding="utf-8")
            source = sources.make_folder_source(notes)
            paths, _ = sources.walk_source(source, config.default_config([source]))
            self.assertEqual({path.name.lower() for path in paths}, set(ORDINARY))


if __name__ == "__main__":
    unittest.main()
