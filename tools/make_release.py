#!/usr/bin/env python3
"""Build beehaus-<version>.tar.gz and write its version and SHA-256 into install.sh.

    python3 tools/make_release.py [folder]      (default folder: dist)

The archive holds the package, tools/launcher.sh, LICENSE, NOTICE, and the Gemini CLI
extension files (gemini-extension.json, its context note, skills/search/SKILL.md, and
scripts/beehaus.sh). The same files always give the same bytes: names are sorted,
times, owners and modes are fixed.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

PLUGIN_VERSION_FILES = (
    ".claude-plugin/plugin.json",
    ".claude-plugin/marketplace.json",
    "gemini-extension.json",
    "plugin.json",
)


def read_version(root: Path = REPO_ROOT) -> str:
    """Return the version of the package, and stop if pyproject.toml names another one."""
    found = []
    for name, key in (("src/beehaus/__init__.py", "__version__"), ("pyproject.toml", "version")):
        text = (root / name).read_text(encoding="utf-8")
        match = re.search(rf'^{key} = "([0-9][0-9A-Za-z.]*)"$', text, re.MULTILINE)
        if match is None:
            raise SystemExit(f"No version in {name}.")
        found.append(match.group(1))
    if found[0] != found[1]:
        raise SystemExit(f"The package says {found[0]}, but pyproject.toml says {found[1]}.")
    return found[0]


EXECUTABLE_ARCHIVE_FILES = frozenset({"scripts/beehaus.sh"})


def release_files(root: Path = REPO_ROOT) -> dict[str, bytes]:
    """Return the content of the archive by name."""
    package = root / "src" / "beehaus"
    files = {
        f"beehaus/{path.relative_to(package).as_posix()}": path.read_bytes() for path in package.rglob("*.py")
    }
    files["launcher.sh"] = (root / "tools" / "launcher.sh").read_bytes()
    for name in ("LICENSE", "NOTICE", "gemini-extension.json", "skills/search/SKILL.md", "scripts/beehaus.sh"):
        files[name] = (root / name).read_bytes()
    gemini_meta = json.loads(files["gemini-extension.json"].decode("utf-8"))
    context_file = gemini_meta.get("contextFileName")
    if isinstance(context_file, str) and context_file:
        files[context_file] = (root / context_file).read_bytes()
    return files


def _gzip(data: bytes) -> bytes:
    """Compress without a time or a file name, with the same header on every system."""
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    body = packer.compress(data) + packer.flush()
    end = zlib.crc32(data).to_bytes(4, "little") + (len(data) & 0xFFFFFFFF).to_bytes(4, "little")
    return b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff" + body + end


def build_archive(files: dict[str, bytes], version: str) -> bytes:
    """Return the bytes of the tar.gz with everything below beehaus-<version>/."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(files):
            info = tarfile.TarInfo(f"beehaus-{version}/{name}")
            info.size = len(files[name])
            info.mode = 0o755 if name in EXECUTABLE_ARCHIVE_FILES else 0o644
            tar.addfile(info, io.BytesIO(files[name]))
    return _gzip(out.getvalue())


def stamp_script(text: str, version: str, sha256: str) -> str:
    """Return install.sh with this version and this SHA-256."""
    for key, value in (("version", version), ("sha256", sha256)):
        text, count = re.subn(rf"^{key}=\S+$", f"{key}={value}", text, flags=re.MULTILINE)
        if count != 1:
            raise SystemExit(f"install.sh must have exactly one line that starts with {key}=")
    return text


def stamp_plugin_manifests(version: str, root: Path = REPO_ROOT) -> list[Path]:
    """Write version into every plugin and marketplace manifest under root."""
    updated: list[Path] = []
    for rel in PLUGIN_VERSION_FILES:
        path = root / rel
        if not path.is_file():
            raise SystemExit(f"Missing plugin manifest: {rel}")
        data = json.loads(path.read_text(encoding="utf-8"))
        changed = False
        if "version" in data:
            data["version"] = version
            changed = True
        if isinstance(data.get("metadata"), dict) and "version" in data["metadata"]:
            data["metadata"]["version"] = version
            changed = True
        if isinstance(data.get("plugins"), list):
            for entry in data["plugins"]:
                if isinstance(entry, dict) and "version" in entry:
                    entry["version"] = version
                    changed = True
        if not changed:
            raise SystemExit(f"No version field found in {rel}")
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        updated.append(path)
    return updated


def main(argv: list[str]) -> int:
    version = read_version()
    stamp_plugin_manifests(version)  # first, because the archive holds one of them
    archive = build_archive(release_files(), version)
    sha256 = hashlib.sha256(archive).hexdigest()
    folder = Path(argv[0]) if argv else REPO_ROOT / "dist"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"beehaus-{version}.tar.gz"
    target.write_bytes(archive)
    script = REPO_ROOT / "install.sh"
    script.write_text(stamp_script(script.read_text(encoding="utf-8"), version, sha256), encoding="utf-8")
    print(f"{sha256}  {target} ({len(archive):,} bytes)")
    print("Version and SHA-256 are in install.sh; version is in plugin manifests.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
