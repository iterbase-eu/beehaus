"""Remove what https://beehaus.dev/install.sh wrote, using the list that it keeps."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

APP_FOLDER_NAME = "beehaus-app"
LIST_NAME = "installed.json"
LAUNCHER_MARK = "https://beehaus.dev/install.sh"


def script_install(package_file: str = __file__) -> dict[str, Any] | None:
    """Return folder, launcher and list if install.sh put this running package here, else None."""
    app = Path(os.path.abspath(package_file)).parents[2]
    if app.name != APP_FOLDER_NAME:
        return None
    try:
        listed = json.loads((app / LIST_NAME).read_text(encoding="utf-8"))
        files = [str(path) for path in listed["files"]]
        folders = [str(path) for path in listed["folders"]]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    outside = [path for path in files if not path.startswith(f"{app}{os.sep}")]
    launcher = next((path for path in outside if _is_our_launcher(path, app)), None)
    return {"app": str(app), "launcher": launcher, "files": files, "folders": folders}


def _is_our_launcher(path: str, app: Path) -> bool:
    """True for the command that install.sh wrote for this app folder, false for a link or another program."""
    try:
        if os.path.basename(path) != "beehaus" or os.path.islink(path):
            return False
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return LAUNCHER_MARK in text and str(app).replace("'", "'\"'\"'") in text


def remove_script_install(found: dict[str, Any]) -> list[str]:
    """Delete the listed files one by one, then the folders that are empty. Return what could not go."""
    app = found["app"]
    inside = [path for path in found["files"] if path.startswith(app + os.sep) and ".." not in Path(path).parts]
    problems: list[str] = []
    for path in [*inside, found["launcher"], os.path.join(app, LIST_NAME)]:
        if path is None:
            continue
        for name in (path, path + ".part"):
            try:
                os.unlink(name)
            except FileNotFoundError:
                pass
            except OSError as err:
                problems.append(f"{name}: {err.strerror or err}")
    # Deepest first. rmdir only takes an empty folder, so everything else stays.
    for folder in sorted({*found["folders"], app}, reverse=True):
        try:
            os.rmdir(folder)
        except OSError:
            pass
    if os.path.isdir(app) and not problems:
        problems.append(f"{app}: other files are in it")
    return problems
