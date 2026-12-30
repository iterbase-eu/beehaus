#!/bin/sh
# Installs Beehaus (https://beehaus.dev) for you alone, without sudo:
#
#     curl -fsSL https://beehaus.dev/install.sh | sh
#
# 1. It looks for a Python 3.9 or newer on this computer.
# 2. It downloads one file from GitHub and compares its SHA-256 with the one below.
# 3. It writes the program to ~/.local/share/beehaus-app (or below $XDG_DATA_HOME, if you set that)
#    and the command to ~/.local/bin/beehaus. It writes nowhere else.
# 4. It starts "beehaus setup", which asks before it connects anything. BEEHAUS_NO_SETUP=1 skips this.
#
# Run it again to update. "beehaus uninstall" removes everything again.
# Everything is in functions, and only the last line starts them. So half a download does nothing.

version=1.3.0
sha256=79ddce09e84d8d00ee5b4a10b8597b6e18a7f44dce227ff755fb18f1977cef25
url="https://github.com/iterbase-eu/beehaus/releases/download/v$version/beehaus-$version.tar.gz"

say() {
    printf '%s\n' "$*"
}

stop() {
    printf '%s\n' "$@" >&2
    exit 1
}

# Prints the full path of a Python that Beehaus can use: 3.9 or newer, with SQLite's full text search.
find_python() {
    PATH="${PATH:-/bin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin"
    for name in python3 python3.15 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 \
        /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
        found=$(command -v "$name") || continue
        case "$found" in
            /*) ;;
            *) continue ;; # never one from the current folder
        esac
        # On a Mac without developer tools this is no Python. It only opens a window that offers them.
        # shellcheck disable=SC3013 # every sh of macOS knows -ef
        if [ "$(uname -s)" = Darwin ] && [ "$found" -ef /usr/bin/python3 ] &&
            ! xcode-select -p >/dev/null 2>&1; then
            continue
        fi
        "$found" -I -B -c '
import fcntl, hashlib, json, sqlite3, sys, tarfile, zlib
if sys.version_info < (3, 9):
    sys.exit(1)
sqlite3.connect(":memory:").execute("create virtual table t using fts5(x)")
print(sys.executable)' </dev/null 2>/dev/null && return 0
    done
    return 1
}

no_python() {
    need="Beehaus needs Python 3.9 or newer with SQLite full text search, and found none. Nothing was changed."
    sudo="sudo "
    if [ "$(id -u)" = 0 ]; then sudo=""; fi
    if [ "$(uname -s)" = Darwin ]; then
        how="xcode-select --install"
        if command -v brew >/dev/null; then how="brew install python"; fi
    elif command -v python3 >/dev/null; then
        stop "$need" "The python3 here is too old or lacks that search. Install another one next to it, then run this again."
    elif command -v apt >/dev/null; then how="${sudo}apt install python3"
    elif command -v dnf >/dev/null; then how="${sudo}dnf install python3"
    elif command -v pacman >/dev/null; then how="${sudo}pacman -S python"
    elif command -v apk >/dev/null; then how="${sudo}apk add python3"
    else
        stop "$need" "Install python3 with the package manager of your system, then run this again."
    fi
    stop "$need" "Install one with \"$how\", then run this again."
}

# Prints the archive. BEEHAUS_ARCHIVE is the path of a file to take instead of the download.
fetch() {
    if [ -n "${BEEHAUS_ARCHIVE:-}" ]; then
        cat "$BEEHAUS_ARCHIVE"
    elif command -v curl >/dev/null; then
        curl -fsSL "$url"
    else
        wget -q -O - "$url"
    fi
}

# Python code. It gets the archive as input, checks it, and only then writes.
# The command is switched to the new version last, so until then an old version goes on working.
# On Ctrl+C or an error before the switch, it takes back what it wrote.
place='
import hashlib, importlib.util, io, json, os, py_compile, shlex, signal, sys, tarfile

def write(path, content, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".part", "wb") as part:
        part.write(content)
    os.chmod(path + ".part", mode)
    os.replace(path + ".part", path)

def write_list(files):
    write(list_file, json.dumps({"files": sorted(files), "folders": sorted(folders)}, indent=1).encode())

def missing_folders(path):
    while not os.path.isdir(path):
        yield path
        path = os.path.dirname(path)

def remove(files):
    for path in files:
        if os.path.isfile(path) and path.startswith((app + os.sep, launcher)):
            os.remove(path)
    for folder in sorted(folders, reverse=True):
        if os.path.isdir(folder) and not os.listdir(folder):
            os.rmdir(folder)

try:
    version, sha256, app, launcher, settings = sys.argv[1:]
    app = os.path.abspath(app)
    archive = sys.stdin.buffer.read()
    if hashlib.sha256(archive).hexdigest() != sha256:
        sys.exit("The download is incomplete or not the expected file. Nothing was changed.")

    # The list of what this script wrote. Updates and "beehaus uninstall" go by it.
    list_file = os.path.join(app, "installed.json")
    old = {"files": [], "folders": []}
    if os.path.exists(list_file):
        with open(list_file, "rb") as handle:
            old = json.load(handle)

    new = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            name = member.name.split("/", 1)[1]
            new[os.path.join(app, version, name)] = tar.extractfile(member).read()
    script = new.pop(os.path.join(app, version, "launcher.sh")).decode()
    values = {"@APP@": os.path.join(app, version), "@PYTHON@": sys.executable, "@LAUNCHER@": launcher}
    for key, value in values.items():
        script = script.replace(key, shlex.quote(value))
    compiled = {path: importlib.util.cache_from_source(path) for path in new if path.endswith(".py")}

    files = {*new, *compiled.values(), launcher}
    folders = {*old["folders"], *missing_folders(app), *missing_folders(os.path.dirname(launcher))}
    # Setup makes this one if it is missing. On the list, uninstall can take it away again.
    folders.update(missing_folders(os.path.dirname(settings)))
    for path in files:
        if path != launcher:
            folder = os.path.dirname(path)
            while folder.startswith(app + os.sep):
                folders.add(folder)
                folder = os.path.dirname(folder)
    unfinished = {path + ".part" for path in files.union(old["files"], [list_file])}
    try:
        write_list(files.union(old["files"]))
        for path, content in new.items():
            write(path, content)
        for path, target in compiled.items():
            py_compile.compile(path, target, doraise=True)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        write(launcher, script.encode(), 0o755)
    except BaseException:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        remove(unfinished.union(files.difference(old["files"])))
        if old["files"]:
            folders = old["folders"]
            write_list(old["files"])
        else:
            remove([list_file])
        raise
    remove(unfinished.union(old["files"]) - files)
    write_list(files)
except KeyboardInterrupt:
    sys.exit("Stopped. Nothing was changed.")
except OSError as error:
    sys.exit("Could not write the program: {}".format(error))
'

# Another beehaus, for example from uv or pipx, stays as it is.
leave_other() {
    say "Beehaus is already here: $1"
    case "$(readlink "$1" || true) $1" in
        */uv/*) how="Update it with: uv tool upgrade beehaus" ;;
        */pipx/*) how="Update it with: pipx upgrade beehaus" ;;
        *) how="Update it the way you installed it." ;;
    esac
    say "This script did not install it, so it changes nothing. $how"
    exit 0
}

# What this version has to say about the chats here, for example that an agent deletes them.
news() {
    "$launcher" status 2>/dev/null | while IFS= read -r line; do
        case $line in "Warning: "*) say "${line#Warning: }" ;; esac
    done
}

path_hint() {
    case ":$PATH:" in *":$HOME/.local/bin:"*) return ;; esac
    line="export PATH=\"\$HOME/.local/bin:\$PATH\""
    case "${SHELL:-}" in
        */zsh) line="echo '$line' >> ~/.zshrc" ;;
        */bash)
            if [ "$(uname -s)" = Darwin ]; then file=.bash_profile; else file=.bashrc; fi
            line="echo '$line' >> ~/$file"
            ;;
        */fish) line="fish_add_path ~/.local/bin" ;;
        *) line="echo '$line' >> ~/.profile" ;;
    esac
    say ""
    say "To type only beehaus, run this line once and open a new terminal. Your agents do not need it."
    say "  $line"
}

main() {
    set -eu
    case "$(uname -s)" in
        Darwin | Linux) ;;
        *) stop "Beehaus runs on macOS and Linux. It is not there for Windows yet." ;;
    esac
    launcher=$HOME/.local/bin/beehaus
    app=${XDG_DATA_HOME:-$HOME/.local/share}/beehaus-app
    settings=${XDG_CONFIG_HOME:-$HOME/.config}/beehaus

    update=no
    if [ ! -L "$launcher" ] && grep -q "https://beehaus.dev/install.sh" "$launcher" 2>/dev/null; then
        update=yes
    elif [ -e "$launcher" ] || [ -L "$launcher" ]; then
        leave_other "$launcher"
    elif other=$(command -v beehaus); then
        leave_other "$other"
    fi

    python=$(find_python) || no_python
    say "Installing Beehaus $version. It runs on $python"
    fetch | "$python" -I -B -c "$place" "$version" "$sha256" "$app" "$launcher" "$settings"
    say "The program is in $app"
    say "The command is $launcher"

    if [ "$update" = yes ] && [ -f "$settings/config.json" ]; then
        say "Your settings and your index stay as they are. Restart your agents to use this version."
        news
        path_hint
    elif [ "${BEEHAUS_NO_SETUP:-}" != 1 ] && [ -t 1 ] && (: </dev/tty) 2>/dev/null; then
        say ""
        failed=0
        "$launcher" setup </dev/tty || failed=$?
        path_hint
        exit "$failed"
    else
        say "To choose what it may read, run: ~/.local/bin/beehaus setup"
        path_hint
    fi
}

main
