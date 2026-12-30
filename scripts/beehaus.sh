#!/bin/sh
# Starts Beehaus from a plugin folder.
set -eu

script="$0"
case "$script" in
    */*) ;;
    *)
        found=$(command -v -- "$script" 2>/dev/null || true)
        if [ -n "$found" ]; then
            script="$found"
        fi
        ;;
esac

hops=0
while [ -L "$script" ] && [ "$hops" -lt 40 ]; do
    link=$(readlink "$script")
    case "$link" in
        /*) script="$link" ;;
        *) script="$(dirname "$script")/$link" ;;
    esac
    hops=$((hops + 1))
done

script_dir=$(CDPATH='' cd -- "$(dirname "$script")" && pwd -P)
plugin_root=$(CDPATH='' cd -- "$script_dir/.." && pwd -P)
if [ -f "$plugin_root/src/beehaus/__init__.py" ]; then
    app="$plugin_root/src"
else
    app="$plugin_root"
fi
launcher="$script_dir/$(basename "$script")"

# Keep only absolute PATH folders, so that no program comes from the current folder.
clean_path=""
old_ifs=$IFS
IFS=:
set -f
for folder in ${PATH:-}; do
    case "$folder" in
        /*) clean_path="${clean_path:+$clean_path:}$folder" ;;
    esac
done
set +f
IFS=$old_ifs
PATH="${clean_path:-/usr/bin:/bin}"
export PATH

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

python=$(find_python) || {
    echo "beehaus: needs Python 3.9 or newer with SQLite full text search, and found none" >&2
    exit 127
}

exec "$python" -I -B -c \
    "import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module('beehaus', run_name='__main__')" \
    "$app" "--_beehaus-launcher=$launcher" "$@"
