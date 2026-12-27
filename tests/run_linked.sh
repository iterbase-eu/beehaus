#!/bin/sh
# Run the full Beehaus test suite with TMPDIR pointing through a symbolic link.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
outer=$(mktemp -d "${TMPDIR:-/tmp}/beehaus-linked-XXXXXX")
cleanup() {
    rm -rf "$outer"
}
trap cleanup EXIT INT TERM

real_tmp="$outer/Real_Tmp"
link_tmp="$outer/Link_Tmp"
mkdir -p "$real_tmp"
ln -s "$real_tmp" "$link_tmp"

cd "$repo_root"
TMPDIR="$link_tmp" python3 -m unittest discover -s tests "$@"
