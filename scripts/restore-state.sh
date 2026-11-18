#!/usr/bin/env bash
#
# restore-state.sh — restore platform state from a backup-state.sh archive.
#
# Usage:
#   ./scripts/restore-state.sh ARCHIVE [--into DIR] [--dry-run]
#
# Arguments:
#   ARCHIVE      Path to a sandbox-state-*.tar.gz written by backup-state.sh.
#
# Options:
#   --into DIR   Directory to restore into (default: repo root). The
#                archive's relative paths (monitoring/...) are recreated
#                under this directory.
#   --dry-run    List what would be restored; write nothing.
#
# Safety:
#   * Existing files are NOT overwritten unless --force is given.
#   * The archive is extracted with --warning=no-unknown-keyword and any
#     absolute paths or '..' members are rejected before extraction.
#
# Environment:
#   STATE_ROOT   Override the repo root (testing).
#
set -euo pipefail

ROOT="${STATE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
ARCHIVE=""
INTO=""
DRY=0
FORCE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --into) INTO="${2:?'--into needs a directory'}"; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        --force) FORCE=1; shift ;;
        -*) echo "usage: $0 ARCHIVE [--into DIR] [--dry-run] [--force]" >&2; exit 2 ;;
        *)
            if [ -z "$ARCHIVE" ]; then ARCHIVE="$1"; shift
            else echo "usage: $0 ARCHIVE [--into DIR] [--dry-run] [--force]" >&2; exit 2
            fi
            ;;
    esac
done

if [ -z "$ARCHIVE" ]; then
    echo "usage: $0 ARCHIVE [--into DIR] [--dry-run] [--force]" >&2
    exit 2
fi
if [ ! -f "$ARCHIVE" ]; then
    echo "[restore] archive not found: $ARCHIVE" >&2
    exit 1
fi
INTO="${INTO:-$ROOT}"

# MSYS/Git Bash: GNU tar treats "C:/..." as a remote host (host:file
# syntax). Normalize Windows-style paths to /c/... when cygpath exists.
if command -v cygpath >/dev/null 2>&1; then
    ROOT="$(cygpath -u "$ROOT")"
    ARCHIVE="$(cygpath -u "$ARCHIVE")"
    INTO="$(cygpath -u "$INTO")"
fi

# Reject archives with absolute paths or parent traversal before touching disk.
if tar -tzf "$ARCHIVE" | grep -qE '^/|(^|/)\.\.(/|$)'; then
    echo "[restore] archive contains unsafe paths (absolute or '..'); refusing." >&2
    exit 1
fi

if [ "$DRY" = "1" ]; then
    echo "[restore] DRY RUN - would extract into $INTO:"
    tar -tzf "$ARCHIVE"
    exit 0
fi

# Overwrite protection: list members that already exist under INTO.
conflicts=0
while read -r member; do
    case "$member" in */) continue ;; esac
    if [ -e "$INTO/$member" ]; then
        echo "[restore] exists: $INTO/$member" >&2
        conflicts=$((conflicts + 1))
    fi
done < <(tar -tzf "$ARCHIVE")

if [ "$conflicts" -gt 0 ] && [ "$FORCE" != "1" ]; then
    echo "[restore] $conflicts existing file(s) would be overwritten; re-run with --force to allow." >&2
    exit 1
fi

mkdir -p "$INTO"
tar -xzf "$ARCHIVE" -C "$INTO"
echo "[restore] extracted $ARCHIVE into $INTO"

