#!/usr/bin/env bash
#
# backup-state.sh — disaster-recovery backup for the Secure Container Sandbox.
#
# Creates a timestamped tar.gz archive of all runtime state the platform
# produces locally:
#   monitoring/alerts/     alert log (JSON lines)
#   monitoring/incidents/  incident records
#   monitoring/reports/    investigation reports
#   monitoring/analysis/   AI analysis output
#   monitoring/collector.watermark (stream resume marker, if present)
#   monitoring/workload-config.json (if present)
#
# Backups are LOCAL ONLY. Nothing is uploaded anywhere; off-host copies
# are the operator's job (e.g. stage 21 sync schedule, once configured).
#
# Usage:
#   ./scripts/backup-state.sh [--dest DIR]
#
# Options:
#   --dest DIR   Directory to write the archive into
#                (default: <repo>/backups). Created if missing.
#
# Environment:
#   STATE_ROOT   Override the repo root used to locate state (testing).
#
set -euo pipefail

ROOT="${STATE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
DEST="$ROOT/backups"

while [ $# -gt 0 ]; do
    case "$1" in
        --dest)
            DEST="${2:?'--dest needs a directory'}"
            shift 2
            ;;
        *)
            echo "usage: $0 [--dest DIR]" >&2
            exit 2
            ;;
    esac
done

# MSYS/Git Bash: GNU tar treats "C:/..." as a remote host (host:file
# syntax). Normalize Windows-style paths to /c/... when cygpath exists.
if command -v cygpath >/dev/null 2>&1; then
    ROOT="$(cygpath -u "$ROOT")"
    DEST="$(cygpath -u "$DEST")"
fi

mkdir -p "$DEST"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="$DEST/sandbox-state-$STAMP.tar.gz"
MANIFEST="$DEST/sandbox-state-$STAMP.manifest.txt"

# Collect the paths that exist; missing pieces are not an error (a fresh
# install simply has less state).
items=()
for p in \
    monitoring/alerts \
    monitoring/incidents \
    monitoring/reports \
    monitoring/analysis \
    monitoring/collector.watermark \
    monitoring/workload-config.json
do
    [ -e "$ROOT/$p" ] && items+=("$p")
done

if [ "${#items[@]}" -eq 0 ]; then
    echo "[backup] no state found under $ROOT - nothing to back up." >&2
    exit 1
fi

(
    cd "$ROOT"
    tar -czf "$ARCHIVE" "${items[@]}"
)

# Manifest: one "size sha256 relpath" line per archived file, so a restore
# can be audited without extracting.
(
    cd "$ROOT"
    for p in "${items[@]}"; do
        if [ -d "$p" ]; then
            find "$p" -type f
        else
            echo "$p"
        fi
    done | sort | while read -r f; do
        sz=$(wc -c < "$f" | tr -d ' ')
        if command -v sha256sum >/dev/null 2>&1; then
            sum=$(sha256sum "$f" | awk '{print $1}')
        else
            sum=$(shasum -a 256 "$f" | awk '{print $1}')
        fi
        echo "$sz $sum $f"
    done
) > "$MANIFEST"

# Verify the archive is readable and lists every manifest entry.
count_manifest=$(wc -l < "$MANIFEST" | tr -d ' ')
count_archive=$(tar -tzf "$ARCHIVE" | grep -v '/$' | wc -l | tr -d ' ')
if [ "$count_manifest" != "$count_archive" ]; then
    echo "[backup] verification FAILED: manifest has $count_manifest files, archive has $count_archive." >&2
    rm -f "$ARCHIVE" "$MANIFEST"
    exit 1
fi

echo "[backup] wrote $ARCHIVE"
echo "[backup] manifest $MANIFEST ($count_manifest files, verified)"

