#!/usr/bin/env bash
set -euo pipefail
# Create encrypted portable backup (memory card). Excludes caches/temp/secrets plaintext.
DEST_DIR="${1:?destination dir (e.g. /media/user/SCSDRIVE)}"
TS=$(date -u +%Y%m%dT%H%M%SZ)
WORK=$(mktemp -d)
OUT="$DEST_DIR/scs-phase2-backup-$TS.tar.gz.enc"
MAN="$DEST_DIR/scs-phase2-backup-$TS.SHA256SUMS"
ROOT="${SRC_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"

tar -C "$ROOT" --exclude='__pycache__' --exclude='.pytest_cache' --exclude='.venv' --exclude='tmp_test_tracee' --exclude='*.log'   --exclude='monitoring/phase2/*.db' --exclude='monitoring/r2/r2.env' --exclude='.env'   -czf "$WORK/payload.tar.gz" .

# Encrypt (operator provides passphrase interactively)
openssl enc -aes-256-cbc -pbkdf2 -salt -in "$WORK/payload.tar.gz" -out "$OUT"
sha256sum "$OUT" > "$MAN"
rm -rf "$WORK"
echo "Backup: $OUT"
echo "Manifest: $MAN"
echo "NOTE: auth DB and r2.env excluded from plaintext backup; back them up separately via encrypted channel if needed."
