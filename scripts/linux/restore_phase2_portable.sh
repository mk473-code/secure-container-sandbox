#!/usr/bin/env bash
set -euo pipefail
# Restore encrypted portable backup.
ARCHIVE="${1:?encrypted backup file}"; DEST="${2:?restore destination dir}"
sha256sum -c "${ARCHIVE%.tar.gz.enc}.SHA256SUMS"
mkdir -p "$DEST"
openssl enc -d -aes-256-cbc -pbkdf2 -in "$ARCHIVE" -o /tmp/scs-restore.tar.gz
tar -xzf /tmp/scs-restore.tar.gz -C "$DEST"
rm -f /tmp/scs-restore.tar.gz
echo "Restored to $DEST. Restore protected /etc/scs-phase2/*.env secrets manually."
