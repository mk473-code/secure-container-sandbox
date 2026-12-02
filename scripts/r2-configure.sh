#!/usr/bin/env bash
#
# Secure Cloudflare R2 credential entry (Git Bash / Linux).
#
# Values are read without echoing the secret, written only to the
# gitignored local file monitoring/r2/r2.env, and never printed.
#
# Usage (from the repository root):
#   ./scripts/r2-configure.sh

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG_DIR="$ROOT/monitoring/r2"
CONFIG_FILE="$CONFIG_DIR/r2.env"

umask 077
mkdir -p "$CONFIG_DIR"

echo "Cloudflare R2 credential setup"
echo "The secret input is hidden. The file is gitignored: $CONFIG_FILE"
echo

read -r -p "R2 S3 endpoint (https://<account-id>.r2.cloudflarestorage.com): " ENDPOINT
if [ -z "${ENDPOINT:-}" ]; then
    echo "Endpoint is required." >&2
    exit 1
fi
if ! printf '%s' "$ENDPOINT" | grep -Eq '^https://[a-f0-9]{32}\.r2\.cloudflarestorage\.com/?$'; then
    echo "WARNING: endpoint is not the expected account-level R2 S3 endpoint." >&2
    read -r -p "Continue anyway? (type yes): " CONFIRM
    [ "$CONFIRM" = "yes" ] || exit 1
fi

read -r -p "R2 Access Key ID: " ACCESS
read -r -s -p "R2 Secret Access Key: " SECRET
echo
if [ -z "${ACCESS:-}" ] || [ -z "${SECRET:-}" ]; then
    echo "Both credential values are required." >&2
    exit 1
fi

TMP_FILE="$(mktemp "$CONFIG_DIR/.r2.env.XXXXXX")"
trap 'rm -f "$TMP_FILE"' EXIT

{
    echo "# Cloudflare R2 credentials - LOCAL ONLY. Gitignored; never commit."
    echo "# Bucket: secure-container-evidence (private). Region: auto."
    echo "R2_ENDPOINT=$ENDPOINT"
    echo "R2_ACCESS_KEY_ID=$ACCESS"
    echo "R2_SECRET_ACCESS_KEY=$SECRET"
    echo "R2_BUCKET=secure-container-evidence"
    echo "R2_REGION=auto"
    echo "SCS_R2_ENABLED=1"
    echo "SCS_R2_INTERVAL_SECONDS=60"
} > "$TMP_FILE"

chmod 600 "$TMP_FILE"
mv -f "$TMP_FILE" "$CONFIG_FILE"
trap - EXIT
unset ACCESS SECRET

echo
echo "Configuration written to: $CONFIG_FILE"
echo "Verify with: python -m r2_archive config"
echo "Then run:    python -m r2_archive status --probe"
