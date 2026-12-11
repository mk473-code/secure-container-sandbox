#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$SCRIPT_DIR/scs-phase2-common.sh"
assert_trusted_inputs
find "$SCS_LOG_DIR" -type f -name '*.log' -mtime +14 -size +0 -print -delete 2>/dev/null || true
find "$SCS_RUNTIME_ROOT/monitoring/r2/logs" -type f -name '*.log' -mtime +14 -size +0 -print -delete 2>/dev/null || true
