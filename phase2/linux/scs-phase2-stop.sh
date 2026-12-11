#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Deployment overrides (protected native config). Keeps repo defaults safe.
SCS_STARTUP_ENV="${SCS_STARTUP_ENV:-/etc/scs-phase2/startup.env}"
if [ -f "$SCS_STARTUP_ENV" ]; then
  # shellcheck disable=SC1090
  set -a; . "$SCS_STARTUP_ENV"; set +a
fi
# shellcheck source=/dev/null
. "$SCRIPT_DIR/scs-phase2-common.sh"
assert_trusted_inputs

require_cmd "$SCS_DOCKER_BIN"
require_cmd flock

# Ensure protected runtime/lock dirs exist before lock acquisition.
ensure_runtime_layout
LOCK_FILE="$SCS_LOCK_DIR/startup.lock"
exec 9>"$LOCK_FILE"
flock -n 9 || log "warning: startup lock busy during stop"

main() {
  ensure_runtime_layout
  log "shutdown_begin project=$SCS_PROJECT_NAME"
  # Stop only project containers; do not touch unrelated containers/networks/tables.
  docker_compose stop management sandbox_proxy sandbox >/dev/null 2>&1 || true
  log "shutdown_ok"
}

main "$@"
