#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$SCRIPT_DIR/scs-phase2-common.sh"
assert_trusted_inputs

require_cmd "$SCS_DOCKER_BIN"
require_cmd flock

LOCK_FILE="$SCS_LOCK_DIR/watchdog.lock"
exec 9>"$LOCK_FILE"
flock -n 9 || { log "watchdog_skip lock_active"; exit 0; }

MAX_RETRIES="${SCS_WATCHDOG_MAX_RETRIES:-2}"
BACKOFF_SECONDS="${SCS_WATCHDOG_BACKOFF_SECONDS:-10}"
STATE_FILE="$SCS_RUNTIME_ROOT/monitoring/phase2/watchdog-state.json"

record_state() {
  local service="$1" status="$2" action="$3" detail="$4"
  python3 - "$STATE_FILE" "$service" "$status" "$action" "$detail" <<'PY'
import json, os, sys, time
path, service, status, action, detail = sys.argv[1:6]
os.makedirs(os.path.dirname(path), exist_ok=True)
state = {}
if os.path.exists(path):
    try:
        state = json.load(open(path))
    except Exception:
        state = {}
state.setdefault("services", {})[service] = {
    "status": status, "action": action, "detail": detail,
    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
}
state["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f: json.dump(state, f, indent=2, sort_keys=True)
os.replace(tmp, path)
os.chmod(path, 0o600)
PY
}

write_runtime_status_snapshot() {
  "$SCRIPT_DIR/scs-phase2-status-publisher.sh"
}

recover_service() {
  local svc="$1" container="$2" attempt=1
  while [ "$attempt" -le "$MAX_RETRIES" ]; do
    log "watchdog_recover_attempt service=$svc container=$container attempt=$attempt"
    if docker_compose up -d --no-build --no-recreate --pull never "$svc" >/dev/null 2>&1; then
      if wait_healthy "$container" 45; then
        record_state "$svc" "healthy" "recovered" "attempt=$attempt"
        log "watchdog_recovered service=$svc"
        return 0
      fi
    fi
    record_state "$svc" "unhealthy" "retry_wait" "attempt=$attempt"
    sleep "$BACKOFF_SECONDS"
    attempt=$((attempt+1))
  done
  record_state "$svc" "unhealthy" "failed" "max_retries=$MAX_RETRIES"
  log "watchdog_failed service=$svc max_retries=$MAX_RETRIES"
  return 1
}

check_one() {
  local svc="$1" container="$2" status
  status="$(container_health "$container")"
  if [ "$status" = "healthy" ] || [ "$status" = "running" ]; then
    record_state "$svc" "$status" "none" "ok"
    log "watchdog_ok service=$svc status=$status"
    return 0
  fi
  log "watchdog_gap service=$svc status=${status:-missing}"
  record_state "$svc" "${status:-missing}" "gap_detected" "detected_gap"
  if [ "${SCS_WATCHDOG_ALLOW_RECOVERY:-0}" = "1" ]; then
    record_state "$svc" "${status:-missing}" "recover" "detected_gap"
    recover_service "$svc" "$container"
  else
    log "watchdog_recovery_disabled service=$svc"
    return 1
  fi
}

main() {
  ensure_runtime_layout
  # Ensure firewall still present before recovery actions.
  "$SCRIPT_DIR/scs-phase2-firewall.sh" >/dev/null
  local rc=0
  check_one sandbox "$SCS_SANDBOX_CONTAINER" || rc=1
  check_one sandbox_proxy "$SCS_PROXY_CONTAINER" || rc=1
  check_one management "$SCS_MANAGEMENT_CONTAINER" || rc=1
  write_runtime_status_snapshot || log "runtime_status_snapshot_failed"
  exit "$rc"
}

main "$@"
