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

# Ensure protected runtime/lock dirs exist before lock acquisition (safe on clean boot).
ensure_runtime_layout
LOCK_FILE="$SCS_LOCK_DIR/startup.lock"
exec 9>"$LOCK_FILE"
flock -n 9 || die "startup already in progress (lock: $LOCK_FILE)"

SCS_RECOVERY_ENV="${SCS_RECOVERY_ENV:-/etc/scs-phase2/recovery.env}"
SCS_TRACEE_IMAGE="${SCS_TRACEE_IMAGE:-aquasec/tracee:0.24.1}"
SCS_TRACEE_CONTAINER_NAME="${SCS_TRACEE_CONTAINER_NAME:-scs-phase2-tracee}"

load_recovery_env() {
  if [ -f "$SCS_RECOVERY_ENV" ]; then
    # shellcheck disable=SC1090
    set -a; . "$SCS_RECOVERY_ENV"; set +a
  fi
}

ensure_tracee_scoped() {
  load_recovery_env
  local sandbox_id expected_image
  sandbox_id="$($SCS_DOCKER_BIN inspect --format '{{.Id}}' "$SCS_SANDBOX_CONTAINER" 2>/dev/null || true)"
  [ -n "$sandbox_id" ] || die "sandbox_id_unavailable_for_tracee_scope"
  expected_image="${SCS_TRACEE_IMAGE_ID:-${SCS_TRACEE_EXPECTED_IMAGE_ID:-}}"
  # If tracee running and already scoped to current sandbox, keep it.
  if "$SCS_DOCKER_BIN" inspect "$SCS_TRACEE_CONTAINER_NAME" >/dev/null 2>&1; then
    local running args
    running="$($SCS_DOCKER_BIN inspect --format '{{.State.Running}}' "$SCS_TRACEE_CONTAINER_NAME" 2>/dev/null || echo false)"
    args="$($SCS_DOCKER_BIN inspect --format '{{join .Config.Cmd " "}}' "$SCS_TRACEE_CONTAINER_NAME" 2>/dev/null || true)"
    if [ "$running" = "true" ] && echo "$args" | grep -q "container=${sandbox_id}"; then
      log "tracee_ok current_scope=$sandbox_id"
      return 0
    fi
    log "tracee_rescope_required current_sandbox=$sandbox_id"
    "$SCS_DOCKER_BIN" rm -f "$SCS_TRACEE_CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  # Create tracee scoped to current sandbox. Use pinned local image; never pull.
  local image_ref="$SCS_TRACEE_IMAGE"
  if [ -n "$expected_image" ]; then
    # prefer local image id when available
    if "$SCS_DOCKER_BIN" image inspect "$expected_image" >/dev/null 2>&1; then
      image_ref="$expected_image"
    fi
  fi
  "$SCS_DOCKER_BIN" run -d --name "$SCS_TRACEE_CONTAINER_NAME" \
    --privileged --pid=host --cgroupns host --network=none \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
    -v /var/run/docker.sock:/var/run/docker.sock:ro \
    -v /etc/os-release:/etc/os-release-host:ro \
    "$image_ref" \
    --scope "container=${sandbox_id}" \
    --containers enrich=true \
    --containers sockets.docker=/var/run/docker.sock \
    --events sched_process_exec,security_file_open,openat,openat2,security_socket_connect,net_tcp_connect,commit_creds,setuid,setgid,setresuid \
    --output json \
    --server http-address=:3366 \
    --server healthz >/dev/null
  wait_healthy "$SCS_TRACEE_CONTAINER_NAME" "$SCS_HEALTH_TIMEOUT" || log "tracee_health_check_not_healthy (continuing; monitor will report)"
  log "tracee_started scope=$sandbox_id image=$image_ref"
}

restore_timers() {
  # Keep destructive response disabled. Restore monitoring/status publishing automatically.
  systemctl enable --now scs-phase2-tracee-monitor.timer >/dev/null 2>&1 || log "warn: enable tracee-monitor.timer failed"
  systemctl enable --now scs-phase2-status-publisher.timer >/dev/null 2>&1 || log "warn: enable status-publisher.timer failed"
  # R2 sync: enable only if existing config is present.
  if [ -f /etc/scs-phase2/r2.env ] && systemctl list-unit-files | grep -q '^scs-phase2-r2-sync.timer'; then
    systemctl enable --now scs-phase2-r2-sync.timer >/dev/null 2>&1 || log "warn: enable r2-sync.timer failed"
  else
    log "r2_sync_timer_skipped reason=not_configured_or_not_installed"
  fi
  # Ensure destructive response remains disabled.
  systemctl disable --now scs-phase2-response-producer.timer scs-phase2-response-dispatcher.timer >/dev/null 2>&1 || true
}

main() {
  ensure_runtime_layout
  log "startup_begin project=$SCS_PROJECT_NAME"

  # Ensure networks exist without starting sandbox before firewall.
  docker_compose up --no-start --no-build --pull never sandbox sandbox_proxy management >/dev/null

  # Firewall must be installed before sandbox starts.
  "$SCRIPT_DIR/scs-phase2-firewall.sh"

  # Start in dependency order with bounded health checks.
  docker_compose up -d --no-build --no-recreate --pull never sandbox >/dev/null
  wait_healthy "$SCS_SANDBOX_CONTAINER" "$SCS_HEALTH_TIMEOUT" || die "sandbox unhealthy"

  docker_compose up -d --no-build --no-recreate --pull never sandbox_proxy >/dev/null
  wait_healthy "$SCS_PROXY_CONTAINER" "$SCS_HEALTH_TIMEOUT" || die "sandbox_proxy unhealthy"

  docker_compose up -d --no-build --no-recreate --pull never management >/dev/null
  wait_healthy "$SCS_MANAGEMENT_CONTAINER" "$SCS_HEALTH_TIMEOUT" || die "management unhealthy"

  # Start/ensure Tracee scoped to the current sandbox ID (after sandbox is healthy).
  ensure_tracee_scoped

  # Write trusted runtime status snapshot for management (read-only mount in container).
  "$SCRIPT_DIR/scs-phase2-status-publisher.sh" || log "status_snapshot_publish_failed"

  # Restore monitoring/status publishing and existing R2 sync automatically.
  restore_timers

  log "startup_ok"
}

main "$@"
