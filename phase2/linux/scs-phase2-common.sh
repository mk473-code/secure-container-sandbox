#!/usr/bin/env bash
set -euo pipefail

SCS_PROJECT_NAME="${SCS_PROJECT_NAME:-scs-phase2}"
SCS_REPO_ROOT="${SCS_REPO_ROOT:-/mnt/c/Final Year Project}"
SCS_COMPOSE_FILE="${SCS_COMPOSE_FILE:-$SCS_REPO_ROOT/docker-compose.phase2.yml}"
SCS_ALLOW_WINDOWS_WRITABLE="${SCS_ALLOW_WINDOWS_WRITABLE:-0}"
SCS_RUNTIME_ROOT="${SCS_RUNTIME_ROOT:-/home/neelakanta/scs-phase2-runtime}"
SCS_STATE_DIR="${SCS_STATE_DIR:-$SCS_RUNTIME_ROOT/monitoring/phase2}"
SCS_STATUS_DIR="${SCS_STATUS_DIR:-$SCS_RUNTIME_ROOT/monitoring/runtime_status}"
SCS_LOG_DIR="${SCS_LOG_DIR:-$SCS_RUNTIME_ROOT/logs}"
SCS_ALERT_LOG="${SCS_ALERT_LOG:-$SCS_RUNTIME_ROOT/monitoring/alerts/alert-log.jsonl}"
SCS_INCIDENT_LOG="${SCS_INCIDENT_LOG:-$SCS_RUNTIME_ROOT/monitoring/incidents/incident-log.jsonl}"
SCS_LOCK_DIR="${SCS_LOCK_DIR:-$SCS_RUNTIME_ROOT/locks}"
SCS_HEALTH_TIMEOUT="${SCS_HEALTH_TIMEOUT:-90}"
SCS_DOCKER_BIN="${SCS_DOCKER_BIN:-/usr/bin/docker}"
SCS_NETWORK_NAME="${SCS_NETWORK_NAME:-${SCS_PROJECT_NAME}_sandbox_internal}"
SCS_NFT_TABLE="${SCS_NFT_TABLE:-scs_phase2_guard}"
SCS_TRACE_CONTAINER="${SCS_TRACE_CONTAINER:-scs-phase2-tracee}"
SCS_SANDBOX_CONTAINER="${SCS_SANDBOX_CONTAINER:-scs-phase2-sandbox}"
SCS_PROXY_CONTAINER="${SCS_PROXY_CONTAINER:-scs-phase2-sandbox-proxy}"
SCS_MANAGEMENT_CONTAINER="${SCS_MANAGEMENT_CONTAINER:-scs-phase2-management}"

umask 077

log() {
  local ts msg
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  msg="$*"
  mkdir -p "$SCS_LOG_DIR" "$SCS_LOCK_DIR"
  printf '%s %s\n' "$ts" "$msg" | tee -a "$SCS_LOG_DIR/startup-orchestrator.log" >&2
}

die() { log "ERROR: $*"; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

assert_trusted_path() {
  local label="$1" path="$2"
  case "$path" in
    /mnt/*|/media/*)
      if [ "${SCS_ALLOW_WINDOWS_WRITABLE:-0}" != "1" ]; then
        die "refusing_windows_writable_${label}: $path (copy to protected Linux path or set SCS_ALLOW_WINDOWS_WRITABLE=1 explicitly)"
      fi
      log "WARN: using windows-writable ${label} because SCS_ALLOW_WINDOWS_WRITABLE=1 path=$path"
      ;;
  esac
}

assert_trusted_inputs() {
  # Scripts must run from protected Linux copy, not /mnt/c.
  assert_trusted_path script_dir "$SCRIPT_DIR"
}

ensure_runtime_layout() {
  mkdir -p "$SCS_RUNTIME_ROOT"/monitoring/{phase2,alerts,incidents,analysis,audit,r2,r2/logs,runtime_status,tracee} \
           "$SCS_RUNTIME_ROOT"/security/reports "$SCS_LOG_DIR" "$SCS_LOCK_DIR"
  chmod 750 "$SCS_RUNTIME_ROOT" "$SCS_RUNTIME_ROOT"/monitoring "$SCS_RUNTIME_ROOT"/monitoring/{phase2,alerts,incidents,analysis,audit,r2,runtime_status,tracee} "$SCS_RUNTIME_ROOT"/security "$SCS_RUNTIME_ROOT"/security/reports "$SCS_LOG_DIR" "$SCS_LOCK_DIR" 2>/dev/null || true
}

docker_compose() {
  assert_trusted_path compose_file "$SCS_COMPOSE_FILE"
  "$SCS_DOCKER_BIN" compose -p "$SCS_PROJECT_NAME" -f "$SCS_COMPOSE_FILE" "$@"
}

container_health() {
  local name="$1"
  "$SCS_DOCKER_BIN" inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$name" 2>/dev/null || true
}

wait_healthy() {
  local name="$1" timeout="${2:-$SCS_HEALTH_TIMEOUT}" start now status
  start=$(date +%s)
  while true; do
    status="$(container_health "$name")"
    if [ "$status" = "healthy" ] || [ "$status" = "running" ]; then
      log "health_ok container=$name status=$status"
      return 0
    fi
    now=$(date +%s)
    if [ $((now - start)) -ge "$timeout" ]; then
      log "health_timeout container=$name status=${status:-missing}"
      return 1
    fi
    sleep 2
  done
}

resolve_bridge() {
  local net="$1" bridge
  bridge="$($SCS_DOCKER_BIN network inspect --format '{{index .Options "com.docker.network.bridge.name"}}' "$net" 2>/dev/null || true)"
  if [ -z "$bridge" ]; then
    local id
    id="$($SCS_DOCKER_BIN network inspect --format '{{.Id}}' "$net" 2>/dev/null || true)"
    [ -n "$id" ] || return 1
    bridge="br-${id:0:12}"
  fi
  printf '%s\n' "$bridge"
}
