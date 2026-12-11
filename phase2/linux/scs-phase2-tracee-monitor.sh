#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$SCRIPT_DIR/scs-phase2-common.sh"
assert_trusted_inputs
require_cmd python3

# Protected execution root (root-owned Linux copy). Never execute privileged collector from /mnt/c.
SCS_EXEC_ROOT="${SCS_EXEC_ROOT:-/usr/local/lib/scs-phase2/app}"
assert_trusted_path exec_root "$SCS_EXEC_ROOT"
assert_trusted_path runtime_root "$SCS_RUNTIME_ROOT"

# Privileged collector private state (root-owned). Separate from app-writable RC13 evidence dirs.
SCS_TRACEE_PRIVATE_ROOT="${SCS_TRACEE_PRIVATE_ROOT:-/var/lib/scs-phase2/tracee}"
export SCS_TRACEE_PRIVATE_ROOT
mkdir -p "$SCS_TRACEE_PRIVATE_ROOT/state" "$SCS_TRACEE_PRIVATE_ROOT/logs"
chmod 0750 /var/lib/scs-phase2 /var/lib/scs-phase2/tracee "$SCS_TRACEE_PRIVATE_ROOT/state" "$SCS_TRACEE_PRIVATE_ROOT/logs" 2>/dev/null || true

export TRACEE_COLLECTION_MODE="${TRACEE_COLLECTION_MODE:-docker}"
export TRACEE_STATE_DIR="${TRACEE_STATE_DIR:-$SCS_TRACEE_PRIVATE_ROOT/state}"
export TRACEE_LOG_DIR="${TRACEE_LOG_DIR:-$SCS_TRACEE_PRIVATE_ROOT/logs}"
export TRACEE_ALERT_LOG="${TRACEE_ALERT_LOG:-$SCS_RUNTIME_ROOT/monitoring/alerts/alert-log.jsonl}"
export TRACEE_INCIDENT_LOG="${TRACEE_INCIDENT_LOG:-$SCS_RUNTIME_ROOT/monitoring/incidents/incident-log.jsonl}"
# Cutover/lock/checkpoint state must stay in protected host-side storage, separate from app-writable evidence.
export TRACEE_CUTOVER_FILE="${TRACEE_CUTOVER_FILE:-$SCS_TRACEE_PRIVATE_ROOT/state/tracee-cutover.json}"
export TRACEE_LOCK_FILE="${TRACEE_LOCK_FILE:-$SCS_TRACEE_PRIVATE_ROOT/state/tracee-monitor.lock}"
export SCS_TRACEE_RUNTIME_MODE="docker"

# Mandatory trusted Docker engine identity verification (fail closed in collector).
export SCS_DOCKER_EXPECTED_CONTEXT="${SCS_DOCKER_EXPECTED_CONTEXT:-default}"
export SCS_DOCKER_EXPECTED_ENGINE_ID="${SCS_DOCKER_EXPECTED_ENGINE_ID:-}"
export SCS_DOCKER_SANDBOX_CONTAINER="${SCS_DOCKER_SANDBOX_CONTAINER:-scs-phase2-sandbox}"
export SCS_DOCKER_SANDBOX_IMAGE_REPO="${SCS_DOCKER_SANDBOX_IMAGE_REPO:-secure-container-sandbox}"
export SCS_RUNTIME_ROOT
export SCS_EXEC_ROOT

# Collector must never invoke destructive recovery.
export TRACEE_ENABLE_RESPONSE="false"
export TRACEE_RESPONSE_DRY_RUN="true"

cd "$SCS_EXEC_ROOT"
exec python3 "$SCS_EXEC_ROOT/scripts/tracee-monitor-linux.py"
