#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$SCRIPT_DIR/scs-phase2-common.sh"
assert_trusted_inputs

# Load deployment paths (native).
SCS_STARTUP_ENV="${SCS_STARTUP_ENV:-/etc/scs-phase2/startup.env}"
if [ -f "$SCS_STARTUP_ENV" ]; then
  # shellcheck disable=SC1090
  set -a; . "$SCS_STARTUP_ENV"; set +a
fi

# Load R2 credentials from protected native env without echoing secrets.
R2_ENV_FILE="${SCS_R2_ENV_FILE:-/etc/scs-phase2/r2.env}"
if [ -f "$R2_ENV_FILE" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|\#*) continue ;; esac
    case "$line" in *=*) ;; *) continue ;; esac
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#export }"
    key="$(printf '%s' "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ "$val" =~ ^\".*\"$ ]]; then val="${val:1:${#val}-2}"; fi
    if [[ "$val" =~ ^\'.*\'$ ]]; then val="${val:1:${#val}-2}"; fi
    if [ -n "$key" ]; then export "$key=$val"; fi
  done < "$R2_ENV_FILE"
fi

export SCS_R2_STATE_DIR="${SCS_R2_STATE_DIR:-$SCS_RUNTIME_ROOT/monitoring/r2}"
cd "$SCS_REPO_ROOT"
export PYTHONPATH="$SCS_REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"

ACTION="${1:-sync}"
INTERVAL="${2:-600}"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3 || command -v python)}"
case "$ACTION" in
  status) exec "$PYTHON_BIN" -m r2_archive status ;;
  health) exec "$PYTHON_BIN" -m r2_archive status --probe ;;
  config) exec "$PYTHON_BIN" -m r2_archive config ;;
  once|sync) exec "$PYTHON_BIN" -m r2_archive sync --mode full ;;
  retry) exec "$PYTHON_BIN" -m r2_archive sync --mode retry ;;
  verify) exec "$PYTHON_BIN" -m r2_archive sync --mode verify ;;
  *)
    # fallback to repo script for scheduler start/stop actions
    exec /bin/bash "$SCS_REPO_ROOT/scripts/r2-sync.sh" "$ACTION" "$INTERVAL"
    ;;
esac
