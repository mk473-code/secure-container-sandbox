#!/usr/bin/env bash
#
# Cloudflare R2 synchronization service control (Git Bash / Linux).
#
# Lightweight host-side scheduler. No systemd unit, no container, no
# Kubernetes change. Run from repository root:
#   ./scripts/r2-sync.sh start [interval-seconds]
#   ./scripts/r2-sync.sh status
#   ./scripts/r2-sync.sh restart [interval-seconds]
#   ./scripts/r2-sync.sh stop
#   ./scripts/r2-sync.sh once|sync|retry|verify|config|health
#
# Windows PowerShell equivalent: powershell -ExecutionPolicy Bypass -File
# scripts/r2-sync.ps1 <same-action>. Scheduler uses scheduler.stop; never
# kill -9. `nohup`, `</dev/null`, `disown`, `setsid` keep it detached.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ACTION="${1:-status}"
INTERVAL="${2:-0}"

if [ -n "${SCS_R2_STATE_DIR:-}" ]; then
    case "$SCS_R2_STATE_DIR" in
        /*|[A-Za-z]:*) STATE_DIR="$SCS_R2_STATE_DIR" ;;
        *) STATE_DIR="$ROOT/$SCS_R2_STATE_DIR" ;;
    esac
else
    STATE_DIR="$ROOT/monitoring/r2"
fi
PID_FILE="$STATE_DIR/scheduler.pid"
STOP_FILE="$STATE_DIR/scheduler.stop"
SCHEDULER_LOCK="$STATE_DIR/scheduler.lock"
SCHEDULER_STATE="$STATE_DIR/scheduler.json"
LOG_DIR="$STATE_DIR/logs"
mkdir -p "$LOG_DIR"

# Make `python -m r2_archive...` resolve from repository root.
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"

scheduler_pid() {
    [ -f "$PID_FILE" ] || return 1
    python - "$PID_FILE" "$SCHEDULER_STATE" <<'PYEOF'
import json, sys
from pathlib import Path
from r2_archive.locking import pid_alive, read_pid
pid = read_pid(sys.argv[1])
state = {}
try:
    state = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
except (OSError, ValueError):
    pass
if not pid or not pid_alive(pid):
    raise SystemExit(1)
if state.get("state") == "stopped":
    raise SystemExit(1)
if state.get("pid") not in (None, pid):
    raise SystemExit(1)
print(pid)
PYEOF
}

case "$ACTION" in
    status) exec python -m r2_archive status ;;
    health) exec python -m r2_archive status --probe ;;
    config) exec python -m r2_archive config ;;
    once|sync) exec python -m r2_archive sync --mode full ;;
    retry) exec python -m r2_archive sync --mode retry ;;
    verify) exec python -m r2_archive sync --mode verify ;;

    start)
        if pid="$(scheduler_pid)"; then
            echo "Scheduler already running (PID $pid)."
            exec python -m r2_archive.scheduler --status
        fi
        rm -f "$STOP_FILE"
        ARGS=(-m r2_archive.scheduler)
        if [ "$INTERVAL" -gt 0 ] 2>/dev/null; then
            ARGS+=(--interval "$INTERVAL")
        fi
        # Detached from launching terminal; nohup ignores SIGHUP; stdin
        # closed; stdout/stderr append; disown removes shell job tracking.
        if command -v setsid >/dev/null 2>&1; then
            nohup setsid python "${ARGS[@]}" \
                </dev/null >>"$LOG_DIR/scheduler.out.log" 2>>"$LOG_DIR/scheduler.err.log" &
        else
            nohup python "${ARGS[@]}" \
                </dev/null >>"$LOG_DIR/scheduler.out.log" 2>>"$LOG_DIR/scheduler.err.log" &
        fi
        launch_pid=$!
        disown "$launch_pid" 2>/dev/null || true
        sleep 2
        exec python -m r2_archive.scheduler --status
        ;;

    stop)
        if ! pid="$(scheduler_pid)"; then
            echo "Scheduler is not running."
            rm -f "$PID_FILE"
            exit 0
        fi
        # Graceful stop file; no kill/kill -9. Scheduler finishes current
        # cycle, writes stopped, removes PID/stop, releases lock.
        : > "$STOP_FILE"
        for _ in $(seq 1 40); do
            if ! python - "$pid" <<'PYEOF'
import sys
from r2_archive.locking import pid_alive
raise SystemExit(0 if pid_alive(int(sys.argv[1])) else 1)
PYEOF
            then break; fi
            sleep 0.25
        done
        if ! python - "$pid" <<'PYEOF'
import sys
from r2_archive.locking import pid_alive
raise SystemExit(0 if pid_alive(int(sys.argv[1])) else 1)
PYEOF
        then
            rm -f "$PID_FILE"
            echo "Scheduler stopped (PID $pid)."
        else
            echo "Graceful stop requested; scheduler still finishing current cycle. Not force-killing." >&2
        fi
        ;;

    restart)
        "$0" stop
        sleep 1
        "$0" start "$INTERVAL"
        ;;

    *)
        echo "Unknown action: $ACTION" >&2
        echo "Use: status|health|start|stop|restart|once|sync|retry|verify|config" >&2
        exit 2
        ;;
esac
