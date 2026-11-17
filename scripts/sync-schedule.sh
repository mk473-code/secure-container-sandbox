#!/usr/bin/env bash
#
# sync-schedule.sh — optional scheduled AWS archival for the sandbox.
#
# Wraps scripts/sync-to-aws.sh in a run-every-N-minutes loop. AWS sync is
# DISABLED BY DEFAULT: this wrapper refuses to run unless the operator has
# written monitoring/aws/.env with at least AWS_BUCKET and AWS_REGION (the
# same config sync-to-aws.sh requires). Without that config it exits 1 and
# makes ZERO AWS calls.
#
# Even when configured, all uploads go through sync-to-aws.sh, which reads
# credentials only from the AWS CLI profile/environment — never from code.
#
# Usage:
#   ./scripts/sync-schedule.sh --once           # one sync pass, then exit
#   ./scripts/sync-schedule.sh --interval 60    # loop every 60 minutes
#   ./scripts/sync-schedule.sh --dry-run ...    # pass --dry-run to the sync
#
# Options:
#   --once          Run a single sync pass and exit (default behavior when
#                   no --interval is given).
#   --interval N    Loop forever, syncing every N minutes (1-1440).
#   --dry-run       Forward --dry-run to sync-to-aws.sh (plan only).
#
# For production scheduling prefer the platform scheduler (cron / Task
# Scheduler / systemd timer) invoking:
#   scripts/sync-schedule.sh --once
# This loop is a convenience for demo/development runs.
#
# Environment:
#   STATE_ROOT   Override the repo root (testing).
#   SYNC_BIN     Override the sync script path (testing).
#
set -euo pipefail

ROOT="${STATE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
SYNC="${SYNC_BIN:-$ROOT/scripts/sync-to-aws.sh}"
CONFIG="$ROOT/monitoring/aws/.env"

ONCE=1
INTERVAL=0
DRYRUN=0

while [ $# -gt 0 ]; do
    case "$1" in
        --once) ONCE=1; shift ;;
        --interval)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                echo "[sync-schedule] --interval needs minutes" >&2
                exit 2
            fi
            INTERVAL="$2"
            case "$INTERVAL" in
                ''|*[!0-9]*) echo "[sync-schedule] --interval must be an integer number of minutes" >&2; exit 2 ;;
            esac
            if [ "$INTERVAL" -lt 1 ] || [ "$INTERVAL" -gt 1440 ]; then
                echo "[sync-schedule] --interval must be between 1 and 1440 minutes" >&2
                exit 2
            fi
            ONCE=0
            shift 2
            ;;
        --dry-run) DRYRUN=1; shift ;;
        *) echo "usage: $0 [--once] [--interval MINUTES] [--dry-run]" >&2; exit 2 ;;
    esac
done

# ---- configuration gate (fail closed, no AWS calls) ----
if [ ! -f "$CONFIG" ]; then
    echo "[sync-schedule] AWS sync not configured: $CONFIG missing." >&2
    echo "[sync-schedule] Write AWS_BUCKET/AWS_REGION there to enable; see monitoring/aws/.env.example." >&2
    exit 1
fi

set -o allexport
. "$CONFIG"
set +o allexport

if [ -z "${AWS_BUCKET:-}" ] || [ -z "${AWS_REGION:-}" ]; then
    echo "[sync-schedule] AWS sync not configured: AWS_BUCKET and AWS_REGION are required in $CONFIG." >&2
    exit 1
fi

if [ ! -x "$SYNC" ] && [ ! -f "$SYNC" ]; then
    echo "[sync-schedule] sync script missing: $SYNC" >&2
    exit 1
fi

run_once() {
    if [ "$DRYRUN" = "1" ]; then
        bash "$SYNC" --dry-run
    else
        bash "$SYNC"
    fi
}

if [ "$ONCE" = "1" ]; then
    run_once
    exit $?
fi

echo "[sync-schedule] starting loop: sync every $INTERVAL minute(s). Ctrl-C to stop."
while true; do
    if ! run_once; then
        # A failed pass must not kill the schedule; the next interval retries.
        echo "[sync-schedule] sync pass failed at $(date -u +%Y-%m-%dT%H:%M:%SZ); will retry next interval." >&2
    fi
    sleep $((INTERVAL * 60)) &
    wait $!
done
