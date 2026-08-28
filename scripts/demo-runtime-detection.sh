#!/usr/bin/env bash
#
# demo-runtime-detection.sh — End-to-end demonstration of Module 4
# runtime protection.
#
# What it does:
#   1. Verifies Falco and the sandbox workload are running.
#   2. Starts the alert detector streaming Falco output.
#   3. Generates REAL suspicious activity inside the sandbox container
#      via `kubectl exec` (shell spawn; sensitive-file read attempt).
#   4. Waits for Falco to emit events and shows the resulting alerts.
#
# The triggers are the classic runtime-attack primitives (interactive
# shell in a container, reading credential files). Nothing is installed
# or changed in the sandbox pod; the Module 3 security controls are
# untouched.
#
# Usage:
#   ./scripts/demo-runtime-detection.sh
#
set -uo pipefail

MON_NS="monitoring"
SAN_NS="secure-container-sandbox"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ALERT_LOG="$ROOT/monitoring/alerts/alert-log.jsonl"

echo "=== Secure Container Sandbox — Runtime Protection Demo ==="

FALCO_POD=$(kubectl -n "$MON_NS" get pods -l app.kubernetes.io/name=falco \
    --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
SAN_POD=$(kubectl -n "$SAN_NS" get pods \
    -l app.kubernetes.io/name=secure-container-sandbox \
    --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
if [ -z "$FALCO_POD" ] || [ -z "$SAN_POD" ]; then
    echo "ERROR: Falco pod or sandbox pod not running." >&2
    exit 3
fi
echo "Falco pod:   $FALCO_POD"
echo "Sandbox pod: $SAN_POD"

# 1. Stream Falco output to a temporary file in the background, so the
#    detector consumes a bounded, deterministic input.
FALCO_STREAM="$ROOT/monitoring/alerts/falco-stream.log"
rm -f "$ALERT_LOG" "$FALCO_STREAM"
kubectl -n "$MON_NS" logs -f "$FALCO_POD" -c falco > "$FALCO_STREAM" 2>/dev/null &
FALCO_PID=$!
sleep 5

# 2. Generate suspicious activity inside the sandbox container.
# NOTE: `//bin/sh` (double slash) prevents Git Bash/MSYS on Windows from
# rewriting the path to a host path before it reaches kubectl.
echo
echo "--- Trigger 1: shell spawned inside the sandbox container (CRITICAL) ---"
kubectl -n "$SAN_NS" exec "$SAN_POD" -- //bin/sh -c 'id'

echo "--- Trigger 2: attempt to read /etc/shadow (CRITICAL) ---"
kubectl -n "$SAN_NS" exec "$SAN_POD" -- //bin/sh -c 'cat /etc/shadow' \
    || echo "(read denied by permissions — the attempt is still audited)"

echo "--- Trigger 3: legitimate traffic that must NOT alert ---"
curl -s --max-time 5 http://localhost:5000/health || true
echo

echo "(waiting for Falco events to flow...)"
sleep 15
kill "$FALCO_PID" 2>/dev/null
wait "$FALCO_PID" 2>/dev/null

# 3. Run the detector over the captured Falco output.
echo
echo "=== Detector results ==="
python "$ROOT/monitoring/detector.py" \
    --alert-log "$ALERT_LOG" --allow-alerts < "$FALCO_STREAM"
DETECTOR_EXIT=$?

# 4. Show results.
echo
echo "=== Alerts captured ==="
if [ -f "$ALERT_LOG" ] && [ -s "$ALERT_LOG" ]; then
    cat "$ALERT_LOG"
    echo
    echo "RESULT: DETECTION WORKING ($(grep -c . "$ALERT_LOG") alerts)"
else
    echo "No alerts captured."
    echo "RESULT: DETECTION FAILED"
    exit 1
fi
rm -f "$FALCO_STREAM"
