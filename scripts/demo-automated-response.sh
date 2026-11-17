#!/usr/bin/env bash
#
# demo-automated-response.sh — End-to-end demonstration of Module 5
# automated response.
#
# Flow:
#   NORMAL    - sandbox pod Running, /health healthy
#   ATTACK    - trigger a Module 4 CRITICAL rule (shell in sandbox pod)
#   DETECTION - Falco event -> detector classifies CRITICAL
#   RESPONSE  - response handler isolates (scale 0) and replaces (scale 1)
#   RECOVERY  - replacement pod Ready, /health healthy
#   AUDIT     - incident recorded in monitoring/incidents/incident-log.jsonl
#   SECURITY  - Module 3 security controls verified intact
#
# Usage:
#   ./scripts/demo-automated-response.sh [--dry-run]
#
# Historical demo replays logs and used an unsafe legacy response path.
# Refuse BEFORE kubectl exec, even with --dry-run (which used to run attacks).
echo "Retired historical demo: use docs/phase2/LIVE_VALIDATION.md; no commands executed." >&2
exit 4

set -uo pipefail

MON_NS="monitoring"
SAN_NS="secure-container-sandbox"
DEPLOY="secure-container-sandbox"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRY_RUN_FLAG=""
[ "${1:-}" = "--dry-run" ] && DRY_RUN_FLAG="--dry-run"

echo "=== Secure Container Sandbox — Automated Response Demo (Module 5) ==="
[ -n "$DRY_RUN_FLAG" ] && echo "MODE: DRY-RUN (no cluster changes will be made)"

FALCO_POD=$(kubectl -n "$MON_NS" get pods -l app.kubernetes.io/name=falco \
    --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
if [ -z "$FALCO_POD" ]; then
    echo "ERROR: Falco pod not running." >&2; exit 3
fi
echo "Falco pod: $FALCO_POD"

echo
echo "--- 1. NORMAL: current workload state ---"
kubectl -n "$SAN_NS" get pods -l app.kubernetes.io/name=secure-container-sandbox
echo -n "/health before: "; curl -s --max-time 5 http://localhost:5000/health; echo

echo
echo "--- 2. ATTACK: shell spawned inside the sandbox container ---"
SAN_POD=$(kubectl -n "$SAN_NS" get pods \
    -l app.kubernetes.io/name=secure-container-sandbox \
    --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
kubectl -n "$SAN_NS" exec "$SAN_POD" -- //bin/sh -c 'id'
kubectl -n "$SAN_NS" exec "$SAN_POD" -- //bin/sh -c 'cat /etc/shadow' 2>/dev/null \
    || echo "(read denied by permissions — the attempt is still audited)"

echo
echo "--- 3. DETECTION: Falco -> detector ---"
FALCO_STREAM=$(mktemp)
kubectl -n "$MON_NS" logs "$FALCO_POD" -c falco > "$FALCO_STREAM" 2>/dev/null
ALERTS_FILE=$(mktemp)
python "$ROOT/monitoring/detector.py" --alert-log "$ALERTS_FILE" \
    --allow-alerts < "$FALCO_STREAM" 2>/dev/null
LATEST_ALERT=$(tail -1 "$ALERTS_FILE")
echo "Latest classified alert: $LATEST_ALERT"
if [ -z "$LATEST_ALERT" ]; then
    echo "ERROR: no alert classified — detection failed." >&2; exit 1
fi

echo
echo "--- 4. RESPONSE: automated response handler ---"
INCIDENT_LOG="$ROOT/monitoring/incidents/incident-log.jsonl"
if [ -n "$DRY_RUN_FLAG" ]; then
    python "$ROOT/monitoring/response.py" --dry-run \
        --alert-file "$ALERTS_FILE" --incident-log "$INCIDENT_LOG"
    echo
    echo "DRY-RUN complete — no cluster changes were made."
    echo "Latest incident record:"
    tail -1 "$INCIDENT_LOG"
    exit 0
fi

OLD_POD="$SAN_POD"
python "$ROOT/monitoring/response.py" --alert-file "$ALERTS_FILE" \
    --incident-log "$INCIDENT_LOG"

echo
echo "--- 5. RECOVERY: replacement pod state ---"
sleep 3
kubectl -n "$SAN_NS" get pods -l app.kubernetes.io/name=secure-container-sandbox
NEW_POD=$(kubectl -n "$SAN_NS" get pods \
    -l app.kubernetes.io/name=secure-container-sandbox \
    --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
if [ -n "$NEW_POD" ] && [ "$NEW_POD" != "$OLD_POD" ]; then
    echo "REPLACEMENT CONFIRMED: old pod $OLD_POD -> new pod $NEW_POD"
else
    echo "WARNING: replacement pod identity could not be confirmed."
fi
echo -n "/health after: "; curl -s --max-time 8 http://localhost:5000/health; echo

echo
echo "--- 6. AUDIT: incident record ---"
tail -1 "$INCIDENT_LOG"

echo
echo "--- 7. SECURITY: Module 3 controls re-check ---"
"$ROOT/scripts/verify-sandbox.sh" | tail -3

rm -f "$FALCO_STREAM" "$ALERTS_FILE"
echo
echo "=== Demo complete ==="
