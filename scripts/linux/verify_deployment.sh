#!/usr/bin/env bash
set -euo pipefail
# Read-only deployment verification.
echo "== containers =="
docker ps --format '{{.Names}}	{{.Status}}	{{.Image}}' | grep scs-phase2 || true
echo "== endpoints =="
curl -s -o /dev/null -w "MGMT=%{http_code}\n" http://localhost:5001/ || true
curl -s -o /dev/null -w "PROXY=%{http_code}\n" http://localhost:5500/ || true
echo "== timers =="
systemctl is-active scs-phase2-tracee-monitor.timer scs-phase2-status-publisher.timer scs-phase2-r2-sync.timer 2>/dev/null || true
echo "== destructive auth =="
grep -n SCS_ALLOW_DESTRUCTIVE_RESPONSE /etc/scs-phase2/recovery.env 2>/dev/null || true
