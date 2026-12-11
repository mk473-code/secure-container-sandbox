#!/usr/bin/env bash
set -euo pipefail
# Migrate existing Phase 2 data to new host. Run as root. No secrets printed.
SRC="${1:?source project root}"; DST="${2:?dest project root}"
install -d -m 0750 "$DST/monitoring/phase2" "$DST/monitoring/alerts" "$DST/monitoring/incidents" "$DST/monitoring/cases" "$DST/security"
for p in monitoring/phase2 monitoring/alerts monitoring/incidents monitoring/cases monitoring/threatintel security docs/reports; do
  if [ -d "$SRC/$p" ]; then rsync -a "$SRC/$p/" "$DST/$p/"; fi
done
# Copy protected env templates only; operator restores real secrets manually.
echo "Data copied. Restore /etc/scs-phase2/*.env secrets manually (do not commit). Verify checksums."
