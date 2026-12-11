#!/usr/bin/env bash
set -euo pipefail
# Install Phase 2 native stack on a supported Linux host (Ubuntu 24.04+). Run as root.
SRC_DIR="${SRC_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
install -d -m 0750 /etc/scs-phase2 /var/lib/scs-phase2 /usr/local/lib/scs-phase2
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-common.sh" /usr/local/lib/scs-phase2/
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-start.sh" /usr/local/lib/scs-phase2/
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-stop.sh" /usr/local/lib/scs-phase2/
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-firewall.sh" /usr/local/lib/scs-phase2/
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-tracee.sh" /usr/local/lib/scs-phase2/
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-r2-sync.sh" /usr/local/lib/scs-phase2/
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-status-publisher.sh" /usr/local/lib/scs-phase2/
install -m 0750 "$SRC_DIR/phase2/linux/scs-phase2-watchdog.sh" /usr/local/lib/scs-phase2/
install -d -m 0750 /usr/local/lib/scs-phase2/app/scripts
cp -a "$SRC_DIR/scripts/." /usr/local/lib/scs-phase2/app/scripts/
cp -a "$SRC_DIR/phase2/linux/systemd/." /etc/systemd/system/
if [ ! -f /etc/scs-phase2/startup.env ]; then cp "$SRC_DIR/phase2/linux/startup.env.example" /etc/scs-phase2/startup.env; chmod 0600 /etc/scs-phase2/startup.env; fi
if [ ! -f /etc/scs-phase2/recovery.env ]; then cp "$SRC_DIR/phase2/linux/recovery.env.example" /etc/scs-phase2/recovery.env; chmod 0600 /etc/scs-phase2/recovery.env; fi
systemctl daemon-reload
systemctl enable scs-phase2-startup.service
echo "Installed. Edit /etc/scs-phase2/startup.env and /etc/scs-phase2/recovery.env (keep SCS_ALLOW_DESTRUCTIVE_RESPONSE=false)."
