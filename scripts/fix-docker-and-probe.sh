#!/usr/bin/env bash
# One-shot: give Docker/WSL a memory cap that fits this laptop, restart Docker once,
# keep the OLD cluster stopped, start only the clean cluster, run the Falco probe.
# Never deletes anything. Backs up ~/.wslconfig first. Stops before any change if checks fail.
set -u
LOG="$HOME/probe-run.log"
exec > >(tee -a "$LOG") 2>&1
CFG="$HOME/.wslconfig"
CLEAN=scs-clean-control-plane
say() { echo "[fix] $*"; }
die() { echo "[fix] STOPPED: $*"; exit 1; }

say "check docker and WSL2 backend"
docker info >/dev/null 2>&1 || die "docker not reachable"
wsl.exe -l -v 2>/dev/null | tr -d '\0' | grep -qi docker-desktop || die "Docker Desktop WSL2 backend not found; nothing changed"
[ -f "$HOME/clean-falco-probe.py" ] || die "~/clean-falco-probe.py missing"

TOTAL=$(powershell.exe -NoProfile -Command "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory" 2>/dev/null | tr -d '\r\n ')
case "$TOTAL" in ''|*[!0-9]*) die "cannot read total RAM; nothing changed";; esac
GB=$((TOTAL / 1073741824))
say "laptop RAM: ${GB} GB"
MEM=$((GB * 60 / 100)); [ "$MEM" -gt 5 ] && MEM=5; [ "$MEM" -lt 3 ] && MEM=3

if [ -f "$CFG" ] && grep -qiE '^[[:space:]]*memory[[:space:]]*=' "$CFG"; then
  say ".wslconfig already sets memory, leaving it: $(grep -iE '^[[:space:]]*memory' "$CFG" | head -1)"
else
  [ -f "$CFG" ] && cp "$CFG" "$CFG.bak-$(date +%Y%m%d%H%M%S)"
  if [ -f "$CFG" ] && grep -qi '^\[wsl2\]' "$CFG"; then
    sed -i "/^\[wsl2\]/I a memory=${MEM}GB\nswap=4GB" "$CFG"
  else
    printf '\n[wsl2]\nmemory=%sGB\nswap=4GB\n' "$MEM" >> "$CFG"
  fi
  say "wrote memory=${MEM}GB swap=4GB to $CFG (backup next to it if one existed)"
fi

say "restarting Docker Desktop (about 3 minutes)"
taskkill.exe //IM "Docker Desktop.exe" //F >/dev/null 2>&1
wsl.exe --shutdown
sleep 8
DD="/c/Program Files/Docker/Docker/Docker Desktop.exe"
[ -f "$DD" ] || die "Docker Desktop not at default path; start it yourself, then rerun this same command"
cmd.exe //c start "" "C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe" >/dev/null 2>&1
for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 5; done
docker info >/dev/null 2>&1 || die "Docker did not come back in 5 minutes; open Docker Desktop manually and rerun"
say "docker is back"

for n in scs-worker scs-control-plane; do
  [ "$(docker inspect -f '{{.State.Running}}' $n 2>/dev/null)" = true ] && docker stop $n >/dev/null && say "kept old node stopped: $n"
done
[ "$(docker inspect -f '{{.State.Running}}' $CLEAN 2>/dev/null)" = true ] || docker start $CLEAN >/dev/null
say "clean node started; letting the control plane settle 150 s"
sleep 150

RC=1
for try in 1 2 3; do
  say "probe attempt $try"
  OUT=$(python "$HOME/clean-falco-probe.py" run --root "$HOME/probe-root" 2>&1); RC=$?
  echo "$OUT"
  # Retry only when the probe stopped in preflight (before it changed anything).
  if echo "$OUT" | grep -q 'pods not all ready before probe' && [ ! -e "$HOME/probe-root/temporary-probe" ]; then
    say "cluster not ready yet, nothing was changed; waiting 120 s"; sleep 120
    continue
  fi
  break
done
echo "$OUT" | grep -q 'RESTORE NOT VERIFIED' && { say "RESTORE NOT VERIFIED -> run: python ~/clean-falco-probe.py restore --root ~/probe-root"; }
say "DONE rc=$RC. Full log: $LOG. Old cluster is still stopped. To start it later: docker start scs-control-plane scs-worker"
