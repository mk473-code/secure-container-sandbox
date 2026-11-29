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
MEM=$((TOTAL * 60 / 100 / 1073741824)); [ "$MEM" -gt 5 ] && MEM=5; [ "$MEM" -lt 3 ] && MEM=3
CUR=$(grep -iE '^[[:space:]]*memory[[:space:]]*=' "$CFG" 2>/dev/null | head -1 | grep -oE '[0-9]+' | head -1)
if [ -n "${CUR:-}" ] && [ "$CUR" -lt $((GB)) ]; then
  say ".wslconfig memory=${CUR}GB is below RAM (${GB} GB), leaving it"
else
  [ -f "$CFG" ] && cp "$CFG" "$CFG.bak-$(date +%Y%m%d%H%M%S)"
  if [ -n "${CUR:-}" ]; then
    sed -i -E "s/^[[:space:]]*memory[[:space:]]*=.*/memory=${MEM}GB/I" "$CFG"
  elif [ -f "$CFG" ] && grep -qi '^\[wsl2\]' "$CFG"; then
    sed -i "/^\[wsl2\]/I a memory=${MEM}GB\nswap=4GB" "$CFG"
  else
    printf '\n[wsl2]\nmemory=%sGB\nswap=4GB\n' "$MEM" >> "$CFG"
  fi
  say "set memory=${MEM}GB in $CFG (the old file is backed up next to it)"
fi

DD=$(powershell.exe -NoProfile -Command "(Get-Process 'Docker Desktop' -ErrorAction SilentlyContinue | Select-Object -First 1).Path" 2>/dev/null | tr -d '\r')
[ -z "$DD" ] && for c in "C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe" "$LOCALAPPDATA\\Programs\\Docker\\Docker\\Docker Desktop.exe"; do
  [ -f "$(cygpath -u "$c" 2>/dev/null)" ] && DD="$c" && break
done
say "restarting Docker Desktop (about 3 minutes)"
[ -n "$DD" ] && taskkill.exe //IM "Docker Desktop.exe" //F >/dev/null 2>&1
wsl.exe --shutdown
sleep 8
if [ -n "$DD" ]; then
  cmd.exe //c start "" "$DD" >/dev/null 2>&1
else
  say "If Docker Desktop does not start by itself within a minute, please open it from the Start menu. I am waiting up to 8 minutes."
fi
for i in $(seq 1 96); do docker info >/dev/null 2>&1 && break; sleep 5; done
docker info >/dev/null 2>&1 || die "Docker did not come back in 8 minutes; open Docker Desktop and rerun this same command"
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
