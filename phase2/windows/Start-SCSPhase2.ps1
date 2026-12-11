param(
  [string]$Distro = "Ubuntu-24.04",
  [string]$LinuxStartCmd = "/usr/local/lib/scs-phase2/scs-phase2-start.sh"
)

$ErrorActionPreference = "Stop"

# Start correct WSL distro and keep a lightweight lifecycle anchor process.
# Does NOT run privileged scripts from /mnt/c repo; calls protected Linux-owned copy.
$wsl = Get-Command wsl.exe -ErrorAction Stop
& $wsl.Source -d $Distro -e /bin/bash -lc "test -x '$LinuxStartCmd'"
if ($LASTEXITCODE -ne 0) {
  throw "Protected Linux startup script missing or not executable: $LinuxStartCmd"
}

& $wsl.Source -d $Distro -e /bin/bash -lc "sudo '$LinuxStartCmd'"
if ($LASTEXITCODE -ne 0) {
  throw "Phase 2 startup failed inside WSL distro $Distro"
}

Write-Host "SCS Phase 2 startup completed in $Distro"
# Maintain lifecycle anchor while distro stays running (no service activation performed).
while ($true) {
  Start-Sleep -Seconds 30
  & $wsl.Source -d $Distro -e /bin/true | Out-Null
  if ($LASTEXITCODE -ne 0) { break }
}
