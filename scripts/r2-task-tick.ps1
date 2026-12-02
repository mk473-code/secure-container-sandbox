# Windows Task Scheduler tick for the Secure Container Sandbox R2 mirror.
#
# Created by: scripts/r2-sync.ps1 start
# This script contains no credentials. It uses absolute paths and does not
# depend on an interactive console. It runs one bounded synchronization
# cycle; duplicate prevention is enforced by r2_archive's advisory lock.

$ErrorActionPreference = 'Stop'
$Root = 'C:\Final Year Project'
Set-Location $Root

if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" }
else { $env:PYTHONPATH = $Root }

$pythonExe = 'C:\Users\Neelakanta\AppData\Local\Programs\Python\Python310\python.exe'
if (-not (Test-Path $pythonExe)) {
    $pythonExe = (Get-Command python -CommandType Application -ErrorAction Stop |
        Select-Object -First 1).Source
}

& $pythonExe -m r2_archive.scheduler --task-tick
exit $LASTEXITCODE
