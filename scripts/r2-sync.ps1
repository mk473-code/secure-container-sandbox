# Cloudflare R2 synchronization service control (Windows PowerShell).
#
# Host-side scheduler using Windows Task Scheduler for reliable persistence
# outside the launching console / OpenCode process job. No Windows service,
# no container, no Kubernetes change, no boot/login trigger.
#
#   powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 start
#   powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 status
#   powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 health
#   powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 restart
#   powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 stop

param(
    [ValidateSet("start", "task-start", "stop", "task-stop", "restart",
                 "status", "health", "task-status", "once", "sync", "retry",
                 "verify", "config")]
    [string]$Action = "status",
    [int]$Interval = 0
)

$ErrorActionPreference = 'Stop'
$Root = 'C:\Final Year Project'
Set-Location $Root
$TaskName = 'SecureContainerSandbox_R2Sync'
$TickScript = Join-Path $Root 'scripts\r2-task-tick.ps1'

$StateDir = if ($env:SCS_R2_STATE_DIR) {
    if ([IO.Path]::IsPathRooted($env:SCS_R2_STATE_DIR)) { $env:SCS_R2_STATE_DIR }
    else { Join-Path $Root $env:SCS_R2_STATE_DIR }
} else { Join-Path $Root 'monitoring\r2' }
$PidFile = Join-Path $StateDir 'scheduler.pid'
$StopFile = Join-Path $StateDir 'scheduler.stop'
$LogDir = Join-Path $StateDir 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" }
else { $env:PYTHONPATH = $Root }

$PythonExe = (Get-Command python -CommandType Application -ErrorAction Stop |
    Select-Object -First 1).Source
$PowerShellExe = (Get-Command powershell.exe -CommandType Application -ErrorAction Stop |
    Select-Object -First 1).Source
$TaskCommand = '\"' + $PowerShellExe + '\" -NoProfile -ExecutionPolicy Bypass -File \"' + $TickScript + '\"'

function Get-TaskState {
    try {
        return (& $PythonExe -m r2_archive.scheduler --task-status | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Start-Task {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $existing) {
        Remove-Item $StopFile -ErrorAction SilentlyContinue
        $action = New-ScheduledTaskAction -Execute $PowerShellExe `
            -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $TickScript + '"')
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(20) `
            -RepetitionInterval (New-TimeSpan -Minutes 1) `
            -RepetitionDuration (New-TimeSpan -Days 3650)
        $settings = New-ScheduledTaskSettingsSet -Hidden `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -StartWhenAvailable -MultipleInstances IgnoreNew
        $principal = New-ScheduledTaskPrincipal `
            -UserId "$env:USERDOMAIN\$env:USERNAME" `
            -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName $TaskName -Action $action `
            -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
        Write-Host "Created Task Scheduler task $TaskName (current user, minute schedule)."
    } else {
        Enable-ScheduledTask -TaskName $TaskName | Out-Null
        Write-Host "R2 scheduler task already registered ($TaskName)."
    }
    Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 8
    & $PythonExe -m r2_archive.scheduler --status
    Write-Host "Persistence: Windows Task Scheduler. Closing this terminal will not stop synchronization."
    Write-Host "The task is removed explicitly by: scripts/r2-sync.ps1 stop"
}

function Stop-Task {
    New-Item -ItemType File -Force -Path $StopFile | Out-Null
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    & $PythonExe -m r2_archive.scheduler --mark-stopped
    Remove-Item $PidFile -ErrorAction SilentlyContinue
    & $PythonExe -m r2_archive.scheduler --status
    Write-Host "R2 scheduler task stopped and removed."
}

switch ($Action) {
    'status'      { & $PythonExe -m r2_archive status; exit $LASTEXITCODE }
    'health'      { & $PythonExe -m r2_archive status --probe; exit $LASTEXITCODE }
    'config'      { & $PythonExe -m r2_archive config; exit $LASTEXITCODE }
    'task-status' { & $PythonExe -m r2_archive.scheduler --task-status; exit $LASTEXITCODE }
    'once'        { & $PythonExe -m r2_archive sync --mode full; exit $LASTEXITCODE }
    'sync'        { & $PythonExe -m r2_archive sync --mode full; exit $LASTEXITCODE }
    'retry'       { & $PythonExe -m r2_archive sync --mode retry; exit $LASTEXITCODE }
    'verify'      { & $PythonExe -m r2_archive sync --mode verify; exit $LASTEXITCODE }
    'start'       { Start-Task; exit 0 }
    'task-start'  { Start-Task; exit 0 }
    'stop'        { Stop-Task; exit 0 }
    'task-stop'   { Stop-Task; exit 0 }
    'restart'     { Stop-Task; Start-Sleep -Seconds 1; Start-Task; exit 0 }
}
