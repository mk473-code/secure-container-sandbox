# Persistent startup orchestrator for Secure Container Sandbox.
# Registered as a current-user Windows Task Scheduler task at logon.
# No credentials are stored in arguments; all secrets stay in gitignored files.

$ErrorActionPreference = 'Continue'
$Root = 'C:\Final Year Project'
Set-Location $Root
if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" }
else { $env:PYTHONPATH = $Root }
$PythonExe = (Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$BackendScript = Join-Path $Root 'scripts\serve_backend.py'
$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'startup-orchestrator.log'

function Write-Log {
    param([string]$Message)
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $Message
    if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
        Move-Item $LogFile ($LogFile + '.1') -Force
    }
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}

function Invoke-Bounded {
    param([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec = 15)
    try {
        $job = Start-Job -ScriptBlock {
            param($e, $a)
            & $e @a 2>$null | Out-String
            $LASTEXITCODE
        } -ArgumentList $Exe, $ArgList
        $done = Wait-Job $job -Timeout $TimeoutSec
        if (-not $done) { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue; return $null }
        $out = Receive-Job $job -ErrorAction SilentlyContinue
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        if ($out -is [array]) { $code = $out[-1]; $text = ($out | Select-Object -SkipLast 1) -join "`n" }
        else { $code = $out; $text = '' }
        return @{ code = [int]$code; text = [string]$text }
    } catch { return $null }
}

function Wait-ForDocker {
    param([int]$Seconds = 240)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-Bounded -Exe 'docker' -ArgList @('info', '--format', '{{.ServerVersion}}') -TimeoutSec 15
        if ($r -and $r.code -eq 0 -and $r.text.Trim()) { return $true }
        Start-Sleep -Seconds 5
    }
    return $false
}

function Wait-ForKube {
    param([int]$Seconds = 180)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-Bounded -Exe 'kubectl' -ArgList @('get', 'nodes', '--no-headers') -TimeoutSec 15
        if ($r -and $r.code -eq 0 -and $r.text.Trim()) { return $true }
        Start-Sleep -Seconds 5
    }
    return $false
}

function Test-Backend {
    try {
        $r = Invoke-WebRequest -Uri 'http://127.0.0.1:5001/health' -UseBasicParsing -TimeoutSec 5
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}

function Start-Backend {
    if (Test-Backend) { Write-Log 'backend already healthy'; return }
    $listener = Get-NetTCPConnection -LocalPort 5001 -State Listen -ErrorAction SilentlyContinue
    if ($listener) { Write-Log 'port 5001 occupied by another process; not starting duplicate'; return }
    $out = Join-Path $LogDir 'backend.out.log'
    $err = Join-Path $LogDir 'backend.err.log'
    foreach ($f in @($out, $err)) {
        if ((Test-Path $f) -and ((Get-Item $f).Length -gt 5MB)) { Move-Item $f ($f + '.1') -Force }
    }
    Start-Process -FilePath $PythonExe `
        -ArgumentList ('"' + $BackendScript + '"') `
        -WorkingDirectory $Root -WindowStyle Hidden `
        -RedirectStandardOutput $out -RedirectStandardError $err
    for ($i = 0; $i -lt 12; $i++) {
        Start-Sleep -Seconds 5
        if (Test-Backend) { Write-Log 'backend started and healthy'; return }
    }
    Write-Log 'backend start did not become healthy within 60s'
}

Write-Log 'startup orchestrator begin'

if (-not (Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue)) {
    $exe = 'C:\Users\Neelakanta\AppData\Local\Programs\DockerDesktop\Docker Desktop.exe'
    if (Test-Path $exe) { Start-Process -FilePath $exe; Write-Log 'Docker Desktop launched' }
}
# Start backend early - websites must remain available even when Docker/K8s are degraded.
Start-Backend

if (Wait-ForDocker) { Write-Log 'docker daemon ready' } else { Write-Log 'docker daemon NOT ready' }

if (Wait-ForKube) {
    Write-Log 'kubernetes API ready'
    $dep = Invoke-Bounded -Exe 'kubectl' -ArgList @('get', 'deployment', 'secure-container-sandbox', '-n', 'secure-container-sandbox', '--no-headers') -TimeoutSec 15
    Write-Log ("sandbox deployment: " + $(if ($dep -and $dep.code -eq 0 -and $dep.text.Trim()) { 'present' } else { 'MISSING/UNKNOWN' }))
    $falco = Invoke-Bounded -Exe 'kubectl' -ArgList @('get', 'pods', '-n', 'monitoring', '-l', 'app.kubernetes.io/name=falco', '--no-headers') -TimeoutSec 15
    $fc = if ($falco -and $falco.code -eq 0 -and $falco.text.Trim()) { (($falco.text.Trim() -split "`n") | Measure-Object -Line).Lines } else { 'MISSING/UNKNOWN' }
    Write-Log ("falco pods: $fc")
} else { Write-Log 'kubernetes API NOT ready' }

$r2 = Get-ScheduledTask -TaskName 'SecureContainerSandbox_R2Sync' -ErrorAction SilentlyContinue
if (-not $r2) {
    & (Join-Path $Root 'scripts\r2-sync.ps1') task-start | Out-Null
    Write-Log 'R2 scheduler task created'
} else { Write-Log ('R2 scheduler task state: ' + $r2.State) }

$sec = Get-ScheduledTask -TaskName 'SecureContainerSandbox_SecurityMonitor' -ErrorAction SilentlyContinue
if (-not $sec) {
    $psExe = (Get-Command powershell.exe -CommandType Application | Select-Object -First 1).Source
    $action = New-ScheduledTaskAction -Execute $psExe -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $Root + '\scripts\security-monitor.ps1"')
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 3) -RepetitionDuration (New-TimeSpan -Days 3650)
    $settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName 'SecureContainerSandbox_SecurityMonitor' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    Write-Log 'Security monitor task created'
} else { Write-Log ('Security monitor task state: ' + $sec.State) }

Write-Log 'startup orchestrator complete'
