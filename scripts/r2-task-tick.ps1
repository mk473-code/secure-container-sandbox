# Windows Task Scheduler tick for the Secure Container Sandbox R2 mirror.
# Runs one bounded synchronization cycle; duplicate prevention is enforced by r2_archive's advisory lock.

$ErrorActionPreference = 'Continue'
$Root = 'C:\Final Year Project'
Set-Location $Root

if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" }
else { $env:PYTHONPATH = $Root }

$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'r2-task-tick.log'

function Write-Log([string]$Message) {
    try {
        $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $Message
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) { Move-Item $LogFile ($LogFile + '.1') -Force -ErrorAction SilentlyContinue }
        Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    } catch {}
}

Write-Log 'stage=start'

$pythonExe = $null
try { $cmd = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($cmd) { $pythonExe = $cmd.Source } } catch {}
if (-not $pythonExe) {
    foreach ($cand in @(
        'C:\Users\Neelakanta\AppData\Local\Programs\Python\Python310\python.exe',
        'C:\Program Files\Python311\python.exe',
        'C:\Program Files\Python310\python.exe'
    )) { if (Test-Path $cand) { $pythonExe = $cand; break } }
}
if (-not $pythonExe) { try { $py = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($py) { $pythonExe = $py.Source } } catch {} }
if (-not $pythonExe) { Write-Log 'FAIL: python executable not found'; Write-Error 'python executable not found'; exit 1 }

$timeoutSec = 480  # bounded: below 10-min schedule
Write-Log "stage=spawn python=$pythonExe timeout=${timeoutSec}s"
$p = $null
try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $pythonExe
    $psi.Arguments = '-m r2_archive.scheduler --task-tick --interval 600'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $Root
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    Write-Log "stage=running pid=$($p.Id)"
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $exited = $p.WaitForExit($timeoutSec * 1000)
    $elapsedMs = [int]$sw.ElapsedMilliseconds
    if (-not $exited) {
        Write-Log "stage_timeout pid=$($p.Id) timeout=${timeoutSec}s elapsed_ms=$elapsedMs"
        try {
            $tkPsi = New-Object System.Diagnostics.ProcessStartInfo
            $tkPsi.FileName = 'taskkill'; $tkPsi.Arguments = "/PID $($p.Id) /T /F"
            $tkPsi.UseShellExecute = $false; $tkPsi.RedirectStandardOutput = $true; $tkPsi.RedirectStandardError = $true; $tkPsi.CreateNoWindow = $true
            $tk = New-Object System.Diagnostics.Process; $tk.StartInfo = $tkPsi; [void]$tk.Start()
            if (-not $tk.WaitForExit(5000)) { try { $tk.Kill() } catch {} }
            try { $tk.Dispose() } catch {}
        } catch { try { $p.Kill() } catch {} }
        try { $p.WaitForExit(3000) | Out-Null } catch {}
        try { $outTask.Wait(500) | Out-Null; $errTask.Wait(500) | Out-Null } catch {}
        Write-Log 'stage=done exit=124'
        exit 124
    }
    if ($elapsedMs -gt (($timeoutSec * 1000) + 2000)) { Write-Log "stage_slow name=r2_task_tick elapsed_ms=$elapsedMs timeout=${timeoutSec}s" }
    $outTask.Wait(10000) | Out-Null; $errTask.Wait(10000) | Out-Null
    $code = [int]$p.ExitCode
    $errTxt = ([string]$errTask.Result).Trim(); $outTxt = ([string]$outTask.Result).Trim(); if ($code -ne 0) { $msg = if ($errTxt) { $errTxt } else { $outTxt }; Write-Log "stage=done exit=$code detail=$($msg.Substring(0, [Math]::Min(400, $msg.Length)))" }
    else { Write-Log "stage=done exit=0" }
    exit $code
} catch {
    Write-Log ("FAIL: " + $_.Exception.Message)
    exit 1
} finally {
    try { if ($p) { $p.Dispose() } } catch {}
}
