# Bounded service recovery watchdog. Registered as a Task Scheduler task.
# Running every 5 minutes (current profile). No credentials in arguments.

$ErrorActionPreference = 'Continue'
$Root = 'C:\Final Year Project'
Set-Location $Root
if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" }
else { $env:PYTHONPATH = $Root }

$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'service-watchdog.log'
$LockFile = Join-Path $LogDir 'service-watchdog.lock'
$script:ExitCode = 0
$script:Outcome = 'success'
$script:MyPid = [System.Diagnostics.Process]::GetCurrentProcess().Id
$KindClusterName = 'scs-phase2'
$KindContext = 'kind-scs-phase2'
$KindNodeName = 'scs-phase2-control-plane'
$ExpectedApiServer = 'https://127.0.0.1:6443'

function Write-Log {
    param([string]$Message)
    try {
        $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $Message
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
            Move-Item $LogFile ($LogFile + '.1') -Force -ErrorAction SilentlyContinue
        }
        Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    } catch {}
}

function Set-Failure([string]$Reason) {
    $script:ExitCode = 1
    $script:Outcome = 'failed'
    Write-Log ("FAIL: " + $Reason)
}
function Set-Degraded([string]$Reason) {
    # Never downgrade: failure(1) > infra_unavailable(2) > success(0)
    if ($script:ExitCode -eq 1) { Write-Log ("DEGRADED_IGNORED_AFTER_FAILURE: " + $Reason); return }
    if ($script:ExitCode -lt 2) { $script:ExitCode = 2; $script:Outcome = 'degraded_infra' }
    Write-Log ("DEGRADED: " + $Reason)
}

# Robust Python discovery
$PythonExe = $null
try { $cmd = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($cmd) { $PythonExe = $cmd.Source } } catch {}
if (-not $PythonExe) {
    foreach ($cand in @(
        'C:\Users\Neelakanta\AppData\Local\Programs\Python\Python310\python.exe',
        'C:\Program Files\Python311\python.exe',
        'C:\Program Files\Python310\python.exe'
    )) { if (Test-Path $cand) { $PythonExe = $cand; break } }
}
if (-not $PythonExe) { try { $py = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($py) { $PythonExe = $py.Source } } catch {} }

$BackendScript = Join-Path $Root 'scripts\serve_backend.py'

function Get-ProcStart([int]$ProcId) {
    try { $p = Get-Process -Id $ProcId -ErrorAction SilentlyContinue; if ($p) { return $p.StartTime.ToString('o') } } catch {}
    return ''
}

function Acquire-Lock([string]$Path, [int]$MaxAgeSec = 600) {
    $now = Get-Date
    if (Test-Path $Path) {
        $stale = $false
        $ownerPid = $null; $ownerStart = ''
        try {
            $obj = Get-Content $Path -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($obj) { $ownerPid = [int]$obj.pid; $ownerStart = [string]$obj.start }
        } catch {}
        if ($ownerPid) {
            $p = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
            if (-not $p) { $stale = $true; Write-Log ("lock stale: pid $ownerPid dead") }
            elseif ($ownerStart -and (Get-ProcStart $ownerPid) -ne $ownerStart) { $stale = $true; Write-Log ("lock stale: pid $ownerPid reused") }
            elseif (-not $ownerStart) {
                $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds
                if ($age -gt $MaxAgeSec) { $stale = $true; Write-Log ("lock stale: unreadable start age ${age}s exceeds ${MaxAgeSec}s") }
                else { return $false }
            } else { return $false } # active verified owner - never reclaim
        } else {
            $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds
            if ($age -gt 120) { $stale = $true; Write-Log 'lock stale: unreadable/legacy' } else { return $false }
        }
        if ($stale) { Remove-Item $Path -Force -ErrorAction SilentlyContinue }
    }
    $payload = @{ pid = $script:MyPid; start = (Get-ProcStart $script:MyPid); script = $MyInvocation.MyCommand.Name; at = (Get-Date).ToString('o') } | ConvertTo-Json -Compress
    try { [System.IO.File]::WriteAllText($Path, $payload, [System.Text.UTF8Encoding]::new($false)); return $true } catch { Write-Log ('lock acquire failed: ' + $_.Exception.Message); return $false }
}

function Release-Lock([string]$Path) {
    try {
        if (Test-Path $Path) {
            $obj = Get-Content $Path -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($obj -and [int]$obj.pid -eq $script:MyPid) { Remove-Item $Path -Force -ErrorAction SilentlyContinue }
        }
    } catch {}
}

function Invoke-BoundedProc {
    param([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec = 15, [string]$Name = 'cmd')
    $p = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe
        $psi.Arguments = (($ArgList | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' ')
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.WorkingDirectory = $Root
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $exited = $p.WaitForExit($TimeoutSec * 1000)
        $elapsedMs = [int]$sw.ElapsedMilliseconds
        if (-not $exited) {
            Write-Log ("stage_timeout name=$Name pid=$($p.Id) timeout=${TimeoutSec}s elapsed_ms=$elapsedMs")
            try {
                $tkPsi = New-Object System.Diagnostics.ProcessStartInfo
                $tkPsi.FileName = 'taskkill'
                $tkPsi.Arguments = "/PID $($p.Id) /T /F"
                $tkPsi.UseShellExecute = $false; $tkPsi.RedirectStandardOutput = $true; $tkPsi.RedirectStandardError = $true; $tkPsi.CreateNoWindow = $true
                $tk = New-Object System.Diagnostics.Process; $tk.StartInfo = $tkPsi; [void]$tk.Start()
                if (-not $tk.WaitForExit(5000)) { try { $tk.Kill() } catch {} }
                try { $tk.Dispose() } catch {}
            } catch { try { $p.Kill() } catch {} }
            try { $p.WaitForExit(3000) | Out-Null } catch {}
            try { $outTask.Wait(500) | Out-Null; $errTask.Wait(500) | Out-Null } catch {}
            return @{ code = -1; text = ''; timed_out = $true; elapsed_ms = $elapsedMs }
        }
        if ($elapsedMs -gt (($TimeoutSec * 1000) + 2000)) { Write-Log ("stage_slow name=$Name elapsed_ms=$elapsedMs timeout=${TimeoutSec}s") }
        $outTask.Wait(5000) | Out-Null; $errTask.Wait(5000) | Out-Null
        return @{ code = [int]$p.ExitCode; text = [string]$outTask.Result; err = [string]$errTask.Result; timed_out = $false }
    } catch {
        Write-Log ("stage_error name=$Name err=" + $_.Exception.Message)
        return @{ code = -2; text = ''; err = $_.Exception.Message; timed_out = $false }
    } finally {
        try { if ($p) { $p.Dispose() } } catch {}
    }
}

function Test-Backend {
    try {
        $r = Invoke-WebRequest -Uri 'http://127.0.0.1:5001/health' -UseBasicParsing -TimeoutSec 5
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}

function Start-Backend {
    if (-not $PythonExe) { Set-Failure 'backend recovery skipped: python not found'; return }
    $listener = Get-NetTCPConnection -LocalPort 5001 -State Listen -ErrorAction SilentlyContinue
    if ($listener) { Write-Log 'port 5001 occupied; no duplicate start'; return }
    $out = Join-Path $LogDir 'backend.out.log'
    $err = Join-Path $LogDir 'backend.err.log'
    foreach ($f in @($out, $err)) { if ((Test-Path $f) -and ((Get-Item $f).Length -gt 5MB)) { Move-Item $f ($f + '.1') -Force -ErrorAction SilentlyContinue } }
    Write-Log 'stage=backend_recover action=start'
    try {
        Start-Process -FilePath $PythonExe -ArgumentList ('"' + $BackendScript + '"') -WorkingDirectory $Root -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err | Out-Null
    } catch { Set-Failure ('backend start failed: ' + $_.Exception.Message); return }
    for ($i = 0; $i -lt 8; $i++) {
        Start-Sleep -Seconds 5
        if (Test-Backend) { Write-Log 'backend recovered'; return }
    }
    Set-Failure 'backend recovery attempt did not become healthy'
}

$haveLock = Acquire-Lock $LockFile 600
if (-not $haveLock) { Write-Log 'lock active; skipping'; exit 0 }
Write-Log 'stage=start'
try {
    try {
        Write-Log 'stage=backend_check'
        if (-not (Test-Backend)) { Start-Backend } else { Write-Log 'backend healthy' }
    } catch { Set-Failure ('backend check error: ' + $_.Exception.Message) }

    try {
        Write-Log 'stage=docker_check'
        $dr = Invoke-BoundedProc -Exe 'docker' -ArgList @('info','--format','{{.ServerVersion}}') -TimeoutSec 15 -Name 'docker_info'
        $dockerOk = ($dr -and $dr.code -eq 0 -and $dr.text.Trim())
        Write-Log ('docker: ' + $(if ($dockerOk) { 'ready' } else { 'unavailable' }))
        if (-not $dockerOk) { Set-Degraded 'docker_unavailable' }
        elseif ($dockerOk) {
            Write-Log 'stage=kind_node_check'
            $kn = Invoke-BoundedProc -Exe 'docker' -ArgList @('inspect','-f','{{.State.Running}}',$KindNodeName) -TimeoutSec 15 -Name 'docker_inspect_kind'
            $knState = if ($kn -and $kn.code -eq 0) { (($kn.text | Out-String).Trim().ToLower()) } else { '' }
            if ($knState -eq 'true') { Write-Log 'kind node running' }
            elseif ($knState -eq 'false') {
                Write-Log 'kind node not running; starting existing node (no recreate)'
                $ks = Invoke-BoundedProc -Exe 'docker' -ArgList @('start',$KindNodeName) -TimeoutSec 30 -Name 'docker_start_kind'
                if ($ks -and $ks.code -eq 0) { Write-Log 'kind node started' } else { Set-Failure 'kind_node_start_failed' }
            } else { Set-Failure 'kind_node_identity_unverified' }
        }
    } catch { Write-Log ('docker check error: ' + $_.Exception.Message) }

    try {
        Write-Log 'stage=r2_task_check'
        $stopFile = Join-Path $Root 'monitoring\r2\scheduler.stop'
        $r2 = Get-ScheduledTask -TaskName 'SecureContainerSandbox_R2Sync' -ErrorAction SilentlyContinue
        if (-not $r2 -and -not (Test-Path $stopFile)) {
            & (Join-Path $Root 'scripts\r2-sync.ps1') task-start | Out-Null
            Write-Log 'R2 scheduler task recreated'
        } elseif ($r2) { Write-Log ('R2 task state: ' + $r2.State) }
    } catch { Write-Log ('R2 check error: ' + $_.Exception.Message) }

    try {
        Write-Log 'stage=security_monitor_check'
        $sec = Get-ScheduledTask -TaskName 'SecureContainerSandbox_SecurityMonitor' -ErrorAction SilentlyContinue
        if (-not $sec) {
            $psExe = (Get-Command powershell.exe -CommandType Application | Select-Object -First 1).Source
            $action = New-ScheduledTaskAction -Execute $psExe -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $Root + '\scripts\security-monitor.ps1"')
            $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
            $settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
            $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
            Register-ScheduledTask -TaskName 'SecureContainerSandbox_SecurityMonitor' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
            Write-Log 'Security monitor task created'
        }
    } catch { Write-Log ('security monitor check error: ' + $_.Exception.Message) }

    try {
        Write-Log 'stage=falco_check'
        $ctx = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('config','view','--minify','--raw','-o',"jsonpath={.clusters[0].cluster.server}") -TimeoutSec 10 -Name 'kubectl_server'
        $server = if ($ctx -and $ctx.code -eq 0) { (($ctx.text | Out-String).Trim()) } else { '' }
        if ($server -ne $ExpectedApiServer) { Write-Log "kube context mismatch: '$server'"; Set-Failure 'kube_context_mismatch' }
        else {
            $fr = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('--context',$KindContext,'get','pods','-n','monitoring','-l','app.kubernetes.io/name=falco','--no-headers') -TimeoutSec 15 -Name 'kubectl_falco'
            if (-not ($fr -and $fr.code -eq 0 -and $fr.text.Trim())) { Write-Log 'Falco pods not visible (no reinstall attempted)'; Set-Degraded 'falco_or_kubectl_unavailable' }
        }
    } catch { Write-Log ('falco check error: ' + $_.Exception.Message) }
    Write-Log ("OUTCOME=$($script:Outcome) stage=done exit=" + $script:ExitCode)
}
finally {
    Release-Lock $LockFile
}
exit $script:ExitCode
