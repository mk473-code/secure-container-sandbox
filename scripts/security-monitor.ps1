# Bounded Falco/detector/response monitor. Runs as a scheduled task.
# Outcomes: exit 0 = success/no-new-events, exit 2 = infra unavailable (skipped), exit 1 = processing failure.

$ErrorActionPreference = 'Continue'
$Root = 'C:\Final Year Project'
Set-Location $Root
if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" } else { $env:PYTHONPATH = $Root }

$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'security-monitor.log'
$LockFile = Join-Path $LogDir 'security-monitor.lock'
$StateFile = Join-Path $Root 'monitoring\alerts\falco-monitor-state.json'
$AlertLog = Join-Path $Root 'monitoring\alerts\alert-log.jsonl'
$IncidentLog = Join-Path $Root 'monitoring\incidents\incident-log.jsonl'
$StreamFile = Join-Path $Root 'monitoring\alerts\falco-stream.log'
$RetryDir = Join-Path $LogDir 'response-retry'
New-Item -ItemType Directory -Force -Path (Split-Path $AlertLog) | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path $IncidentLog) | Out-Null
New-Item -ItemType Directory -Force -Path $RetryDir | Out-Null
$script:ExitCode = 0
$script:Outcome = 'not_set'
$script:MyPid = [System.Diagnostics.Process]::GetCurrentProcess().Id
$KindClusterName = 'scs-phase2'
$KindContext = 'kind-scs-phase2'
$ExpectedApiServer = 'https://127.0.0.1:6443'

function Write-Log([string]$Message) {
    try {
        $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $Message
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) { Move-Item $LogFile ($LogFile + '.1') -Force -ErrorAction SilentlyContinue }
        Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    } catch {}
}
function Set-Outcome([int]$Code, [string]$Outcome, [string]$Detail) {
    # Never downgrade: failure(1) > infra_unavailable(2) > success(0)
    $cur = [int]$script:ExitCode
    if ($cur -eq 1 -and $Code -ne 1) { Write-Log ("OUTCOME_PRESERVED=$($script:Outcome) exit=$cur ignored=$Outcome detail=$Detail"); return }
    $script:ExitCode = $Code; $script:Outcome = $Outcome
    Write-Log ("OUTCOME=$Outcome exit=$Code detail=$Detail")
}

$PythonExe = $null
try { $cmd = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($cmd) { $PythonExe = $cmd.Source } } catch {}
if (-not $PythonExe) { foreach ($cand in @('C:\Users\Neelakanta\AppData\Local\Programs\Python\Python310\python.exe','C:\Program Files\Python311\python.exe','C:\Program Files\Python310\python.exe')) { if (Test-Path $cand) { $PythonExe = $cand; break } } }
if (-not $PythonExe) { Write-Log 'FAIL: python executable not found'; exit 1 }

function Get-ProcStart([int]$ProcId) { try { $p = Get-Process -Id $ProcId -ErrorAction SilentlyContinue; if ($p) { return $p.StartTime.ToString('o') } } catch {}; return '' }
function Acquire-Lock([string]$Path, [int]$MaxAgeSec = 600) {
    $now = Get-Date
    if (Test-Path $Path) {
        $stale = $false; $ownerPid = $null; $ownerStart = ''
        try { $obj = Get-Content $Path -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue; if ($obj) { $ownerPid = [int]$obj.pid; $ownerStart = [string]$obj.start } } catch {}
        if ($ownerPid) {
            $p = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
            if (-not $p) { $stale = $true; Write-Log "lock stale: pid $ownerPid dead" }
            elseif ($ownerStart -and (Get-ProcStart $ownerPid) -ne $ownerStart) { $stale = $true; Write-Log "lock stale: pid $ownerPid reused" }
            elseif (-not $ownerStart) { $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds; if ($age -gt $MaxAgeSec) { $stale = $true; Write-Log "lock stale: unreadable start age ${age}s exceeds ${MaxAgeSec}s" } else { return $false } }
            else { return $false } # active verified owner - never reclaim
        } else { $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds; if ($age -gt 120) { $stale = $true; Write-Log 'lock stale: unreadable/legacy' } else { return $false } }
        if ($stale) { Remove-Item $Path -Force -ErrorAction SilentlyContinue }
    }
    $payload = @{ pid = $script:MyPid; start = (Get-ProcStart $script:MyPid); script = 'security-monitor.ps1'; at = (Get-Date).ToString('o') } | ConvertTo-Json -Compress
    try { [System.IO.File]::WriteAllText($Path, $payload, [System.Text.UTF8Encoding]::new($false)); return $true } catch { Write-Log ('lock acquire failed: ' + $_.Exception.Message); return $false }
}
function Release-Lock([string]$Path) { try { if (Test-Path $Path) { $obj = Get-Content $Path -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue; if ($obj -and [int]$obj.pid -eq $script:MyPid) { Remove-Item $Path -Force -ErrorAction SilentlyContinue } } } catch {} }

function Invoke-BoundedProc {
    param([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec = 20, [string]$Name = 'cmd')
    $p = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe
        $psi.Arguments = (($ArgList | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' ')
        $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true; $psi.WorkingDirectory = $Root
        $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi; [void]$p.Start()
        $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $exited = $p.WaitForExit($TimeoutSec * 1000)
        $elapsedMs = [int]$sw.ElapsedMilliseconds
        if (-not $exited) {
            Write-Log "stage_timeout name=$Name pid=$($p.Id) timeout=${TimeoutSec}s elapsed_ms=$elapsedMs"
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
            return @{ code = -1; text = ''; err = 'timeout'; timed_out = $true; elapsed_ms = $elapsedMs }
        }
        if ($elapsedMs -gt (($TimeoutSec * 1000) + 2000)) { Write-Log "stage_slow name=$Name elapsed_ms=$elapsedMs timeout=${TimeoutSec}s" }
        $outTask.Wait(5000) | Out-Null; $errTask.Wait(5000) | Out-Null
        return @{ code = [int]$p.ExitCode; text = [string]$outTask.Result; err = [string]$errTask.Result; timed_out = $false }
    } catch { Write-Log ("stage_error name=$Name err=" + $_.Exception.Message); return @{ code = -2; text = ''; err = $_.Exception.Message; timed_out = $false } }
    finally { try { if ($p) { $p.Dispose() } } catch {} }
}

function Load-State {
    try { if (Test-Path $StateFile) { return Get-Content $StateFile -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue } } catch {}
    return [pscustomobject]@{ last_checkpoint_utc = ''; seen_hashes = @(); last_pod = '' }
}
function Save-State($state) { try { $json = $state | ConvertTo-Json -Depth 6 -Compress; [System.IO.File]::WriteAllText($StateFile, $json, [System.Text.UTF8Encoding]::new($false)) } catch { Write-Log ('state save failed: ' + $_.Exception.Message) } }
function Get-LineHash([string]$line) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $bytes = [System.Text.Encoding]::UTF8.GetBytes($line); $hash = $sha.ComputeHash($bytes); return ([BitConverter]::ToString($hash)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Invoke-ResponseFile([string]$filePath) {
    $resp = Invoke-BoundedProc -Exe $PythonExe -ArgList @("$Root\monitoring\response.py","--alert-file",$filePath,"--incident-log",$IncidentLog) -TimeoutSec 180 -Name 'response'
    if ($resp -and $resp.code -eq 0) { Write-Log "response exit=0 file=$(Split-Path $filePath -Leaf)"; return $true }
    Write-Log ("response failed code=" + $(if($resp){$resp.code}else{'null'}) + " file=$(Split-Path $filePath -Leaf)")
    return $false
}

$haveLock = Acquire-Lock $LockFile 600
if (-not $haveLock) { Write-Log 'OUTCOME=skipped_lock_active exit=0'; exit 0 }
Write-Log 'stage=start'
try {
    # Retry previously failed response deltas before new detection (preserve unprocessed alerts).
    Write-Log 'stage=kube_identity_check'
    $ctx = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('config','view','--minify','--raw','-o',"jsonpath={.clusters[0].cluster.server}") -TimeoutSec 10 -Name 'kubectl_server'
    $server = if ($ctx -and $ctx.code -eq 0) { (($ctx.text | Out-String).Trim()) } else { '' }
    if ($server -ne $ExpectedApiServer) { Set-Outcome 1 'kube_context_mismatch' ("server='$server' expected='$ExpectedApiServer'"); Write-Log ('stage=done exit=' + $script:ExitCode); return }
    Write-Log 'stage=retry_pending_responses'
    $retryFiles = @(Get-ChildItem $RetryDir -Filter '*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)
    foreach ($rf in $retryFiles) {
        if (Invoke-ResponseFile $rf.FullName) { Remove-Item $rf.FullName -Force -ErrorAction SilentlyContinue }
        else { Set-Outcome 1 'processing_failed' ("response_retry_failed:" + $rf.Name) }
    }

    Write-Log 'stage=kubectl_readyz'
    $kr = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('get','--raw','/readyz') -TimeoutSec 15 -Name 'kubectl_readyz'
    if (-not ($kr -and $kr.code -eq 0)) {
        $detail = if ($kr.timed_out) { 'kubectl_readyz_timeout' } else { 'kubectl_unavailable' }
        Set-Outcome 2 'skipped_infra_unavailable' $detail
        Write-Log ('stage=done exit=' + $script:ExitCode); return
    }

    Write-Log 'stage=falco_pod'
    $pr = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('--context',$KindContext,'get','pods','-n','monitoring','-l','app.kubernetes.io/name=falco','--field-selector=status.phase=Running','-o','jsonpath={.items[0].metadata.name}') -TimeoutSec 15 -Name 'kubectl_falco_pod'
    $pod = if ($pr -and $pr.code -eq 0) { [string]$pr.text.Trim() } else { '' }
    if (-not $pod) { Set-Outcome 2 'skipped_infra_unavailable' 'falco_pod_not_ready'; Write-Log ('stage=done exit=' + $script:ExitCode); return }

    $state = Load-State
    $overlapSec = 180
    $sinceSec = 600
    if ($state.last_checkpoint_utc) {
        try { $last = [DateTimeOffset]::Parse([string]$state.last_checkpoint_utc); $delta = [int]([DateTimeOffset]::UtcNow - $last).TotalSeconds + $overlapSec; if ($delta -lt 120) { $delta = 120 }; if ($delta -gt 7200) { $delta = 7200 }; $sinceSec = $delta } catch {}
    }
    if ([string]$state.last_pod -ne $pod) { Write-Log "falco pod changed: $($state.last_pod) -> $pod; using overlap window"; $sinceSec = [Math]::Max($sinceSec, 900) }

    Write-Log "stage=falco_logs pod=$pod since=${sinceSec}s"
    $logs = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('logs',"--since=${sinceSec}s",'-n','monitoring',$pod,'-c','falco','--tail=500') -TimeoutSec 30 -Name 'kubectl_falco_logs'
    if (-not ($logs -and $logs.code -eq 0)) { Set-Outcome 2 'skipped_infra_unavailable' 'falco_logs_retrieval_failed'; Write-Log ('stage=done exit=' + $script:ExitCode); return }
    $raw = [string]$logs.text
    if (-not $raw.Trim()) {
        $state.last_pod = $pod; $state.last_checkpoint_utc = [DateTimeOffset]::UtcNow.ToString('o'); Save-State $state
        if ($script:ExitCode -eq 0) { Set-Outcome 0 'success_no_new_events' 'no_falco_logs_returned_code0' } else { Write-Log "OUTCOME=$($script:Outcome) exit=$($script:ExitCode) detail=no_falco_logs_returned_code0" }
        Write-Log ('stage=done exit=' + $script:ExitCode); return
    }

    $seen = @{}
    foreach ($h in @($state.seen_hashes)) { if ($h) { $seen[[string]$h] = $true } }
    $newLines = New-Object System.Collections.Generic.List[string]
    $newHashes = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($raw -split "`r?`n")) {
        if (-not $line.Trim()) { continue }
        $h = Get-LineHash $line
        if ($seen.ContainsKey($h)) { continue }
        $seen[$h] = $true; $newLines.Add($line); $newHashes.Add($h)
    }
    Write-Log ("stage=dedup new_lines=" + $newLines.Count)
    if ($newLines.Count -eq 0) {
        $state.last_pod = $pod; $state.last_checkpoint_utc = [DateTimeOffset]::UtcNow.ToString('o'); Save-State $state
        if ($script:ExitCode -eq 0) { Set-Outcome 0 'success_no_new_events' 'dedup_no_new_lines' } else { Write-Log "OUTCOME=$($script:Outcome) exit=$($script:ExitCode) detail=dedup_no_new_lines" }
        Write-Log ('stage=done exit=' + $script:ExitCode); return
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($StreamFile, $newLines, $utf8NoBom)

    $before = if (Test-Path $AlertLog) { (Get-Item $AlertLog).Length } else { 0 }
    Write-Log 'stage=detector'
    $detPsi = New-Object System.Diagnostics.ProcessStartInfo
    $detPsi.FileName = $PythonExe
    $detPsi.Arguments = '"' + "$Root\monitoring\detector.py" + '" --alert-log "' + $AlertLog + '" --allow-alerts'
    $detPsi.UseShellExecute = $false; $detPsi.RedirectStandardInput = $true; $detPsi.RedirectStandardOutput = $true; $detPsi.RedirectStandardError = $true; $detPsi.CreateNoWindow = $true; $detPsi.WorkingDirectory = $Root
    $det = New-Object System.Diagnostics.Process; $det.StartInfo = $detPsi; [void]$det.Start()
    $detOut = $det.StandardOutput.ReadToEndAsync(); $detErr = $det.StandardError.ReadToEndAsync()
    try { $inText = [System.IO.File]::ReadAllText($StreamFile, [System.Text.Encoding]::UTF8); $det.StandardInput.Write($inText); $det.StandardInput.Close() } catch { Write-Log ('detector stdin failed: ' + $_.Exception.Message) }
    if (-not $det.WaitForExit(120000)) {
        Write-Log "stage_timeout name=detector pid=$($det.Id) timeout=120s"
        try {
            $tkPsi = New-Object System.Diagnostics.ProcessStartInfo
            $tkPsi.FileName = 'taskkill'; $tkPsi.Arguments = "/PID $($det.Id) /T /F"
            $tkPsi.UseShellExecute = $false; $tkPsi.RedirectStandardOutput = $true; $tkPsi.RedirectStandardError = $true; $tkPsi.CreateNoWindow = $true
            $tk = New-Object System.Diagnostics.Process; $tk.StartInfo = $tkPsi; [void]$tk.Start()
            if (-not $tk.WaitForExit(5000)) { try { $tk.Kill() } catch {} }
            try { $tk.Dispose() } catch {}
        } catch { try { $det.Kill() } catch {} }
        try { $det.WaitForExit(3000)|Out-Null } catch {}
        try { [System.IO.File]::WriteAllText((Join-Path $LogDir 'detector.out.log'), $detOut.Result) } catch {}
        try { [System.IO.File]::WriteAllText((Join-Path $LogDir 'detector.err.log'), $detErr.Result) } catch {}
        $det.Dispose(); Set-Outcome 1 'processing_failed' 'detector_timeout'; Write-Log ('stage=done exit=' + $script:ExitCode); return
    }
    $detOut.Wait(5000)|Out-Null; $detErr.Wait(5000)|Out-Null
    try { [System.IO.File]::WriteAllText((Join-Path $LogDir 'detector.out.log'), $detOut.Result) } catch {}
    try { [System.IO.File]::WriteAllText((Join-Path $LogDir 'detector.err.log'), $detErr.Result) } catch {}
    $detExit = [int]$det.ExitCode; $det.Dispose()
    $after = if (Test-Path $AlertLog) { (Get-Item $AlertLog).Length } else { 0 }
    Write-Log ("detector exit=$detExit alert_log_growth=" + ($after - $before))
    if ($detExit -ne 0) { Set-Outcome 1 'processing_failed' "detector_exit_$detExit"; Write-Log ('stage=done exit=' + $script:ExitCode); return }

    if ($after -gt $before) {
        Write-Log 'stage=response'
        $deltaFile = Join-Path $RetryDir ('alerts-delta-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $script:MyPid + '.jsonl')
        $fs = [System.IO.File]::Open($AlertLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try { $fs.Seek($before, [System.IO.SeekOrigin]::Begin) | Out-Null; $sr = New-Object System.IO.StreamReader($fs); $delta = $sr.ReadToEnd() } finally { $fs.Close() }
        if ($delta.Trim()) {
            [System.IO.File]::WriteAllText($deltaFile, $delta, $utf8NoBom)
            if (Invoke-ResponseFile $deltaFile) { Remove-Item $deltaFile -Force -ErrorAction SilentlyContinue }
            else { Set-Outcome 1 'processing_failed' 'response_failed_queued_for_retry' }
        }
    }

    # Advance checkpoint after detector success. Alerts are in alert log; failed responses remain queued.
    $merged = New-Object System.Collections.Generic.List[string]
    foreach ($h in $newHashes) { $merged.Add([string]$h) }
    foreach ($h in @($state.seen_hashes)) { if ($h -and -not $merged.Contains([string]$h)) { $merged.Add([string]$h) } }
    while ($merged.Count -gt 800) { $merged.RemoveAt($merged.Count - 1) }
    $state.seen_hashes = @($merged)
    $state.last_pod = $pod
    $state.last_checkpoint_utc = [DateTimeOffset]::UtcNow.ToString('o')
    Save-State $state
    if ($script:ExitCode -eq 0) { Set-Outcome 0 'success' ("processed_new_lines=$($newLines.Count) alert_growth=" + ($after-$before)) }
    Write-Log ("stage=checkpoint saved_hashes=" + $state.seen_hashes.Count)
    Write-Log ('stage=done exit=' + $script:ExitCode)
}
finally {
    Release-Lock $LockFile
}
exit $script:ExitCode
