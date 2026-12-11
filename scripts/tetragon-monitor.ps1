# Bounded Tetragon/detector/response monitor (Phase 2). Scheduled-task ready but NOT enabled by this change.
# Source: /var/log/tetragon/tetragon.log inside kind node (JSON export).
# Outcomes: exit 0 = success/no-new-events, exit 2 = infra unavailable (skipped), exit 1 = processing failure.

$ErrorActionPreference = 'Continue'
$Root = 'C:\Final Year Project'
Set-Location $Root
if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" } else { $env:PYTHONPATH = $Root }

$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'tetragon-monitor.log'
$LockFile = Join-Path $LogDir 'tetragon-monitor.lock'
$StateFile = Join-Path $Root 'monitoring\alerts\tetragon-monitor-state.json'
$AlertLog = Join-Path $Root 'monitoring\alerts\alert-log.jsonl'
$IncidentLog = Join-Path $Root 'monitoring\incidents\incident-log.jsonl'
$StreamFile = Join-Path $Root 'monitoring\alerts\tetragon-stream.log'
$RetryDir = Join-Path $LogDir 'response-retry'
$CutoverFile = Join-Path $Root 'monitoring\alerts\tetragon-cutover.json'
New-Item -ItemType Directory -Force -Path (Split-Path $AlertLog) | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path $IncidentLog) | Out-Null
New-Item -ItemType Directory -Force -Path $RetryDir | Out-Null
$script:ExitCode = 0
$script:Outcome = 'not_set'
$script:MyPid = [System.Diagnostics.Process]::GetCurrentProcess().Id
$KindClusterName = 'scs-phase2'
$KindContext = 'kind-scs-phase2'
$ExpectedApiServer = 'https://127.0.0.1:6443'
$NodeName = 'scs-phase2-control-plane'
$TetragonLog = '/var/log/tetragon/tetragon.log'
$MaxBytes = 1048576  # 1MB per tick

function Write-Log([string]$Message) {
    try {
        $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $Message
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) { Move-Item $LogFile ($LogFile + '.1') -Force -ErrorAction SilentlyContinue }
        Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    } catch {}
}
function Set-Outcome([int]$Code, [string]$Outcome, [string]$Detail) {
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
            else { return $false }
        } else { $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds; if ($age -gt 120) { $stale = $true; Write-Log 'lock stale: unreadable/legacy' } else { return $false } }
        if ($stale) { Remove-Item $Path -Force -ErrorAction SilentlyContinue }
    }
    $payload = @{ pid = $script:MyPid; start = (Get-ProcStart $script:MyPid); script = 'tetragon-monitor.ps1'; at = (Get-Date).ToString('o') } | ConvertTo-Json -Compress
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
            try { & taskkill /PID $($p.Id) /T /F 2>$null | Out-Null } catch { try { $p.Kill() } catch {} }
            try { $p.WaitForExit(3000) | Out-Null } catch {}
            try { $outTask.Wait(500) | Out-Null; $errTask.Wait(500) | Out-Null } catch {}
            return @{ code = -1; text = ''; err = 'timeout'; timed_out = $true; elapsed_ms = $elapsedMs }
        }
        $outTask.Wait(5000) | Out-Null; $errTask.Wait(5000) | Out-Null
        return @{ code = [int]$p.ExitCode; text = [string]$outTask.Result; err = [string]$errTask.Result; timed_out = $false }
    } catch { Write-Log ("stage_error name=$Name err=" + $_.Exception.Message); return @{ code = -2; text = ''; err = $_.Exception.Message; timed_out = $false } }
    finally { try { if ($p) { $p.Dispose() } } catch {} }
}

function Load-State {
    try { if (Test-Path $StateFile) { return Get-Content $StateFile -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue } } catch {}
    return [pscustomobject]@{ byte_offset = 0; partial_line = ''; last_inode = ''; last_size = 0 }
}
function Save-State($state) { try { $json = $state | ConvertTo-Json -Depth 6 -Compress; [System.IO.File]::WriteAllText($StateFile, $json, [System.Text.UTF8Encoding]::new($false)) } catch { Write-Log ('state save failed: ' + $_.Exception.Message) } }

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
    Write-Log 'stage=cutover_check'
    if (-not (Test-Path $CutoverFile)) { Set-Outcome 1 'cutover_missing_fail_closed' "missing $CutoverFile"; Write-Log ('stage=done exit=' + $script:ExitCode); return }
    try {
        $cut = Get-Content $CutoverFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $cutVal = [string]($cut.cutover_time)
        if (-not $cutVal) { $cutVal = [string]($cut.cutover_utc) }
        if (-not $cutVal) { throw 'cutover_time missing' }
        [DateTimeOffset]::Parse($cutVal) | Out-Null
        Write-Log "cutover_ok=$cutVal"
    } catch { Set-Outcome 1 'cutover_invalid_fail_closed' $_.Exception.Message; Write-Log ('stage=done exit=' + $script:ExitCode); return }
    Write-Log 'stage=retry_pending_responses'
    $retryFiles = @(Get-ChildItem $RetryDir -Filter '*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)
    foreach ($rf in $retryFiles) {
        if (Invoke-ResponseFile $rf.FullName) { Remove-Item $rf.FullName -Force -ErrorAction SilentlyContinue }
        else { Set-Outcome 1 'processing_failed' ("response_retry_failed:" + $rf.Name) }
    }

    Write-Log 'stage=kube_identity_check'
    $ctx = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('--context',$KindContext,'config','view','--minify','--raw','-o',"jsonpath={.clusters[0].cluster.server}") -TimeoutSec 10 -Name 'kubectl_server'
    $server = if ($ctx -and $ctx.code -eq 0) { (($ctx.text | Out-String).Trim()) } else { '' }
    if ($server -ne $ExpectedApiServer) { Set-Outcome 1 'kube_context_mismatch' ("server='$server' expected='$ExpectedApiServer'"); Write-Log ('stage=done exit=' + $script:ExitCode); return }

    Write-Log 'stage=docker_check'
    $dr = Invoke-BoundedProc -Exe 'docker' -ArgList @('exec',$NodeName,'sh','-c',"test -r $TetragonLog && stat -c %s:%i $TetragonLog") -TimeoutSec 15 -Name 'tetragon_log_stat'
    if (-not ($dr -and $dr.code -eq 0)) { Set-Outcome 2 'skipped_infra_unavailable' 'tetragon_log_unavailable'; Write-Log ('stage=done exit=' + $script:ExitCode); return }
    $stat = (($dr.text | Out-String).Trim())
    $parts = $stat.Split(':')
    $size = [int64]$parts[0]; $inode = if ($parts.Count -gt 1) { $parts[1] } else { '' }
    $state = Load-State
    $offset = [int64]$state.byte_offset
    if ($inode -and $state.last_inode -and $inode -ne [string]$state.last_inode) { Write-Log "log rotation detected inode $($state.last_inode)->$inode; resetting offset"; $offset = 0; $state.partial_line = '' }
    if ($size -lt $offset) { Write-Log "log truncated size=$size < offset=$offset; resetting offset"; $offset = 0; $state.partial_line = '' }
    if ($size -eq $offset) {
        $state.last_inode = $inode; $state.last_size = $size; Save-State $state
        if ($script:ExitCode -eq 0) { Set-Outcome 0 'success_no_new_events' 'no_new_bytes' } else { Write-Log "OUTCOME=$($script:Outcome) exit=$($script:ExitCode) detail=no_new_bytes" }
        Write-Log ('stage=done exit=' + $script:ExitCode); return
    }

    $toRead = [int64]([Math]::Min($MaxBytes, ($size - $offset)))
    Write-Log "stage=read offset=$offset bytes=$toRead size=$size"
    $rd = Invoke-BoundedProc -Exe 'docker' -ArgList @('exec',$NodeName,'sh','-c',"tail -c +$($offset + 1) $TetragonLog | head -c $toRead") -TimeoutSec 30 -Name 'tetragon_log_read'
    if (-not ($rd -and $rd.code -eq 0)) { Set-Outcome 2 'skipped_infra_unavailable' 'tetragon_log_read_failed'; Write-Log ('stage=done exit=' + $script:ExitCode); return }
    $chunk = [string]$rd.text
    $newOffset = $offset + [System.Text.Encoding]::UTF8.GetByteCount($chunk)
    $carry = [string]$state.partial_line
    $text = $carry + $chunk
    $lines = [System.Collections.Generic.List[string]]::new()
    $parts2 = $text -split "`n"
    $lastIdx = $parts2.Count - 1
    for ($i=0; $i -lt $parts2.Count; $i++) {
        $l = $parts2[$i].TrimEnd("`r")
        if ($i -eq $lastIdx) {
            # last segment is partial unless chunk ended with newline
            if ($chunk.EndsWith("`n")) { if ($l.Trim()) { $lines.Add($l) }; $state.partial_line = '' }
            else { $state.partial_line = $l }
        } else {
            if ($l.Trim()) { $lines.Add($l) }
        }
    }

    # bounded: keep only complete JSON lines
    $jsonLines = [System.Collections.Generic.List[string]]::new()
    foreach ($l in $lines) { if ($l.Trim().StartsWith('{')) { $jsonLines.Add($l) } }
    Write-Log ("stage=parse complete_lines=" + $jsonLines.Count + " partial_carry=" + ([string]$state.partial_line).Length)
    if ($jsonLines.Count -eq 0) {
        $state.byte_offset = $newOffset; $state.last_inode = $inode; $state.last_size = $size; Save-State $state
        if ($script:ExitCode -eq 0) { Set-Outcome 0 'success_no_new_events' 'no_complete_json_lines' } else { Write-Log "OUTCOME=$($script:Outcome) exit=$($script:ExitCode) detail=no_complete_json_lines" }
        Write-Log ('stage=done exit=' + $script:ExitCode); return
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($StreamFile, $jsonLines, $utf8NoBom)

    $before = if (Test-Path $AlertLog) { (Get-Item $AlertLog).Length } else { 0 }
    Write-Log 'stage=detector'
    $detArgs = @("$Root\monitoring\detector.py","--alert-log",$AlertLog,"--allow-alerts","--require-cutover","--cutover-file",$CutoverFile)
    $detPsi = New-Object System.Diagnostics.ProcessStartInfo
    $detPsi.FileName = $PythonExe
    $detPsi.Arguments = (($detArgs | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' ')
    $detPsi.UseShellExecute = $false; $detPsi.RedirectStandardInput = $true; $detPsi.RedirectStandardOutput = $true; $detPsi.RedirectStandardError = $true; $detPsi.CreateNoWindow = $true; $detPsi.WorkingDirectory = $Root
    $det = New-Object System.Diagnostics.Process; $det.StartInfo = $detPsi; [void]$det.Start()
    $detOut = $det.StandardOutput.ReadToEndAsync(); $detErr = $det.StandardError.ReadToEndAsync()
    try { $inText = [System.IO.File]::ReadAllText($StreamFile, [System.Text.Encoding]::UTF8); $det.StandardInput.Write($inText); $det.StandardInput.Close() } catch { Write-Log ('detector stdin failed: ' + $_.Exception.Message) }
    if (-not $det.WaitForExit(120000)) {
        try { & taskkill /PID $($det.Id) /T /F 2>$null | Out-Null } catch { try { $det.Kill() } catch {} }
        try { $det.WaitForExit(3000)|Out-Null } catch {}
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
        $deltaFile = Join-Path $RetryDir ('alerts-delta-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $script:MyPid + '.jsonl')
        $fs = [System.IO.File]::Open($AlertLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try { $fs.Seek($before, [System.IO.SeekOrigin]::Begin) | Out-Null; $sr = New-Object System.IO.StreamReader($fs); $delta = $sr.ReadToEnd() } finally { $fs.Close() }
        if ($delta.Trim()) {
            [System.IO.File]::WriteAllText($deltaFile, $delta, $utf8NoBom)
            if (Invoke-ResponseFile $deltaFile) { Remove-Item $deltaFile -Force -ErrorAction SilentlyContinue }
            else { Set-Outcome 1 'processing_failed' 'response_failed_queued_for_retry' }
        }
    }

    # Advance checkpoint only after detector success.
    $state.byte_offset = $newOffset; $state.last_inode = $inode; $state.last_size = $size
    Save-State $state
    if ($script:ExitCode -eq 0) { Set-Outcome 0 'success' ("processed_lines=$($jsonLines.Count) alert_growth=" + ($after-$before)) }
    Write-Log ('stage=done exit=' + $script:ExitCode)
}
finally {
    Release-Lock $LockFile
}
exit $script:ExitCode
