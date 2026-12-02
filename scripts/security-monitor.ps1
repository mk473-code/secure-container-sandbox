# Bounded Falco/detector/response monitor. Runs as a scheduled task.
# Uses existing supported architecture: kubectl logs -> monitoring.detector -> monitoring.response.
# No duplicate instances (lock file). No action when Kubernetes is unavailable.

$ErrorActionPreference = 'Continue'
$Root = 'C:\Final Year Project'
Set-Location $Root
if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" } else { $env:PYTHONPATH = $Root }
$PythonExe = (Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'security-monitor.log'
$LockFile = Join-Path $LogDir 'security-monitor.lock'
$AlertLog = Join-Path $Root 'monitoring\alerts\alert-log.jsonl'
$IncidentLog = Join-Path $Root 'monitoring\incidents\incident-log.jsonl'
$StreamFile = Join-Path $Root 'monitoring\alerts\falco-stream.log'
New-Item -ItemType Directory -Force -Path (Split-Path $AlertLog) | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path $IncidentLog) | Out-Null

if (Test-Path $LockFile) {
    $age = (Get-Date) - (Get-Item $LockFile).LastWriteTime
    if ($age.TotalSeconds -lt 170) { exit 0 }
}
New-Item -ItemType File -Force -Path $LockFile | Out-Null

function Write-Log([string]$Message) {
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $Message
    if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) { Move-Item $LogFile ($LogFile + '.1') -Force }
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}
function Invoke-Bounded([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec = 20) {
    try {
        $job = Start-Job -ScriptBlock { param($e,$a) & $e @a 2>$null | Out-String; $LASTEXITCODE } -ArgumentList $Exe,$ArgList
        $done = Wait-Job $job -Timeout $TimeoutSec
        if (-not $done) { Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue; return $null }
        $out = Receive-Job $job -ErrorAction SilentlyContinue
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        if ($out -is [array]) { return @{ code=[int]$out[-1]; text=[string](($out|Select-Object -SkipLast 1) -join "`n") } }
        return @{ code=[int]$out; text='' }
    } catch { return $null }
}

try {
    $kr = Invoke-Bounded -Exe 'kubectl' -ArgList @('get','--raw','/readyz') -TimeoutSec 15
    if (-not ($kr -and $kr.code -eq 0)) { Write-Log 'kubernetes unavailable; skipping monitor cycle'; return }
    $pr = Invoke-Bounded -Exe 'kubectl' -ArgList @('get','pods','-n','monitoring','-l','app.kubernetes.io/name=falco','--field-selector=status.phase=Running','-o','jsonpath={.items[0].metadata.name}') -TimeoutSec 15
    $pod = if ($pr -and $pr.code -eq 0) { $pr.text.Trim() } else { '' }
    if (-not $pod) { Write-Log 'falco pod not ready; skipping'; return }

    $logs = Invoke-Bounded -Exe 'kubectl' -ArgList @('logs','--since=3m','-n','monitoring',$pod,'-c','falco','--tail=200') -TimeoutSec 30
    if (-not ($logs -and $logs.code -eq 0 -and $logs.text.Trim())) { Write-Log 'no falco logs retrieved'; return }
    [System.IO.File]::WriteAllText($StreamFile, $logs.text, [System.Text.Encoding]::UTF8)

    $before = if (Test-Path $AlertLog) { (Get-Item $AlertLog).Length } else { 0 }
    $det = Start-Process -FilePath $PythonExe -ArgumentList "`"$Root\monitoring\detector.py`" --alert-log `"$AlertLog`" --allow-alerts" -WorkingDirectory $Root -NoNewWindow -Wait -PassThru -RedirectStandardInput $StreamFile -RedirectStandardOutput (Join-Path $LogDir 'detector.out.log') -RedirectStandardError (Join-Path $LogDir 'detector.err.log')
    $after = if (Test-Path $AlertLog) { (Get-Item $AlertLog).Length } else { 0 }
    Write-Log ("detector exit={0} alert_log_growth={1}" -f $det.ExitCode, ($after - $before))
    if ($after -gt $before) {
        $deltaFile = Join-Path $LogDir 'alerts-delta.jsonl'
        $fs = [System.IO.File]::Open($AlertLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try { $fs.Seek($before, [System.IO.SeekOrigin]::Begin) | Out-Null; $sr = New-Object System.IO.StreamReader($fs); $delta = $sr.ReadToEnd() } finally { $fs.Close() }
        if ($delta.Trim()) {
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($deltaFile, $delta, $utf8NoBom)
            $resp = Start-Process -FilePath $PythonExe -ArgumentList "`"$Root\monitoring\response.py`" --alert-file `"$deltaFile`" --incident-log `"$IncidentLog`"" -WorkingDirectory $Root -NoNewWindow -Wait -PassThru -RedirectStandardOutput (Join-Path $LogDir 'response.out.log') -RedirectStandardError (Join-Path $LogDir 'response.err.log')
            Write-Log ("response exit={0}" -f $resp.ExitCode)
        }
    }
}
finally {
    Remove-Item $LockFile -Force -ErrorAction SilentlyContinue
}