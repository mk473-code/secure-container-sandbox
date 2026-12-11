# Persistent startup orchestrator for Secure Container Sandbox.
# Registered as a current-user Windows Task Scheduler task at logon.
# No credentials are stored in arguments; all secrets stay in gitignored files.

$ErrorActionPreference = 'Continue'
$Root = 'C:\Final Year Project'
Set-Location $Root
if ($env:PYTHONPATH) { $env:PYTHONPATH = "$Root;$($env:PYTHONPATH)" }
else { $env:PYTHONPATH = $Root }

$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'startup-orchestrator.log'
$script:ExitCode = 0
$script:MyPid = [System.Diagnostics.Process]::GetCurrentProcess().Id
$KindClusterName = 'scs-phase2'
$KindContext = 'kind-scs-phase2'
$KindNodeName = 'scs-phase2-control-plane'
$ExpectedApiServer = 'https://127.0.0.1:6443'

function Write-Log([string]$Message) {
    try {
        $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'), $Message
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) { Move-Item $LogFile ($LogFile + '.1') -Force -ErrorAction SilentlyContinue }
        Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    } catch {}
}
function Set-Failure([string]$Reason) { $script:ExitCode = 1; Write-Log ("FAIL: " + $Reason) }

$PythonExe = $null
try { $cmd = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($cmd) { $PythonExe = $cmd.Source } } catch {}
if (-not $PythonExe) { foreach ($cand in @('C:\Users\Neelakanta\AppData\Local\Programs\Python\Python310\python.exe','C:\Program Files\Python311\python.exe','C:\Program Files\Python310\python.exe')) { if (Test-Path $cand) { $PythonExe = $cand; break } } }
$BackendScript = Join-Path $Root 'scripts\serve_backend.py'

function Invoke-BoundedProc {
    param([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec = 15, [string]$Name = 'cmd')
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
            try { $outTask.Wait(500)|Out-Null; $errTask.Wait(500)|Out-Null } catch {}
            return @{ code = -1; text = ''; timed_out = $true; elapsed_ms = $elapsedMs }
        }
        if ($elapsedMs -gt (($TimeoutSec * 1000) + 2000)) { Write-Log "stage_slow name=$Name elapsed_ms=$elapsedMs timeout=${TimeoutSec}s" }
        $outTask.Wait(5000)|Out-Null; $errTask.Wait(5000)|Out-Null
        return @{ code = [int]$p.ExitCode; text = [string]$outTask.Result; timed_out = $false }
    } catch { Write-Log ("stage_error name=$Name err=" + $_.Exception.Message); return @{ code = -2; text = ''; timed_out = $false } }
    finally { try { if ($p) { $p.Dispose() } } catch {} }
}

function Wait-ForDocker([int]$Seconds = 240) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-BoundedProc -Exe 'docker' -ArgList @('info','--format','{{.ServerVersion}}') -TimeoutSec 15 -Name 'docker_info'
        if ($r -and $r.code -eq 0 -and $r.text.Trim()) { return $true }
        Start-Sleep -Seconds 5
    }
    return $false
}
function Ensure-KindNode {
    $r = Invoke-BoundedProc -Exe 'docker' -ArgList @('inspect','-f','{{.State.Running}}',$KindNodeName) -TimeoutSec 15 -Name 'docker_inspect_kind'
    if (-not $r -or $r.code -ne 0) { Write-Log "kind node inspect failed (no recreate): $($r.err)"; return $false }
    $running = (($r.text | Out-String).Trim().ToLower())
    if ($running -eq 'true') { Write-Log 'kind node already running'; return $true }
    if ($running -eq 'false') {
        Write-Log 'stage=kind_node_start'
        $s = Invoke-BoundedProc -Exe 'docker' -ArgList @('start',$KindNodeName) -TimeoutSec 30 -Name 'docker_start_kind'
        if ($s -and $s.code -eq 0) { Write-Log 'kind node started'; return $true }
        Write-Log "kind node start failed: $($s.err)"; return $false
    }
    Write-Log "kind node state unknown: $running"; return $false
}
function Test-KubeContext {
    $r = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('config','view','--minify','--raw','-o',"jsonpath={.clusters[0].cluster.server}") -TimeoutSec 10 -Name 'kubectl_server'
    $server = if ($r -and $r.code -eq 0) { (($r.text | Out-String).Trim()) } else { '' }
    if ($server -ne $ExpectedApiServer) { Write-Log "FAIL: kubectl server '$server' != expected '$ExpectedApiServer'"; return $false }
    return $true
}
function Wait-ForKube([int]$Seconds = 180) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('--context',$KindContext,'get','nodes','--no-headers') -TimeoutSec 15 -Name 'kubectl_nodes'
        if ($r -and $r.code -eq 0 -and $r.text.Trim()) { return $true }
        Start-Sleep -Seconds 5
    }
    return $false
}
function Test-Backend { try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:5001/health' -UseBasicParsing -TimeoutSec 5; return ($r.StatusCode -eq 200) } catch { return $false } }
function Start-Backend {
    if (Test-Backend) { Write-Log 'backend already healthy'; return }
    if (-not $PythonExe) { Set-Failure 'python not found for backend start'; return }
    $listener = Get-NetTCPConnection -LocalPort 5001 -State Listen -ErrorAction SilentlyContinue
    if ($listener) { Write-Log 'port 5001 occupied by another process; not starting duplicate'; return }
    $out = Join-Path $LogDir 'backend.out.log'; $err = Join-Path $LogDir 'backend.err.log'
    foreach ($f in @($out,$err)) { if ((Test-Path $f) -and ((Get-Item $f).Length -gt 5MB)) { Move-Item $f ($f + '.1') -Force -ErrorAction SilentlyContinue } }
    Write-Log 'stage=backend_start'
    try { Start-Process -FilePath $PythonExe -ArgumentList ('"' + $BackendScript + '"') -WorkingDirectory $Root -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err | Out-Null } catch { Set-Failure ('backend start failed: ' + $_.Exception.Message); return }
    for ($i=0; $i -lt 12; $i++) { Start-Sleep -Seconds 5; if (Test-Backend) { Write-Log 'backend started and healthy'; return } }
    Set-Failure 'backend start did not become healthy within 60s'
}

function Test-TraceeCollector {
    $procs = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -and $_.CommandLine -like '*tracee_windows_collector.py*' }
    return [bool]$procs
}
function Start-TraceeCollector {
    $script = Join-Path $Root 'scripts\tracee_windows_collector.py'
    if (-not (Test-Path $script)) { Write-Log 'tracee collector script missing'; return }
    if (Test-TraceeCollector) { Write-Log 'tracee collector already running'; return }
    if (-not $PythonExe) { Write-Log 'python not found for tracee collector'; return }
    $out = Join-Path $LogDir 'tracee-windows-collector.out.log'; $err = Join-Path $LogDir 'tracee-windows-collector.err.log'
    foreach ($f in @($out,$err)) { if ((Test-Path $f) -and ((Get-Item $f).Length -gt 5MB)) { Move-Item $f ($f + '.1') -Force -ErrorAction SilentlyContinue } }
    Write-Log 'stage=tracee_collector_start'
    try { Start-Process -FilePath $PythonExe -ArgumentList ('"' + $script + '"') -WorkingDirectory $Root -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err | Out-Null; Write-Log 'tracee collector started' } catch { Write-Log ('tracee collector start failed: ' + $_.Exception.Message) }
}

Write-Log 'stage=startup_begin'
try {
    if (-not (Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue)) {
        $exe = 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
        $exe2 = 'C:\Users\Neelakanta\AppData\Local\Programs\DockerDesktop\Docker Desktop.exe'
        if (Test-Path $exe) { Start-Process -FilePath $exe -ErrorAction SilentlyContinue; Write-Log 'Docker Desktop launched' }
        elseif (Test-Path $exe2) { Start-Process -FilePath $exe2 -ErrorAction SilentlyContinue; Write-Log 'Docker Desktop launched' }
    }
    Start-Backend

    Write-Log 'stage=wait_docker'
    if (Wait-ForDocker) { Write-Log 'docker daemon ready' } else { Set-Failure 'docker daemon NOT ready' }

    if ($script:ExitCode -eq 0) {
        Write-Log 'stage=ensure_kind_node'
        $kindOk = Ensure-KindNode
        if (-not $kindOk) { Set-Failure 'kind node unavailable (no cluster recreate attempted)' }
    }

    if ($script:ExitCode -eq 0) {
        Write-Log 'stage=wait_kube'
        if (Wait-ForKube) {
            Write-Log 'kubernetes API ready'
            if (-not (Test-KubeContext)) { Set-Failure 'kube context identity mismatch' }
            else {
                $dep = Invoke-BoundedProc -Exe 'kubectl' -ArgList @('--context',$KindContext,'get','deployment','secure-container-sandbox','-n','secure-container-sandbox','--no-headers') -TimeoutSec 15 -Name 'kubectl_dep'
                Write-Log ("sandbox deployment: " + $(if ($dep -and $dep.code -eq 0 -and $dep.text.Trim()) { 'present' } else { 'MISSING/UNKNOWN' }))
            }
        } else { Set-Failure 'kubernetes API NOT ready' }
    }

    if ($script:ExitCode -eq 0) {
        Write-Log 'stage=ensure_tracee_collector'
        Start-TraceeCollector
    }

    Write-Log 'stage=ensure_tasks'
    $r2 = Get-ScheduledTask -TaskName 'SecureContainerSandbox_R2Sync' -ErrorAction SilentlyContinue
    if (-not $r2) { & (Join-Path $Root 'scripts\r2-sync.ps1') task-start | Out-Null; Write-Log 'R2 scheduler task created' } else { Write-Log ('R2 scheduler task state: ' + $r2.State) }
    $sec = Get-ScheduledTask -TaskName 'SecureContainerSandbox_SecurityMonitor' -ErrorAction SilentlyContinue
    if (-not $sec) { Write-Log 'Security monitor task missing (will be recreated by watchdog)' } else { Write-Log ('Security monitor task state: ' + $sec.State) }

    Write-Log ('stage=done exit=' + $script:ExitCode)
} catch { Set-Failure ('startup orchestrator exception: ' + $_.Exception.Message) }
exit $script:ExitCode
