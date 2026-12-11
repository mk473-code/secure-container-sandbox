import json, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

def run_ps(script, timeout=60):
    r = subprocess.run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True, timeout=timeout, cwd=str(ROOT))
    return r.returncode, r.stdout.strip(), r.stderr.strip()

class TestWatchdogLock(unittest.TestCase):
    def test_active_lock_not_reclaimed(self):
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "w.lock"
            # create lock owned by current process (alive)
            pid = os.getpid()
            # get start time via PS
            code, out, err = run_ps(f"(Get-Process -Id {pid}).StartTime.ToString('o')")
            self.assertEqual(code, 0, err)
            lock.write_text(json.dumps({"pid": pid, "start": out, "script": "t", "at": "now"}), encoding="utf-8")
            ps = f"""
$ErrorActionPreference='Continue'
$LockFile='{str(lock).replace(chr(92),chr(92)*2)}'
$script:MyPid=[System.Diagnostics.Process]::GetCurrentProcess().Id
function Get-ProcStart([int]$ProcId) {{ try {{ $p=Get-Process -Id $ProcId -ErrorAction SilentlyContinue; if($p){{return $p.StartTime.ToString('o')}} }} catch {{}}; return '' }}
function Acquire-Lock([string]$Path, [int]$MaxAgeSec = 600) {{
  $now = Get-Date
  if (Test-Path $Path) {{
    $stale = $false; $ownerPid=$null; $ownerStart=''
    try {{ $obj = Get-Content $Path -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue; if($obj){{ $ownerPid=[int]$obj.pid; $ownerStart=[string]$obj.start }} }} catch {{}}
    if ($ownerPid) {{
      $p = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
      if (-not $p) {{ $stale=$true }}
      elseif ($ownerStart -and (Get-ProcStart $ownerPid) -ne $ownerStart) {{ $stale=$true }}
      elseif (-not $ownerStart) {{ $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds; if($age -gt $MaxAgeSec){{ $stale=$true }} else {{ return $false }} }}
      else {{ return $false }}
    }} else {{ return $false }}
    if ($stale) {{ Remove-Item $Path -Force -ErrorAction SilentlyContinue }}
  }}
  return $true
}}
$r = Acquire-Lock $LockFile 1
if ($r) {{ 'ACQUIRED' }} else {{ 'SKIPPED' }}
"""
            code, out, err = run_ps(ps)
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines()[-1].strip(), 'SKIPPED')

    def test_dead_pid_lock_reclaimed(self):
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "w.lock"
            lock.write_text(json.dumps({"pid": 999999, "start": "2000-01-01T00:00:00+00:00", "script": "t", "at": "now"}), encoding="utf-8")
            ps = f"""
$ErrorActionPreference='Continue'
$LockFile='{str(lock).replace(chr(92),chr(92)*2)}'
$script:MyPid=[System.Diagnostics.Process]::GetCurrentProcess().Id
function Get-ProcStart([int]$ProcId) {{ try {{ $p=Get-Process -Id $ProcId -ErrorAction SilentlyContinue; if($p){{return $p.StartTime.ToString('o')}} }} catch {{}}; return '' }}
function Acquire-Lock([string]$Path, [int]$MaxAgeSec = 600) {{
  $now = Get-Date
  if (Test-Path $Path) {{
    $stale = $false; $ownerPid=$null; $ownerStart=''
    try {{ $obj = Get-Content $Path -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue; if($obj){{ $ownerPid=[int]$obj.pid; $ownerStart=[string]$obj.start }} }} catch {{}}
    if ($ownerPid) {{
      $p = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
      if (-not $p) {{ $stale=$true }}
      elseif ($ownerStart -and (Get-ProcStart $ownerPid) -ne $ownerStart) {{ $stale=$true }}
      elseif (-not $ownerStart) {{ $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds; if($age -gt $MaxAgeSec){{ $stale=$true }} else {{ return $false }} }}
      else {{ return $false }}
    }} else {{ return $false }}
    if ($stale) {{ Remove-Item $Path -Force -ErrorAction SilentlyContinue }}
  }}
  return $true
}}
$r = Acquire-Lock $LockFile 1
if ($r) {{ 'ACQUIRED' }} else {{ 'SKIPPED' }}
"""
            code, out, err = run_ps(ps)
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines()[-1].strip(), 'ACQUIRED')

class TestSecurityMonitorOutcome(unittest.TestCase):
    def test_outcome_no_downgrade(self):
        ps = r"""
$script:ExitCode=0; $script:Outcome='not_set'
function Set-Outcome([int]$Code, [string]$Outcome, [string]$Detail) {
  $cur=[int]$script:ExitCode
  if ($cur -eq 1 -and $Code -ne 1) { return }
  $script:ExitCode=$Code; $script:Outcome=$Outcome
}
Set-Outcome 1 'processing_failed' 'resp'
Set-Outcome 2 'skipped_infra_unavailable' 'k8s'
Set-Outcome 0 'success' 'ok'
"$($script:ExitCode):$($script:Outcome)"
"""
        code, out, err = run_ps(ps)
        self.assertEqual(code, 0, err)
        self.assertIn('1:processing_failed', out)

class TestBoundedProcess(unittest.TestCase):
    def test_timeout_kills_child(self):
        # Start a long-running child via Process and ensure timeout returns -1
        ps = r"""
$ErrorActionPreference='Continue'
$Root=(Get-Location).Path
function Invoke-BoundedProc { param([string]$Exe,[string[]]$ArgList,[int]$TimeoutSec=2,[string]$Name='cmd')
  $p=$null
  try {
    $psi=New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName=$Exe; $psi.Arguments=($ArgList -join ' ')
    $psi.UseShellExecute=$false; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true; $psi.CreateNoWindow=$true
    $p=New-Object System.Diagnostics.Process; $p.StartInfo=$psi; [void]$p.Start()
    $outTask=$p.StandardOutput.ReadToEndAsync(); $errTask=$p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec*1000)) {
      try { & taskkill /PID $($p.Id) /T /F 2>$null | Out-Null } catch { try { $p.Kill() } catch {} }
      try { $p.WaitForExit(3000)|Out-Null } catch {}
      return -1
    }
    return [int]$p.ExitCode
  } finally { try { if($p){$p.Dispose()} } catch {} }
}
Invoke-BoundedProc -Exe 'powershell.exe' -ArgList @('-NoProfile','-Command','Start-Sleep -Seconds 30') -TimeoutSec 2 -Name 'sleep'
"""
        t0 = time.time()
        code, out, err = run_ps(ps, timeout=30)
        dt = time.time() - t0
        self.assertEqual(code, 0, err)
        self.assertIn('-1', out)
        self.assertLess(dt, 15)


    def test_reused_pid_lock_reclaimed(self):
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "w.lock"
            pid = os.getpid()
            code, out, err = run_ps(f"(Get-Process -Id {pid}).StartTime.ToString('o')")
            self.assertEqual(code, 0, err)
            # store wrong start time for live PID -> should be treated as stale/reused
            lock.write_text(json.dumps({"pid": pid, "start": "1999-01-01T00:00:00.0000000+00:00", "script": "t", "at": "now"}), encoding="utf-8")
            ps = f"""
$ErrorActionPreference='Continue'
$LockFile='{str(lock).replace(chr(92),chr(92)*2)}'
function Get-ProcStart([int]$ProcId) {{ try {{ $p=Get-Process -Id $ProcId -ErrorAction SilentlyContinue; if($p){{return $p.StartTime.ToString('o')}} }} catch {{}}; return '' }}
function Acquire-Lock([string]$Path, [int]$MaxAgeSec = 600) {{
  $now = Get-Date
  if (Test-Path $Path) {{
    $stale = $false; $ownerPid=$null; $ownerStart=''
    try {{ $obj = Get-Content $Path -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue; if($obj){{ $ownerPid=[int]$obj.pid; $ownerStart=[string]$obj.start }} }} catch {{}}
    if ($ownerPid) {{
      $p = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
      if (-not $p) {{ $stale=$true }}
      elseif ($ownerStart -and (Get-ProcStart $ownerPid) -ne $ownerStart) {{ $stale=$true }}
      elseif (-not $ownerStart) {{ $age = ($now - (Get-Item $Path).LastWriteTime).TotalSeconds; if($age -gt $MaxAgeSec){{ $stale=$true }} else {{ return $false }} }}
      else {{ return $false }}
    }} else {{ return $false }}
    if ($stale) {{ Remove-Item $Path -Force -ErrorAction SilentlyContinue }}
  }}
  return $true
}}
$r = Acquire-Lock $LockFile 1
if ($r) {{ 'ACQUIRED' }} else {{ 'SKIPPED' }}
"""
            code, out, err = run_ps(ps)
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines()[-1].strip(), 'ACQUIRED')

class TestSecurityMonitorQueue(unittest.TestCase):
    def test_failed_response_remains_queued_until_success(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            retry = td / 'retry'
            retry.mkdir()
            f = retry / 'alerts-delta-test.jsonl'
            f.write_text('{"rule":"Sandbox Shell Spawned"}\n', encoding='utf-8')
            pyfail = td / 'fail.py'
            pyfail.write_text('import sys; sys.exit(4)\n', encoding='utf-8')
            pyok = td / 'ok.py'
            pyok.write_text('import sys; sys.exit(0)\n', encoding='utf-8')
            ps_tpl = r"""
$ErrorActionPreference='Continue'
$RetryDir='{retry}'
$script:ExitCode=0; $script:Outcome='not_set'
function Set-Outcome([int]$Code, [string]$Outcome, [string]$Detail) {{
  $cur=[int]$script:ExitCode
  if ($cur -eq 1 -and $Code -ne 1) {{ return }}
  $script:ExitCode=$Code; $script:Outcome=$Outcome
}}
function Invoke-Response([string]$filePath) {{
  $r = & python '{py}' $filePath 2>$null
  if ($LASTEXITCODE -eq 0) {{ Remove-Item $filePath -Force -ErrorAction SilentlyContinue; return $true }}
  return $false
}}
$retryFiles = @(Get-ChildItem $RetryDir -Filter '*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)
foreach ($rf in $retryFiles) {{
  $ok = Invoke-Response $rf.FullName
  if (-not $ok) {{ Set-Outcome 1 'processing_failed' ('response_retry_failed:' + $rf.Name) }}
}}
"|$($script:ExitCode)|$($script:Outcome)"
"""
            # first run fails - file should remain
            f_esc = str(f).replace('\\','\\\\')
            check_line = '"$(Test-Path \'' + f_esc + '\')|$($script:ExitCode)|$($script:Outcome)"'
            ps1 = ps_tpl.format(retry=str(retry).replace('\\','\\\\'), py=str(pyfail).replace('\\','\\\\'))
            ps1 = ps1.replace('"|$($script:ExitCode)|$($script:Outcome)"', check_line)
            code, out, err = run_ps(ps1)
            self.assertEqual(code, 0, err)
            self.assertIn('True|1|processing_failed', out)
            self.assertTrue(f.exists())
            # second run succeeds - file removed
            ps2 = ps_tpl.format(retry=str(retry).replace('\\','\\\\'), py=str(pyok).replace('\\','\\\\'))
            ps2 = ps2.replace('"|$($script:ExitCode)|$($script:Outcome)"', check_line)
            code, out, err = run_ps(ps2)
            self.assertEqual(code, 0, err)
            self.assertIn('False|0|not_set', out)
            self.assertFalse(f.exists())

class TestR2TaskTick(unittest.TestCase):
    def test_exit_code_propagated(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            pyfail = td / 'fail.py'
            pyfail.write_text('import sys; sys.exit(7)\n', encoding='utf-8')
            pyok = td / 'ok.py'
            pyok.write_text('print("ok")\n', encoding='utf-8')
            ps_tpl = r"""
$ErrorActionPreference='Continue'
$p = Start-Process -FilePath python -ArgumentList '{py}' -NoNewWindow -Wait -PassThru
exit [int]$p.ExitCode
"""
            code, out, err = run_ps(ps_tpl.format(py=str(pyfail).replace('\\','\\\\')))
            self.assertEqual(code, 7)
            code, out, err = run_ps(ps_tpl.format(py=str(pyok).replace('\\','\\\\')))
            self.assertEqual(code, 0)

class TestWatchdogOutcomeMapping(unittest.TestCase):
    def test_outcome_mapping(self):
        ps = r"""
$script:ExitCode=0; $script:Outcome='success'
function Set-Failure([string]$Reason) { $script:ExitCode = 1; $script:Outcome = 'failed' }
function Set-Degraded([string]$Reason) { if ($script:ExitCode -eq 1) { return }; if ($script:ExitCode -lt 2) { $script:ExitCode = 2; $script:Outcome = 'degraded_infra' } }
Set-Degraded 'docker_unavailable'
"$($script:ExitCode):$($script:Outcome)"
Set-Failure 'backend_failed'
"$($script:ExitCode):$($script:Outcome)"
Set-Degraded 'after_failure'
"$($script:ExitCode):$($script:Outcome)"
"""
        code, out, err = run_ps(ps)
        self.assertEqual(code, 0, err)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        self.assertIn('2:degraded_infra', lines[0])
        self.assertIn('1:failed', lines[1])
        self.assertIn('1:failed', lines[2])
