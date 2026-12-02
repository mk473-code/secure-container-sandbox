# Secure Windows ACLs for Phase 2 authentication and R2 credential state.
# Default is AUDIT ONLY. Use -Apply only after operator approval.
#
#   powershell -ExecutionPolicy Bypass -File scripts/secure_phase2_state.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/secure_phase2_state.ps1 -Apply

param(
    [switch]$Apply,
    [string]$StateDir = "",
    [string]$R2EnvPath = ""
)

$ErrorActionPreference = 'Stop'
$Root = 'C:\Final Year Project'
if (-not $StateDir) { $StateDir = Join-Path $Root 'monitoring\phase2' }
if (-not $R2EnvPath) { $R2EnvPath = Join-Path $Root 'monitoring\r2\r2.env' }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$allowed = @($identity, 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') |
    Where-Object { $_ } | Select-Object -Unique

function Set-PrivateAcl {
    param([string]$Path, [bool]$IsDirectory)
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host "ABSENT $Path"
        return
    }
    if (-not $Apply) {
        Write-Host "AUDIT $Path"
        & icacls $Path
        return
    }
    # icacls avoids SeSecurityPrivilege problems from Get-Acl/Set-Acl on
    # objects that contain audit ACEs.
    & icacls $Path /inheritance:r | Out-Null
    & icacls $Path /remove:g 'BUILTIN\Users' 'NT AUTHORITY\Authenticated Users' 2>$null | Out-Null
    $rights = if ($IsDirectory) { '(OI)(CI)(F)' } else { '(F)' }
    foreach ($principal in $allowed) {
        $grant = '"{0}:{1}"' -f $principal, $rights
        & icacls $Path /grant:r $grant | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls failed for $Path and an authorized principal"
        }
    }
    Write-Host "SECURED $Path"
}

Set-PrivateAcl -Path $StateDir -IsDirectory $true
if (Test-Path -LiteralPath $StateDir) {
    Get-ChildItem -LiteralPath $StateDir -Recurse -Force | ForEach-Object {
        Set-PrivateAcl -Path $_.FullName -IsDirectory $_.PSIsContainer
    }
}
Set-PrivateAcl -Path $R2EnvPath -IsDirectory $false

if (-not $Apply) {
    Write-Host 'Audit only. Re-run with -Apply after operator approval.'
}
