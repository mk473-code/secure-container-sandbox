# Secure interactive SMTP configuration for Phase 2 password recovery.
# Prompts for Gmail address and App Password; stores in a protected gitignored file.
# Never prints, logs, or commits credentials.

$ErrorActionPreference = 'Stop'
$Root = 'C:\Final Year Project'
$TargetDir = Join-Path $Root 'monitoring\phase2'
$TargetFile = Join-Path $TargetDir 'smtp.env'

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

Write-Host "Secure SMTP configuration (values are not echoed)."
$email = Read-Host "Project Gmail address"
if (-not $email -or $email -notmatch '@') { throw "A valid Gmail address is required." }
$secure = Read-Host "Google App Password" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $appPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
if (-not $appPassword) { throw "App Password is required." }

$content = @(
    "SCS_SMTP_HOST=smtp.gmail.com"
    "SCS_SMTP_PORT=587"
    "SCS_SMTP_SECURITY=starttls"
    "SCS_PHASE2_RECOVERY_BASE_URL=http://127.0.0.1:5001/phase2"
    "SCS_SMTP_FROM=$email"
    "SCS_SMTP_USER=$email"
    "SCS_SMTP_PASSWORD=$appPassword"
) -join "`n"

[System.IO.File]::WriteAllText($TargetFile, $content + "`n", [System.Text.Encoding]::UTF8)

# Restrictive ACL: current user, SYSTEM, Administrators only.
icacls $TargetFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" "SYSTEM:(R,W)" "Administrators:(R,W)" | Out-Null

# Clear sensitive variables from session best-effort.
$appPassword = $null
$content = $null
$secure = $null
[GC]::Collect()

Write-Host "SMTP configuration written to monitoring\phase2\smtp.env with restrictive ACLs."
Write-Host "No credentials were printed. Verify with: python -c `"from phase2.delivery import delivery_status; print(delivery_status())`""
