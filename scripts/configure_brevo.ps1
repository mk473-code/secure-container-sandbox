# Secure interactive Brevo HTTPS email configuration for Phase 2 password recovery.
# Prompts for Brevo API key and verified sender; stores in protected gitignored file.
# Never prints, logs, or commits credentials.

$ErrorActionPreference = 'Stop'
$Root = 'C:\Final Year Project'
$TargetDir = Join-Path $Root 'monitoring\phase2'
$TargetFile = Join-Path $TargetDir 'email.env'

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

Write-Host "Secure Brevo HTTPS configuration (values are not echoed)."
$sender = Read-Host "Verified Brevo sender email"
if (-not $sender -or $sender -notmatch '@') { throw "A valid sender email is required." }
$senderName = Read-Host "Sender display name (Enter for 'Secure Container Sandbox')"
if (-not $senderName) { $senderName = 'Secure Container Sandbox' }
$secure = Read-Host "Brevo API key" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $apiKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
if (-not $apiKey) { throw "Brevo API key is required." }

$content = @(
    "SCS_EMAIL_PROVIDER=brevo"
    "SCS_BREVO_API_KEY=$apiKey"
    "SCS_BREVO_SENDER=$sender"
    "SCS_BREVO_SENDER_NAME=$senderName"
    "SCS_PHASE2_RECOVERY_BASE_URL=http://127.0.0.1:5001/phase2"
) -join "`n"

[System.IO.File]::WriteAllText($TargetFile, $content + "`n", [System.Text.Encoding]::UTF8)
icacls $TargetFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" "SYSTEM:(R,W)" "Administrators:(R,W)" | Out-Null

$apiKey = $null
$content = $null
$secure = $null
[GC]::Collect()

Write-Host "Brevo configuration written to monitoring\phase2\email.env with restrictive ACLs."
Write-Host "No credentials were printed. Restart backend, then verify: GET /api/auth/recovery-status"
