# Secure Cloudflare R2 credential entry (Windows PowerShell).
#
# Values are read without echoing, written only to the gitignored local
# file monitoring/r2/r2.env, and never printed. Nothing is sent anywhere.
#
# Usage (from the repository root):
#   powershell -ExecutionPolicy Bypass -File scripts/r2-configure.ps1

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$ConfigDir = Join-Path $Root "monitoring\r2"
$ConfigFile = Join-Path $ConfigDir "r2.env"

New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null

Write-Host "Cloudflare R2 credential setup"
Write-Host "The secret is not echoed. The file is gitignored: $ConfigFile"
Write-Host ""

$Endpoint = Read-Host "R2 S3 endpoint (https://<account-id>.r2.cloudflarestorage.com)"
if ([string]::IsNullOrWhiteSpace($Endpoint)) {
    Write-Error "Endpoint is required."
    exit 1
}
if ($Endpoint -notmatch '^https://[a-f0-9]{32}\.r2\.cloudflarestorage\.com/?$') {
    Write-Warning "Endpoint is not the expected account-level R2 S3 endpoint."
    $Confirm = Read-Host "Continue anyway? (type yes)"
    if ($Confirm -ne "yes") { exit 1 }
}

$AccessSecure = Read-Host "R2 Access Key ID" -AsSecureString
$SecretSecure = Read-Host "R2 Secret Access Key" -AsSecureString

$AccessPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($AccessSecure)
$SecretPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecretSecure)
try {
    $Access = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($AccessPtr)
    $Secret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($SecretPtr)
    if ([string]::IsNullOrWhiteSpace($Access) -or [string]::IsNullOrWhiteSpace($Secret)) {
        Write-Error "Both credential values are required."
        exit 1
    }

    $Lines = @(
        "# Cloudflare R2 credentials - LOCAL ONLY. Gitignored; never commit.",
        "# Bucket: secure-container-evidence (private). Region: auto.",
        "R2_ENDPOINT=$Endpoint",
        "R2_ACCESS_KEY_ID=$Access",
        "R2_SECRET_ACCESS_KEY=$Secret",
        "R2_BUCKET=secure-container-evidence",
        "R2_REGION=auto",
        "SCS_R2_ENABLED=1",
        "SCS_R2_INTERVAL_SECONDS=60"
    )
    [IO.File]::WriteAllText(
        $ConfigFile, (($Lines -join "`n") + "`n"),
        (New-Object System.Text.UTF8Encoding($false)))

    # Private local credentials: remove inheritance and every other ACE;
    # grant FullControl only to the current Windows identity.
    try {
        $currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $acl = Get-Acl -Path $ConfigFile
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) {
            [void]$acl.RemoveAccessRule($rule)
        }
        $accessRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $currentIdentity,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)
        [void]$acl.AddAccessRule($accessRule)
        Set-Acl -Path $ConfigFile -AclObject $acl
    } catch {
        Write-Warning "Could not restrict file ACLs automatically."
    }
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($AccessPtr)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($SecretPtr)
    Remove-Variable Access, Secret -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Configuration written to: $ConfigFile"
Write-Host "Verify with: python -m r2_archive config"
Write-Host "Then run:    python -m r2_archive status --probe"
