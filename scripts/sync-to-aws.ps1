# sync-to-aws.ps1 — AWS archival for the Secure Container Sandbox (Module 6).
#
# Uploads existing security artifacts to Amazon S3 and mirrors a summary to
# Amazon CloudWatch Logs. AWS is an archival/observability layer ONLY.
#
# Usage:
#   .\scripts\sync-to-aws.ps1              # real sync (requires AWS credentials)
#   .\scripts\sync-to-aws.ps1 --dry-run    # plan only, ZERO AWS calls
#
param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Config = "$Root\monitoring\aws\.env"
$Dry = $DryRun.IsPresent

# ---- load optional configuration ----
if (Test-Path $Config) {
    Get-Content $Config | ForEach-Object {
        if ($_ -match '^\s*([^#][^=]*)=(.*)$') {
            $name, $value = $Matches[1].Trim(), $Matches[2].Trim()
            Set-Variable -Name $name -Value $value -Option Process -Scope Script -ErrorAction SilentlyContinue
        }
    }
}
if ($env:AWS_SYNC_DRY_RUN -ne "") { $Dry = $true }

if ($Dry) { Write-Host "[aws] DRY RUN — no AWS resources will be created or modified." }

# ---- required config ----
$Bucket = $Env:AWS_BUCKET
$Region = $Env:AWS_REGION
if (-not $Bucket) { $Bucket = (Get-Variable -Name AWS_BUCKET -Scope Script -ErrorAction SilentlyContinue).Value }
if (-not $Region) { $Region = (Get-Variable -Name AWS_REGION -Scope Script -ErrorAction SilentlyContinue).Value }
$LogGroup = "/secure-container-sandbox/security"
$lg = Get-Variable -Name AWS_LOG_GROUP -Scope Script -ErrorAction SilentlyContinue
if ($lg) { $LogGroup = $lg.Value }

$missing = @()
if (-not $Bucket) { $missing += "AWS_BUCKET" }
if (-not $Region) { $missing += "AWS_REGION" }
if ($missing.Count -gt 0) {
    Write-Error "[aws] ERROR: missing required config: $($missing -join ', '). Create monitoring/aws/.env from monitoring/aws/.env.example."
    exit 1
}

Write-Host "[aws] bucket=$Bucket region=$Region (dry_run=$Dry)"

# ---- artifact selection ----
$IncidentLog = "$Root\monitoring\incidents\incident-log.jsonl"
$AnalysisLog = "$Root\monitoring\analysis\analysis-log.jsonl"
$ReportsDir  = "$Root\docs\reports"

$uploads = @()
if (Test-Path $IncidentLog) { $uploads += [PSCustomObject]@{ Src = $IncidentLog; Dst = "incidents/incident-log.jsonl" } }
if (Test-Path $AnalysisLog)  { $uploads += [PSCustomObject]@{ Src = $AnalysisLog;  Dst = "analysis/analysis-log.jsonl" } }
if (Test-Path $ReportsDir)   { Get-ChildItem -Path $ReportsDir -Filter *.md -File | ForEach-Object { $rel = $_.Name; $uploads += [PSCustomObject]@{ Src = $_.FullName; Dst = "reports/$rel" } } }

if ($uploads.Count -eq 0) { Write-Host "[aws] No artifacts to sync."; exit 0 }

foreach ($u in $uploads) {
    if ($Dry) {
        Write-Host "[aws] (dry-run) would upload $($u.Src) -> s3://$Bucket/$($u.Dst)"
    } else {
        & aws s3 cp $u.Src "s3://$Bucket/$($u.Dst)" --region $Region --no-progress --sse AES256
        Write-Host "[aws] uploaded $($u.Src) -> s3://$Bucket/$($u.Dst)"
    }
}

# ---- CloudWatch Logs summary ----
$summary = @{ ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); bucket = $Bucket; region = $Region; artifacts = $uploads.Count } | ConvertTo-Json -Compress
$stream = "sync-$(Get-Date -Format 'yyyyMMdd')"
if ($Dry) {
    Write-Host "[aws] (dry-run) would mirror summary to logs:$LogGroup/$stream"
} else {
    try {
        $epoch = [long][double]::Parse((Get-Date -UFormat %s .ToUniversalTime())) * 1000
        & aws logs put-log-events --log-group-name $LogGroup --log-stream-name $stream --log-events "timestamp=$epoch,message=$summary" --region $Region 2>$null | Out-Null
        Write-Host "[aws] mirrored summary to logs:$LogGroup/$stream"
    } catch { Write-Host "[aws] (warn) CloudWatch Logs mirror failed; artifacts already uploaded." }
}

Write-Host "[aws] done."
