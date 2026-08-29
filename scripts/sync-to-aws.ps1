# sync-to-aws.ps1  -  AWS archival for the Secure Container Sandbox (Module 6).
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
            $name = $Matches[1].Trim()
            $value = $Matches[2].Trim()
            Set-Variable -Name $name -Value $value -Scope Script -ErrorAction SilentlyContinue
        }
    }
}
$Dry = $DryRun.IsPresent
if (-not $Dry) {
    $dryVar = Get-Variable -Name AWS_SYNC_DRY_RUN -Scope Script -ErrorAction SilentlyContinue
    if ($dryVar -and $dryVar.Value -ne "") { $Dry = $true }
}

if ($Dry) { Write-Host "[aws] DRY RUN  -  no AWS resources will be created or modified." }

# ---- required config ----
$Bucket = $Env:AWS_BUCKET
$Region = $Env:AWS_REGION
if (-not $Bucket) { $Bucket = (Get-Variable -Name AWS_BUCKET -Scope Script -ErrorAction SilentlyContinue).Value }
if (-not $Region) { $Region = (Get-Variable -Name AWS_REGION -Scope Script -ErrorAction SilentlyContinue).Value }
$LogGroup = "/secure-container-sandbox/security"
# Dedicated least-privilege AWS CLI profile for the sync user
# (secure-container-sandbox-sync). Every aws invocation below uses it.
$AwsProfile = "secure-container-sandbox"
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
        & aws s3 cp $u.Src "s3://$Bucket/$($u.Dst)" --region $Region --profile $AwsProfile --no-progress --sse AES256
        Write-Host "[aws] uploaded $($u.Src) -> s3://$Bucket/$($u.Dst)"
    }
}

# ---- CloudWatch Logs summary ----
$summary = @{ ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); bucket = $Bucket; region = $Region; artifacts = $uploads.Count } | ConvertTo-Json -Compress
$stream = "sync-$(Get-Date -Format 'yyyyMMdd')"
if ($Dry) {
    Write-Host "[aws] (dry-run) would mirror summary to logs:$LogGroup/$stream"
} else {
    # Create the log group if missing (PutLogEvents never auto-creates groups).
    # Idempotent: exit code 0 OR ResourceAlreadyExistsException = group is ready.
    # With $ErrorActionPreference='Stop', PS 5.1 converts native stderr (2>&1)
    # into a terminating NativeCommandError before $LASTEXITCODE is set, so
    # temporarily relax EAP around the AWS calls and always check the exit code.
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $createOut = (& aws logs create-log-group --log-group-name $LogGroup --region $Region --profile $AwsProfile 2>&1 | ForEach-Object { "$_" }) -join ' '
        if ($LASTEXITCODE -eq 0 -or $createOut -match 'ResourceAlreadyExistsException') {
            Write-Host "[aws] log group ready: $LogGroup"
        } else {
            Write-Host "[aws] (warn) CloudWatch Logs mirror failed: could not create log group: $createOut"
            Write-Host "[aws] done."
            exit 0
        }
        # --log-events must be a JSON array; timestamp MUST be an integer
        # (AWS rejects floats like 1788010042522.81). PowerShell 5.1 strips
        # quotes from inline JSON arguments, so the payload is written to a
        # temporary UTF-8 (no BOM) file and passed via file:// instead.
        $epoch = [int64][double]::Parse((Get-Date -UFormat %s)) * 1000
        $logEvents = ConvertTo-Json -InputObject @(@{ timestamp = $epoch; message = $summary }) -Compress -Depth 3
        $tmpFile = Join-Path ([System.IO.Path]::GetTempPath()) ("logevents-{0}.json" -f [guid]::NewGuid().ToString('N'))
        # Create the log stream if missing (PutLogEvents never auto-creates streams).
        # Idempotent: exit code 0 OR ResourceAlreadyExistsException = stream is ready.
        $createStreamOut = (& aws logs create-log-stream --log-group-name $LogGroup --log-stream-name $stream --region $Region --profile $AwsProfile 2>&1 | ForEach-Object { "$_" }) -join ' '
        if ($LASTEXITCODE -ne 0 -and $createStreamOut -notmatch 'ResourceAlreadyExistsException') {
            Write-Host "[aws] (warn) CloudWatch Logs mirror failed: could not create log stream: $createStreamOut; artifacts already uploaded."
            Write-Host "[aws] done."
            exit 0
        }
        try {
            # UTF-8 without BOM (ASCII-safe summary); BOM would break the AWS CLI parser.
            [System.IO.File]::WriteAllText($tmpFile, $logEvents, (New-Object System.Text.UTF8Encoding($false)))
            $putOut = (& aws logs put-log-events --log-group-name $LogGroup --log-stream-name $stream --log-events "file://$tmpFile" --region $Region --profile $AwsProfile 2>&1 | ForEach-Object { "$_" }) -join ' '
            if ($LASTEXITCODE -eq 0) {
                Write-Host "[aws] mirrored summary to logs:$LogGroup/$stream"
            } else {
                Write-Host "[aws] (warn) CloudWatch Logs mirror failed: $putOut; artifacts already uploaded."
            }
        } finally {
            Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

Write-Host "[aws] done."
