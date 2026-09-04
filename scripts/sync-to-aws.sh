#!/usr/bin/env bash
#
# sync-to-aws.sh — AWS archival for the Secure Container Sandbox (Module 6).
#
# Uploads existing security artifacts to Amazon S3 and mirrors a summary to
# Amazon CloudWatch Logs. AWS is an archival/observability layer ONLY; it
# never builds images, runs the pipeline, or makes/overrides security
# decisions. Enforcement (Modules 2-5) remains local and deterministic.
#
# Usage:
#   ./scripts/sync-to-aws.sh           # real sync (requires AWS credentials)
#   ./scripts/sync-to-aws.sh --dry-run # plan only, ZERO AWS calls
#
# Configuration is read from monitoring/aws/.env (gitignored).
# Credentials are NEVER read from code — only via AWS CLI profile/env.
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG_FILE="$ROOT/monitoring/aws/.env"

# ---- load optional configuration (never fails on missing file) ----
if [ -f "$CONFIG_FILE" ]; then
    set -o allexport
    . "$CONFIG_FILE"
    set +o allexport
fi

DRY_RUN="${AWS_SYNC_DRY_RUN:-}"
if [ "${1:-}" = "--dry-run" ]; then
    DRY_RUN=1
fi
if [ -n "$DRY_RUN" ]; then
    echo "[aws] DRY RUN — no AWS resources will be created or modified."
    DRY=1
else
    DRY=0
fi

# ---- required config validation ----
BUCKET="${AWS_BUCKET:-}"
REGION="${AWS_REGION:-}"
LOG_GROUP="${AWS_LOG_GROUP:-/secure-container-sandbox/security}"

# ---- Windows (Git Bash / MSYS) compatibility ----
# MSYS rewrites leading-slash CLI arguments (e.g. the CloudWatch
# log-group name "/secure-container-sandbox/security") into Windows
# paths like "C:/Program Files/Git/...", which breaks AWS resource
# names and causes silent AccessDenied failures. Disabling argument
# conversion fixes resource names but breaks local "/c/..." paths,
# so local artifact paths are converted explicitly with cygpath.
if uname -s | grep -qiE 'mingw|msys'; then
    export MSYS_NO_PATHCONV=1
    to_native() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
else
    to_native() { echo "$1"; }
fi

missing=()
[ -z "$BUCKET" ] && missing+=("AWS_BUCKET")
[ -z "$REGION" ] && missing+=("AWS_REGION")
if [ ${#missing[@]} -gt 0 ]; then
    echo "[aws] ERROR: missing required config: ${missing[*]}" >&2
    echo "[aws] Create monitoring/aws/.env from monitoring/aws/.env.example." >&2
    # In dry-run mode, fail fast without touching AWS. In real mode, also fail.
    exit 1
fi

# ---- artifact selection (source of truth = local files) ----
INCIDENT_LOG="$ROOT/monitoring/incidents/incident-log.jsonl"
ANALYSIS_LOG="$ROOT/monitoring/analysis/analysis-log.jsonl"
REPORTS_DIR="$ROOT/docs/reports"

artifacts=()
[ -f "$INCIDENT_LOG" ] && artifacts+=("$INCIDENT_LOG|incidents/incident-log.jsonl")
[ -f "$ANALYSIS_LOG" ] && artifacts+=("$ANALYSIS_LOG|analysis/analysis-log.jsonl")

# reports are uploaded individually if any exist
report_files=()
if [ -d "$REPORTS_DIR" ]; then
    while IFS= read -r -d '' f; do
        report_files+=("$f")
    done < <(find "$REPORTS_DIR" -type f -name '*.md' -print0 2>/dev/null || true)
    unset f
fi

if [ ${#artifacts[@]} -eq 0 ] && [ ${#report_files[@]} -eq 0 ]; then
    echo "[aws] No artifacts to sync (no incident/analysis logs or reports found)."
    exit 0
fi

echo "[aws] bucket=$BUCKET region=$REGION (dry_run=$DRY)"

# ---- helper: upload one file, or just print the plan in dry-run ----
upload_artifact() {
    local src="$1" dst_key="$2"
    if [ "$DRY" = "1" ]; then
        echo "[aws] (dry-run) would upload $src -> s3://$BUCKET/$dst_key"
    else
        aws s3 cp "$(to_native "$src")" "s3://$BUCKET/$dst_key" --region "$REGION" \
            --no-progress --sse AES256
        echo "[aws] uploaded $src -> s3://$BUCKET/$dst_key"
    fi
}

# ---- upload artifacts ----
for entry in "${artifacts[@]}"; do
    IFS='|' read -r src dst <<< "$entry"
    upload_artifact "$src" "$dst"
done

for f in "${report_files[@]}"; do
    rel="${f#"$REPORTS_DIR"/}"
    upload_artifact "$f" "reports/$rel"
done

# ---- mirror a structured summary to CloudWatch Logs (optional) ----
summary=$(jq -nc \
    --arg bucket "$BUCKET" \
    --arg region "$REGION" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --argjson artifacts "${#artifacts[@]}" \
    --argjson reports "${#report_files[@]}" \
    '{ts:$ts, bucket:$bucket, region:$region, artifacts:$artifacts, reports:$reports}' 2>/dev/null || \
    echo "{\"ts\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"bucket\":\"$BUCKET\",\"region\":\"$REGION\",\"artifacts\":${#artifacts[@]},\"reports\":${#report_files[@]}}")

if [ "$DRY" = "1" ]; then
    echo "[aws] (dry-run) would mirror summary to logs:$LOG_GROUP"
else
    # Create the log group if missing (PutLogEvents never auto-creates groups).
    # ResourceAlreadyExistsException means it already exists - fine, ignore.
    aws logs create-log-group --log-group-name "$LOG_GROUP" --region "$REGION" 2>/dev/null || true
    # Create stream name and push the summary line.
    stream_name="sync-$(date -u +%Y%m%d)"
    # PutLogEvents never auto-creates the stream either, so create it first
    # (ResourceAlreadyExistsException means it already exists - fine, ignore).
    aws logs create-log-stream \
        --log-group-name "$LOG_GROUP" \
        --log-stream-name "$stream_name" \
        --region "$REGION" 2>/dev/null || true
    # The summary is JSON containing commas, which AWS CLI shorthand
    # (--log-events "timestamp=...,message=...") would mis-split. Pass the
    # event through a temporary file in the CLI's JSON syntax instead.
    events_file=$(mktemp)
    ts_ms="$(date -u +%s)000"
    printf '[{"timestamp": %s, "message": %s}]' \
        "$ts_ms" "$(printf '%s' "$summary" | jq -Rs . 2>/dev/null || printf '"%s"' "$(printf '%s' "$summary" | sed 's/\\/\\\\/g; s/"/\\"/g')")" \
        > "$events_file"
    aws logs put-log-events \
        --log-group-name "$LOG_GROUP" \
        --log-stream-name "$stream_name" \
        --log-events "file://$(to_native "$events_file")" \
        --region "$REGION" 2>/dev/null || \
        echo "[aws] (warn) CloudWatch Logs mirror failed; artifacts already uploaded."
    rm -f "$events_file"
    echo "[aws] mirrored summary to logs:$LOG_GROUP/$stream_name"
fi

echo "[aws] done."
