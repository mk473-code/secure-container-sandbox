# scan-image.ps1 - Run the Module 2 security gate (Trivy scan + policy check).
#
# Requirements:
#   - Docker Desktop running
#   - Python on PATH
#   - The official Trivy container image is pulled automatically on first use.
#
# Usage:
#   .\scripts\scan-image.ps1
#   .\scripts\scan-image.ps1 --image secure-container-sandbox:v1
#   .\scripts\scan-image.ps1 --severity HIGH,CRITICAL

$ErrorActionPreference = "Stop"

# Resolve project root (script lives in scripts/)
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location (Join-Path $scriptDir "..")

try {
    python security\gate.py @args
} finally {
    Pop-Location
}
