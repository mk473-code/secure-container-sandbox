#!/usr/bin/env bash
#
# scan-image.sh — Run the Module 2 security gate (Trivy scan + policy check).
#
# Requirements:
#   - Docker (Docker Desktop) running
#   - The Trivy container image is pulled automatically on first use.
#
# Usage:
#   ./scripts/scan-image.sh
#   ./scripts/scan-image.sh --image secure-container-sandbox:v1
#   ./scripts/scan-image.sh --severity HIGH,CRITICAL
#
set -euo pipefail

# Resolve project root (script lives in scripts/)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

# Run the security gate
python security/gate.py "$@"
