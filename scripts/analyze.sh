#!/usr/bin/env bash
#
# analyze.sh — Run the AI-assisted security analysis (read-only, advisory).
#
# Usage:
#   ./scripts/analyze.sh                       # rule-based fallback, recent incidents
#   ./scripts/analyze.sh --since 1h --out docs/reports/analysis.md
#   ./scripts/analyze.sh --provider ollama --model llama3.2:3b
#
# AI is advisory only and never touches the enforcement pipeline.
#
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
exec python -m ai.analysis "$@"
