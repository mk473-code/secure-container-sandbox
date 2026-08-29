# analyze.ps1 — Run the AI-assisted security analysis (read-only, advisory).
# Usage:
#   .\scripts\analyze.ps1                       # rule-based fallback
#   .\scripts\analyze.ps1 --since 1h --markdown
#   .\scripts\analyze.ps1 --provider ollama --model llama3.2:3b

$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    & python -m ai.analysis @args
} finally {
    Pop-Location
}
