"""Secret detection for source code and configuration files (Layer 1).

Scans the repository for potential secrets (API keys, passwords, tokens,
AWS keys, etc.) using regex pattern matching. No external tools required.
Results are advisory — matches must be manually reviewed.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "secret-scan.json"

# Secret patterns — ordered from most to least specific.
SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID", "CRITICAL"),
    (re.compile(r"\b[0-9a-zA-Z+/]{40,}={0,2}\b"), "High-entropy token", "HIGH"),
    (re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\\s*\\S+"), "Password", "HIGH"),
    (re.compile(r"(?i)(api[_-]?key|apikey)\s*[=:]\\s*\\S+"), "API Key", "HIGH"),
    (re.compile(r"(?i)(secret|client[_-]?secret|token)\s*[=:]\\s*\\S+"),
     "Secret/Token", "HIGH"),
    (re.compile(r"(?i)(bearer\\s+)[A-Za-z0-9._~+/=-]+"), "Bearer token", "HIGH"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "High-entropy hex string", "MEDIUM"),
]

# File extensions to scan.
SCAN_EXTENSIONS = {".py", ".yaml", ".yml", ".json", ".env", ".tf", ".cfg",
                   ".ini", ".toml", ".txt", ".sh", ".ps1"}

# Directories to skip.
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".trivy-cache",
             ".pytest_cache", "node_modules", ".kilo", "logs",
             "security", "monitoring/aws", "monitoring/alerts",
             "monitoring/incidents", "monitoring/analysis"}

# Files to always skip.
SKIP_FILES = {".env.example", "secret-scan.json", "dependency-scan.json",
              "sbom.json", "vulnerability-report.json"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact(value: str) -> str:
    """Redact all but the first and last 2 characters of a value."""
    if len(value) <= 4:
        return "[REDACTED]"
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def scan_file(filepath: Path) -> list[dict[str, Any]]:
    """Scan a single file for secret patterns."""
    findings: list[dict[str, Any]] = []
    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return findings

    for line_num, line in enumerate(text.splitlines(), start=1):
        for pattern, name, severity in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                matched_text = match.group(0)
                # Skip obvious false positives
                if any(skip in matched_text.lower()
                       for skip in ["example", "placeholder", "your-key",
                                    "changeme", "test-value", "fake"]):
                    continue
                findings.append({
                    "file": str(filepath.relative_to(PROJECT_ROOT)),
                    "line": line_num,
                    "pattern_name": name,
                    "severity": severity,
                    "matched": _redact(matched_text),
                })
    return findings


def scan_repository() -> dict[str, Any]:
    """Scan the entire repository for secrets."""
    findings: list[dict[str, Any]] = []
    files_scanned = 0

    for filepath in PROJECT_ROOT.rglob("*"):
        if not filepath.is_file():
            continue
        # Skip directories
        parts = filepath.relative_to(PROJECT_ROOT).parts
        if any(part in SKIP_DIRS for part in parts):
            continue
        # Skip files
        if filepath.name in SKIP_FILES:
            continue
        # Only scan known extensions
        if filepath.suffix.lower() not in SCAN_EXTENSIONS:
            continue

        files_scanned += 1
        file_findings = scan_file(filepath)
        findings.extend(file_findings)

    critical = [f for f in findings if f["severity"] == "CRITICAL"]
    high = [f for f in findings if f["severity"] == "HIGH"]

    return {
        "scan_time": _utc_now(),
        "repository": str(PROJECT_ROOT),
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "critical_findings": len(critical),
        "high_findings": len(high),
        "findings": findings,
        "passed": len(critical) == 0 and len(high) == 0,
    }


def save_report(report: dict[str, Any],
                output_path: Path = DEFAULT_OUTPUT) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


def main() -> int:
    report = scan_repository()
    save_report(report)
    print(f"Secret scan: {report['files_scanned']} files scanned, "
          f"{report['total_findings']} findings "
          f"({report['critical_findings']} critical, "
          f"{report['high_findings']} high)")
    print(f"Output: {DEFAULT_OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())