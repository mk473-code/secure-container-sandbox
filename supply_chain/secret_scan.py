"""Secret detection for source code and configuration files (Layer 1).

Scans the repository for potential secrets (API keys, passwords, tokens,
AWS keys, private keys, etc.) using regex pattern matching. No external
tools required. Results are advisory — matches must be manually reviewed.

Stage 4 note: several patterns previously contained double-escaped
whitespace/token classes inside raw strings, so they matched a literal
backslash followed by a letter and could never match real content.
Those patterns are fixed and covered by regression tests.

A source line containing the marker ``secret-scan: ignore`` is skipped,
for known-safe fixtures (the project's own tests use it).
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
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
     "Private key block", "CRITICAL"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID", "CRITICAL"),
    (re.compile(r"\b[0-9a-zA-Z+/]{40,}={0,2}\b"), "High-entropy token", "HIGH"),
    (re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*\S+"), "Password", "HIGH"),
    (re.compile(r"(?i)(api[_-]?key|apikey)\s*[=:]\s*\S+"), "API Key", "HIGH"),
    (re.compile(r"(?i)(secret|client[_-]?secret|token)\s*[=:]\s*\S+"),
     "Secret/Token", "HIGH"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), "Bearer token",
     "HIGH"),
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

# Substrings that mark a match as an obvious placeholder, not a real secret.
PLACEHOLDER_MARKERS = ("example", "placeholder", "your-key", "changeme",
                       "test-value", "fake", "dummy", "xxxxx")

# Lines carrying this marker are skipped entirely (known-safe fixtures).
IGNORE_MARKER = "secret-scan: ignore"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact(value: str) -> str:
    """Redact all but the first and last 2 characters of a value."""
    if len(value) <= 4:
        return "[REDACTED]"
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _display_path(filepath: Path, root: Path) -> str:
    """Path relative to the scanned root when possible."""
    try:
        return str(filepath.relative_to(root))
    except ValueError:
        return str(filepath)


def scan_file(filepath: Path, root: Path | None = None) -> list[dict[str, Any]]:
    """Scan a single file for secret patterns.

    *root* is only used to display relative paths; files outside the root
    are scanned too (shown with their full path).
    """
    findings: list[dict[str, Any]] = []
    filepath = Path(filepath)
    root = Path(root) if root is not None else PROJECT_ROOT
    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return findings

    for line_num, line in enumerate(text.splitlines(), start=1):
        if IGNORE_MARKER in line.lower():
            continue
        for pattern, name, severity in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                matched_text = match.group(0)
                # Skip obvious false positives
                if any(skip in matched_text.lower()
                       for skip in PLACEHOLDER_MARKERS):
                    continue
                findings.append({
                    "file": _display_path(filepath, root),
                    "line": line_num,
                    "pattern_name": name,
                    "severity": severity,
                    "matched": _redact(matched_text),
                })
    return findings


def scan_repository(root: Path | None = None) -> dict[str, Any]:
    """Scan the repository under *root* (default: project root)."""
    root = Path(root) if root is not None else PROJECT_ROOT
    findings: list[dict[str, Any]] = []
    files_scanned = 0

    for filepath in root.rglob("*"):
        if not filepath.is_file():
            continue
        # Skip directories
        parts = filepath.relative_to(root).parts
        if any(part in SKIP_DIRS for part in parts):
            continue
        # Skip files
        if filepath.name in SKIP_FILES:
            continue
        # Only scan known extensions
        if filepath.suffix.lower() not in SCAN_EXTENSIONS:
            continue

        files_scanned += 1
        file_findings = scan_file(filepath, root)
        findings.extend(file_findings)

    critical = [f for f in findings if f["severity"] == "CRITICAL"]
    high = [f for f in findings if f["severity"] == "HIGH"]

    return {
        "scan_time": _utc_now(),
        "repository": str(root),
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
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
