"""Strict evidence discovery and sensitive-content screening.

Only the paths listed in :data:`CATEGORIES` are considered. Arbitrary
project files, source code, environment files and credentials are never
candidates. Discovery additionally:

* rejects symlinks and non-regular files,
* rejects files above the configured size limit,
* screens content for credential-shaped material before upload,
* excludes Git-tracked evidence unless the operator explicitly opts a
  category in with ``SCS_R2_INCLUDE_TRACKED``.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Category:
    name: str
    label: str
    patterns: tuple
    default_enabled: bool = True


# Every pattern is relative to the repository root and deliberately narrow.
CATEGORIES = (
    Category(
        "alerts", "Runtime alerts (Falco)",
        ("monitoring/alerts/alert-log.jsonl",),
    ),
    Category(
        "incidents", "Security incidents and response records",
        ("monitoring/incidents/incident-log.jsonl",),
    ),
    Category(
        "ai_analysis", "AI security analysis",
        ("monitoring/analysis/analysis-log.jsonl",
         "monitoring/analysis/*.json"),
    ),
    Category(
        "vulnerability_reports", "Vulnerability reports (Trivy gate)",
        ("security/reports/vulnerability-report.json",),
    ),
    Category(
        "supply_chain", "Supply-chain security reports",
        ("security/reports/sbom.json",
         "security/reports/dependency-scan.json",
         "security/reports/secret-scan.json",
         "security/reports/image-integrity.json",
         "security/reports/image-signing.json",
         "security/reports/k8s-policy-validation.json"),
    ),
    Category(
        "audit", "Tamper-evident audit chain",
        ("monitoring/audit/audit-log.jsonl",),
        default_enabled=True,
    ),
    Category(
        "assessments", "Security assessment reports",
        ("docs/reports/*.md",),
    ),
    Category(
        "investigations", "Investigation case records",
        ("monitoring/cases/*.json",),
    ),
    Category(
        "threat_intel", "Threat-intelligence matches",
        ("monitoring/threatintel/matches.jsonl",),
    ),
)

CATEGORY_BY_NAME = {category.name: category for category in CATEGORIES}
CATEGORY_NAMES = tuple(category.name for category in CATEGORIES)

CONTENT_TYPES = {
    ".jsonl": "application/x-ndjson",
    ".ndjson": "application/x-ndjson",
    ".json": "application/json",
    ".md": "text/markdown",
    ".log": "text/plain",
    ".txt": "text/plain",
}

# Patterns are intentionally specific to avoid excluding ordinary incident
# descriptions. Findings are reported as labels only; matched content is
# never returned, logged, or uploaded.
SENSITIVE_PATTERNS = (
    (re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
     "private_key_block"),
    (re.compile(rb"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key_id"),
    (re.compile(rb"\bASIA[0-9A-Z]{16}\b"), "aws_temporary_access_key"),
    (re.compile(rb"(?i)aws_secret_access_key\s*[:=]"),
     "aws_secret_access_key"),
    (re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "github_token"),
    (re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "slack_token"),
    (re.compile(rb"\bsk_live_[A-Za-z0-9]{16,}\b"), "stripe_live_key"),
    (re.compile(rb"\bAIza[0-9A-Za-z\-_]{35}\b"), "google_api_key"),
    (re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."),
     "jwt"),
    (re.compile(rb"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{20,}"),
     "bearer_credential"),
    (re.compile(rb"(?i)(?:secret|token|password|passwd|api[_-]?key)"
                rb"\s*[:=]\s*['\"]?[A-Za-z0-9+/=_\-]{16,}"),
     "credential_assignment"),
)

_MAX_PATTERN_OVERLAP = 512
_SCAN_CHUNK = 64 * 1024

# Used only when Git is unavailable, so tracked evidence is still excluded
# by default.
_FALLBACK_TRACKED_PREFIXES = ("docs/reports/", "monitoring/audit/")


@dataclass
class Candidate:
    category: str
    label: str
    path: Path
    relpath: str
    size: int
    tracked: bool

    @property
    def content_type(self):
        return CONTENT_TYPES.get(self.path.suffix.lower(),
                                 "application/octet-stream")


@dataclass
class Discovery:
    candidates: list = field(default_factory=list)
    excluded_tracked: list = field(default_factory=list)
    excluded_sensitive: list = field(default_factory=list)
    excluded_too_large: list = field(default_factory=list)
    excluded_unsafe: list = field(default_factory=list)
    missing_paths: list = field(default_factory=list)

    def summary(self):
        return {
            "candidates": len(self.candidates),
            "excluded_tracked": len(self.excluded_tracked),
            "excluded_sensitive": len(self.excluded_sensitive),
            "excluded_too_large": len(self.excluded_too_large),
            "excluded_unsafe": len(self.excluded_unsafe),
            "missing_paths": len(self.missing_paths),
        }


def git_tracked_paths(root=PROJECT_ROOT):
    """Return the set of Git-tracked relative paths, or ``None``.

    ``None`` means Git is unavailable; callers fall back to conservative
    known-tracked prefixes so tracked evidence is still excluded.
    """
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    raw = completed.stdout.decode("utf-8", "replace")
    return {item.replace("\\", "/") for item in raw.split("\x00") if item}


def _fallback_tracked(relpath):
    return any(relpath.startswith(prefix)
               for prefix in _FALLBACK_TRACKED_PREFIXES)


def is_tracked(relpath, tracked_paths):
    if tracked_paths is None:
        return _fallback_tracked(relpath)
    return relpath in tracked_paths


def scan_bytes_for_sensitive(data):
    """Return a sorted list of sensitive-content labels found in ``data``."""
    findings = set()
    for pattern, label in SENSITIVE_PATTERNS:
        if pattern.search(data):
            findings.add(label)
    return sorted(findings)


def scan_file_for_sensitive(path):
    """Stream a file looking for credential-shaped content.

    Returns a list of labels. Never returns or logs the matching text.
    Binary content is reported as ``binary_content`` and must not be
    uploaded.
    """
    findings = set()
    tail = b""
    first = True
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(_SCAN_CHUNK), b""):
                if first and b"\x00" in chunk:
                    return ["binary_content"]
                first = False
                window = tail + chunk
                for pattern, label in SENSITIVE_PATTERNS:
                    if pattern.search(window):
                        findings.add(label)
                tail = window[-_MAX_PATTERN_OVERLAP:]
    except OSError:
        return ["unreadable"]
    return sorted(findings)


def _category_glob(root, pattern):
    try:
        return sorted(root.glob(pattern))
    except (OSError, ValueError):
        return []


def discover(config, root=PROJECT_ROOT, tracked_paths="auto"):
    """Build the strict, filtered evidence candidate list."""
    root = Path(root)
    if tracked_paths == "auto":
        tracked_paths = git_tracked_paths(root)

    result = Discovery()
    seen = set()

    for category in CATEGORIES:
        if not config.category_enabled(category.name):
            continue
        found_any = False
        for pattern in category.patterns:
            for path in _category_glob(root, pattern):
                if path.is_dir():
                    continue
                if path.is_symlink():
                    rel = path.relative_to(root).as_posix()
                    result.excluded_unsafe.append(rel)
                    continue
                if not path.is_file():
                    continue
                found_any = True
                rel = path.relative_to(root).as_posix()
                if rel in seen:
                    continue
                seen.add(rel)

                tracked = is_tracked(rel, tracked_paths)
                if tracked and not config.tracked_allowed(category.name):
                    result.excluded_tracked.append(rel)
                    continue

                try:
                    size = path.stat().st_size
                except OSError:
                    result.excluded_unsafe.append(rel)
                    continue
                if config.max_file_bytes and size > config.max_file_bytes:
                    result.excluded_too_large.append(rel)
                    continue

                if config.sensitive_scan:
                    labels = scan_file_for_sensitive(path)
                    if labels:
                        result.excluded_sensitive.append(
                            "{}:{}".format(rel, ",".join(labels)))
                        continue

                result.candidates.append(Candidate(
                    category=category.name, label=category.label, path=path,
                    relpath=rel, size=size, tracked=tracked))
        if not found_any:
            result.missing_paths.append(category.name)

    result.candidates.sort(key=lambda item: (item.category, item.relpath))
    return result
