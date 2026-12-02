"""Security Gate - deterministic Trivy scanning and HIGH/CRITICAL enforcement.

The gate uses the pinned official Trivy container image. It keeps a persistent
vulnerability database cache on the host, validates database freshness, bounds
all subprocesses, retries transient database-download failures, treats JSON as
the authoritative scan result, and fails closed when scanning cannot be
completed. No secret value is printed or returned.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VULNERABILITY_SEVERITY_THRESHOLD = ["CRITICAL", "HIGH"]
DEFAULT_IMAGE = "secure-container-sandbox:v5"
TRIVY_IMAGE = "aquasec/trivy:0.76.2"
DOCKER_SOCKET = "//var/run/docker.sock"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_ROOT / "security" / "reports"
CACHE_DIR = Path(os.getenv("SCS_TRIVY_CACHE_DIR") or
                 str(PROJECT_ROOT / ".trivy-cache"))

DB_TIMEOUT_SECONDS = _as_int = int(
    os.getenv("SCS_TRIVY_DB_TIMEOUT_SECONDS", "900"))
SCAN_TIMEOUT_SECONDS = int(
    os.getenv("SCS_TRIVY_SCAN_TIMEOUT_SECONDS", "900"))
DB_RETRIES = max(0, int(os.getenv("SCS_TRIVY_DB_RETRIES", "1")))
DB_MAX_AGE_HOURS = max(1, int(os.getenv("SCS_TRIVY_DB_MAX_AGE_HOURS", "72")))

# Optional resolver override for the Trivy container. Docker Desktop's internal
# resolver can fail to resolve mirror.gcr.io; --dns restores a working resolver
# without changing the pinned scanner image or the gate policy.
# Both the local CLI name and the PR #33 env name are accepted so the CLI,
# dashboard API and owner tooling behave consistently.
DNS_SERVER = (os.getenv("SCS_TRIVY_DNS_SERVER", "").strip()
              or os.getenv("SCS_TRIVY_DNS", "").strip() or None)

# Official Trivy DB registries in priority order. mirror.gcr.io is a Google
# mirror that can resolve but transfer extremely slowly from some networks;
# ghcr.io (the upstream Aqua Security registry) is tried first, with the
# mirror retained as a fallback. Trivy treats these as an ordered fallback
# list; no gate policy is relaxed.
_DB_REPOSITORIES_ENV = (os.getenv("SCS_TRIVY_DB_REPOSITORIES", "").strip()
                        or os.getenv("SCS_TRIVY_DB_REPOSITORY", "").strip())
DB_REPOSITORIES = [
    item.strip() for item in (
        _DB_REPOSITORIES_ENV or
        "ghcr.io/aquasecurity/trivy-db:2,"
        "mirror.gcr.io/aquasec/trivy-db:2").split(",")
    if item.strip()
]

GATE_EXIT_PASS = 0
GATE_EXIT_BLOCK = 1
GATE_EXIT_SCANNER_ERROR = 2

_URL_RE = re.compile(r"https?://\S+")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(password|passwd|token|secret|api[_-]?key|authorization)\s*[=:]\s*\S+")
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+")
_WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s]+")


class TrivyScannerError(RuntimeError):
    """Raised when Trivy cannot produce a trustworthy result."""


class TrivyReportError(ValueError):
    """Raised when Trivy output is missing or malformed."""


def sanitize_diagnostics(text: str) -> str:
    """Return a bounded, redacted scanner diagnostic string."""
    value = str(text or "")
    value = _URL_RE.sub("<redacted-url>", value)
    value = _SECRET_ASSIGN_RE.sub(lambda m: m.group(0).split("=", 1)[0] +
                                  ("=" if "=" in m.group(0) else ":") +
                                  "<redacted>", value)
    value = _BEARER_RE.sub("Bearer <redacted>", value)
    value = _WINDOWS_PATH_RE.sub("<redacted-path>", value)
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    return "\n".join(lines[-40:])[:4000]


def docker_mount_path(path: Path) -> str:
    """Return a Docker Desktop-compatible bind mount source."""
    value = str(path).replace("\\", "/")
    drive = re.match(r"^([A-Za-z]):/(.*)$", value)
    if drive:
        return drive.group(1).upper() + ":/" + drive.group(2)
    msys = re.match(r"^/([A-Za-z])/(.*)$", value)
    if msys:
        return msys.group(1).upper() + ":/" + msys.group(2)
    return value


def docker_available() -> bool:
    """Return True only when `docker info` actually succeeds."""
    try:
        completed = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return completed.returncode == 0 and bool(completed.stdout.strip())


_DNS_RE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")


def set_dns_server(value: str | None) -> None:
    """Validate and set the optional resolver override for Trivy containers."""
    global DNS_SERVER
    if value is None or not str(value).strip():
        DNS_SERVER = None
        return
    candidate = str(value).strip()
    if not _DNS_RE.fullmatch(candidate):
        raise ValueError("invalid_dns_server")
    DNS_SERVER = candidate


def _dns_args(dns_server: str | None = None) -> list[str]:
    """Return Docker CLI arguments for the configured resolver override."""
    server = dns_server or DNS_SERVER
    return ["--dns", server] if server else []


def _db_repository_args() -> list[str]:
    """Return ordered official DB registry arguments."""
    args: list[str] = []
    for repo in DB_REPOSITORIES:
        args.extend(["--db-repository", repo])
    return args


def trivy_network_options(dns=None, db_repository=None, skip_db_update=None):
    """Return ``(docker_args, trivy_args)`` for restricted-network setups.

    Kept for compatibility with the PR #33 helper name. Values fall back to
    the same environment variables used by the CLI and the dashboard API.
    """
    docker_args = _dns_args(dns)
    trivy_args: list[str] = []
    if db_repository:
        trivy_args.extend(["--db-repository", db_repository])
    if skip_db_update is None:
        skip_db_update = os.getenv("SCS_TRIVY_SKIP_DB_UPDATE", "") == "1"
    if skip_db_update:
        trivy_args.append("--skip-db-update")
    return docker_args, trivy_args


def _metadata_path(cache_dir: Path) -> Path:
    return cache_dir / "db" / "metadata.json"


def trivy_db_status(cache_dir: Path = None) -> dict[str, Any]:
    """Return sanitized vulnerability-database status for a cache directory."""
    cache = Path(cache_dir or CACHE_DIR)
    metadata = _metadata_path(cache)
    db_file = cache / "db" / "trivy.db"
    result: dict[str, Any] = {
        "cache_dir": str(cache), "available": False,
        "updated_at": "", "age_hours": None, "max_age_hours": DB_MAX_AGE_HOURS,
    }
    if not metadata.is_file() or not db_file.is_file():
        return result
    try:
        data = json.loads(metadata.read_text(encoding="utf-8"))
        raw = data.get("UpdatedAt") or data.get("NextUpdate")
        if not raw:
            return result
        # Trivy writes nanosecond RFC3339 timestamps; Python's fromisoformat
        # accepts only microseconds, so truncate the fractional part.
        timestamp = re.sub(r"\.(\d{6})\d+", r".\1", str(raw))
        updated = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=timezone.utc)
        age_hours = (datetime.now(timezone.utc) - updated).total_seconds() / 3600
        result.update({
            "available": True, "updated_at": updated.isoformat(),
            "age_hours": round(max(0.0, age_hours), 2),
        })
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return result
    return result


def _db_is_fresh(status: dict[str, Any]) -> bool:
    age = status.get("age_hours")
    return bool(status.get("available") and age is not None
                and float(age) <= DB_MAX_AGE_HOURS)


def ensure_trivy_db(cache_dir: Path = None,
                    dns_server: str | None = None) -> dict[str, Any]:
    """Ensure the persistent DB exists and is fresh; fail closed otherwise."""
    cache = Path(cache_dir or CACHE_DIR)
    cache.mkdir(parents=True, exist_ok=True)
    status = trivy_db_status(cache)
    if _db_is_fresh(status):
        return {**status, "refreshed": False}

    last_error = ""
    for attempt in range(DB_RETRIES + 1):
        try:
            cmd = [
                "docker", "run", "--rm",
                "-v", f"{DOCKER_SOCKET}:/var/run/docker.sock",
                "-v", f"{docker_mount_path(cache)}:/root/.cache/trivy",
                *_dns_args(dns_server),
                TRIVY_IMAGE, "image", "--download-db-only",
                *_db_repository_args(),
            ]
            completed = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=DB_TIMEOUT_SECONDS)
            if completed.returncode == 0:
                refreshed = trivy_db_status(cache)
                if _db_is_fresh(refreshed):
                    return {**refreshed, "refreshed": True}
                last_error = "db_freshness_check_failed"
            else:
                last_error = sanitize_diagnostics(completed.stderr) or \
                    "db_download_failed"
        except subprocess.TimeoutExpired:
            last_error = "db_download_timeout"
        except (FileNotFoundError, OSError):
            last_error = "docker_unavailable"
        if attempt < DB_RETRIES:
            time.sleep(2 ** attempt)
    raise TrivyScannerError(last_error or "db_unavailable")


def run_trivy_scan(image, severity=None, docker_socket=None, cache_dir=None,
                   dns_server=None):
    """Run a bounded real Trivy scan.

    Returns ``(exit_code, json_report_str, sanitized_stderr)``.
    Exit 0 = no threshold findings, 1 = threshold findings, 2+ = scanner error.
    """
    if severity is None:
        severity = VULNERABILITY_SEVERITY_THRESHOLD
    if docker_socket is None:
        docker_socket = DOCKER_SOCKET
    if cache_dir is None:
        cache_dir = CACHE_DIR
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    ensure_trivy_db(cache, dns_server=dns_server)

    severity_str = ",".join(severity)
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{docker_socket}:/var/run/docker.sock",
        "-v", f"{docker_mount_path(cache)}:/root/.cache/trivy",
        *_dns_args(dns_server),
        TRIVY_IMAGE, "image",
        "--severity", severity_str,
        "--skip-db-update",
        "--exit-code", "1",
        "--format", "json",
        image,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True,
                            timeout=SCAN_TIMEOUT_SECONDS)
    return result.returncode, result.stdout, sanitize_diagnostics(result.stderr)


def parse_trivy_report(json_output: str) -> dict[str, Any]:
    """Validate Trivy JSON before evaluation; raise on malformed output."""
    if not isinstance(json_output, str) or not json_output.strip():
        raise TrivyReportError("empty_scan_output")
    try:
        data = json.loads(json_output)
    except json.JSONDecodeError as exc:
        raise TrivyReportError("malformed_scan_result") from exc
    if not isinstance(data, dict) or "Results" not in data:
        raise TrivyReportError("missing_results")
    if not isinstance(data["Results"], list):
        raise TrivyReportError("invalid_results")
    return data


def evaluate_report(report_data: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a parsed Trivy report against the HIGH/CRITICAL policy."""
    if not isinstance(report_data, dict) or not isinstance(
            report_data.get("Results"), list):
        raise TrivyReportError("invalid_results")
    threshold = set(VULNERABILITY_SEVERITY_THRESHOLD)
    all_vulns: list[dict[str, Any]] = []
    for result in report_data["Results"]:
        if not isinstance(result, dict):
            continue
        for vuln in result.get("Vulnerabilities", []) or []:
            if not isinstance(vuln, dict):
                continue
            all_vulns.append({
                "VulnerabilityID": str(vuln.get("VulnerabilityID", "")),
                "Severity": str(vuln.get("Severity", "UNKNOWN")).upper(),
                "Title": str(vuln.get("Title", "")),
                "PkgName": str(vuln.get("PkgName", "")),
                "InstalledVersion": str(vuln.get("InstalledVersion", "")),
                "FixedVersion": str(vuln.get("FixedVersion", "")),
            })
    threshold_vulns = [v for v in all_vulns if v["Severity"] in threshold]
    by_severity: dict[str, int] = {}
    for vuln in threshold_vulns:
        sev = vuln["Severity"]
        by_severity[sev] = by_severity.get(sev, 0) + 1
    return {
        "pass": len(threshold_vulns) == 0,
        "total_vulns": len(threshold_vulns),
        "all_vulns_count": len(all_vulns),
        "by_severity": by_severity,
        "details": threshold_vulns,
    }


def scan_image(image: str, severity=None, cache_dir=None,
               dns_server=None) -> dict[str, Any]:
    """Run a trustworthy scan and return a single gate decision."""
    exit_code, json_output, diagnostics = run_trivy_scan(
        image=image, severity=severity, cache_dir=cache_dir,
        dns_server=dns_server)
    if exit_code not in (0, 1):
        raise TrivyScannerError(
            (diagnostics or "scanner_exit_" + str(exit_code))[:500])
    report = parse_trivy_report(json_output)
    result = evaluate_report(report)
    if exit_code == 0 and not result["pass"]:
        raise TrivyScannerError("exit_report_mismatch_pass")
    if exit_code == 1 and result["pass"]:
        raise TrivyScannerError("exit_report_mismatch_block")
    return {
        "ok": True,
        "image": image,
        "decision": "PASS" if result["pass"] else "BLOCK",
        "pass": result["pass"],
        "result": result,
        "report": report,
        "exit_code": exit_code,
        "diagnostics": diagnostics,
    }


def evaluate_report_file(report_path):
    with open(report_path, "r", encoding="utf-8") as fh:
        return evaluate_report(json.load(fh))


def save_report(json_str, report_path):
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    data = parse_trivy_report(json_str)
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    return str(report_path)


def print_summary(result, exit_code, image):
    print()
    print("=" * 60)
    print("VULNERABILITY SCAN REPORT")
    print("=" * 60)
    print(f"Image:            {image}")
    print(f"Severity policy:  {', '.join(VULNERABILITY_SEVERITY_THRESHOLD)}")
    print(f"Total findings (all severities): {result['all_vulns_count']}")
    print(f"Findings at threshold: {result['total_vulns']}")
    if result["by_severity"]:
        print("Breakdown (threshold):")
        for sev in ("CRITICAL", "HIGH"):
            if sev in result["by_severity"]:
                print(f"  {sev}: {result['by_severity'][sev]}")
    print("-" * 60)
    if result["pass"] and exit_code == 0:
        print("GATE: PASS")
        print("No HIGH or CRITICAL vulnerabilities detected.")
    else:
        print("GATE: FAIL")
        print("HIGH or CRITICAL vulnerabilities detected; deployment is BLOCKED.")
        for vuln in result["details"]:
            print(f"  [{vuln['Severity']}] {vuln['VulnerabilityID']} "
                  f"({vuln['PkgName']})")
    print("=" * 60)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Trivy security gate (0=PASS, 1=BLOCK, 2=scanner error).")
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--severity",
                        default=",".join(VULNERABILITY_SEVERITY_THRESHOLD))
    parser.add_argument("--report-dir", default=str(REPORT_DIR))
    parser.add_argument(
        "--dns", dest="dns_server", default=None,
        help="resolver for the Trivy container, e.g. 1.1.1.1")
    args = parser.parse_args()
    try:
        set_dns_server(args.dns_server)
    except ValueError:
        print("GATE: SCANNER ERROR", file=sys.stderr)
        print("invalid_dns_server", file=sys.stderr)
        return GATE_EXIT_SCANNER_ERROR
    severity = ([part.strip() for part in args.severity.split(",")
                 if part.strip()] or list(VULNERABILITY_SEVERITY_THRESHOLD))
    report_path = Path(args.report_dir) / "vulnerability-report.json"

    try:
        scan = scan_image(args.image, severity=severity)
    except (TrivyScannerError, TrivyReportError, FileNotFoundError,
            subprocess.TimeoutExpired) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        print("GATE: SCANNER ERROR")
        print(sanitize_diagnostics(str(detail))[:2000], file=sys.stderr)
        return GATE_EXIT_SCANNER_ERROR

    save_report(json.dumps(scan["report"]), report_path)
    if scan["diagnostics"]:
        print(sanitize_diagnostics(scan["diagnostics"])[:1000], file=sys.stderr)
    print_summary(scan["result"], scan["exit_code"], args.image)
    return GATE_EXIT_PASS if scan["pass"] else GATE_EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
