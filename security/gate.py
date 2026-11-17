"""
Security Gate — Vulnerability scanning and policy enforcement (Module 2).

Uses the official Trivy container image to scan Docker images for
HIGH and CRITICAL vulnerabilities. The severity threshold is a
deterministic, hard-coded policy — no AI or heuristic makes the
deployment decision.

Intended future flow:
    Source Code -> Docker Build -> Trivy Scan -> Security Gate
        -> PASS -> later Kubernetes deployment (Module 3)
        -> FAIL -> deployment blocked

Usage:
    python security/gate.py --image secure-container-sandbox:v1

The gate relies on Trivy's --exit-code 1 flag:
    exit code 0 -> no HIGH/CRITICAL vulnerabilities (PASS)
    exit code 1 -> HIGH/CRITICAL vulnerabilities found (FAIL)
    exit code 2+ -> scanner error
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

# -- Security Policy --
# Deterministic, non-negotiable threshold. Vulnerabilities at these
# severity levels cause the gate to fail and block deployment.
VULNERABILITY_SEVERITY_THRESHOLD = ["CRITICAL", "HIGH"]

DEFAULT_IMAGE = "secure-container-sandbox:v1"
TRIVY_IMAGE = "aquasec/trivy:latest"
DOCKER_SOCKET = "//var/run/docker.sock"


def resolve_severity(cli_severity=None):
    """Resolve the effective severity threshold.

    Order: --severity CLI flag > central policy file (config/policy.json)
    > the hard-coded VULNERABILITY_SEVERITY_THRESHOLD constant. A missing
    or invalid policy file never changes gate behaviour: the constant
    remains the deterministic fallback.
    """
    if cli_severity:
        return list(cli_severity)
    try:
        from config import policy as central_policy
    except ImportError:
        return list(VULNERABILITY_SEVERITY_THRESHOLD)
    try:
        return central_policy.gate_severity()
    except Exception:
        return list(VULNERABILITY_SEVERITY_THRESHOLD)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_ROOT / "security" / "reports"
CACHE_DIR = PROJECT_ROOT / ".trivy-cache"


def run_trivy_scan(image, severity=None, docker_socket=None, cache_dir=None):
    """Run a Trivy scan on *image* via the official Trivy container.

    Returns (exit_code, json_report_str, stderr_log).
    exit_code: 0 = pass, 1 = vulnerabilities found, 2+ = error.
    """
    if severity is None:
        severity = VULNERABILITY_SEVERITY_THRESHOLD
    if docker_socket is None:
        docker_socket = DOCKER_SOCKET
    if cache_dir is None:
        cache_dir = CACHE_DIR

    severity_str = ",".join(severity)
    cache_path = str(cache_dir).replace("\\", "/")
    report_parent = str(REPORT_DIR).replace("\\", "/")

    Path(cache_path).mkdir(parents=True, exist_ok=True)
    Path(report_parent).mkdir(parents=True, exist_ok=True)

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{docker_socket}:/var/run/docker.sock",
        "-v", f"{cache_path}:/root/.cache/trivy",
        TRIVY_IMAGE,
        "image",
        "--severity", severity_str,
        "--exit-code", "1",
        "--format", "json",
        image,
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


def evaluate_report(report_data, severity=None):
    """Evaluate a parsed Trivy JSON report against the severity policy.

    Parameters
    ----------
    report_data : dict
        Parsed Trivy JSON output.

    Returns
    -------
    dict
        pass (bool), total_vulns (int), all_vulns_count (int),
        by_severity (dict), details (list of vulnerability dicts).
    """
    threshold = set(severity or VULNERABILITY_SEVERITY_THRESHOLD)
    all_vulns = []
    for result in report_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            all_vulns.append(
                {
                    "VulnerabilityID": vuln.get("VulnerabilityID", ""),
                    "Severity": vuln.get("Severity", "UNKNOWN"),
                    "Title": vuln.get("Title", ""),
                    "PkgName": vuln.get("PkgName", ""),
                    "InstalledVersion": vuln.get("InstalledVersion", ""),
                    "FixedVersion": vuln.get("FixedVersion", ""),
                }
            )
    threshold_vulns = [v for v in all_vulns if v["Severity"] in threshold]
    by_severity: dict = {}
    for v in threshold_vulns:
        by_severity[v["Severity"]] = by_severity.get(v["Severity"], 0) + 1
    return {
        "pass": len(threshold_vulns) == 0,
        "total_vulns": len(threshold_vulns),
        "all_vulns_count": len(all_vulns),
        "by_severity": by_severity,
        "details": threshold_vulns,
    }


def evaluate_report_file(report_path):
    """Read a Trivy JSON report from *report_path* and evaluate it."""
    with open(report_path, "r", encoding="utf-8") as fh:
        return evaluate_report(json.load(fh))


def save_report(json_str, report_path):
    """Pretty-print a Trivy JSON report string to *report_path*."""
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads(json_str) if isinstance(json_str, str) else json_str
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    return str(report_path)



def print_summary(result, exit_code, image):
    """Print a human-readable summary of the scan result."""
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
        for sev in ["CRITICAL", "HIGH"]:
            if sev in result["by_severity"]:
                print(f"  {sev}: {result['by_severity'][sev]}")

    print("-" * 60)

    if result["pass"] and exit_code == 0:
        print("GATE: PASS")
        print("No HIGH or CRITICAL vulnerabilities detected.")
        print("The image meets the security policy and may proceed.")
    else:
        print("GATE: FAIL")
        print("HIGH or CRITICAL vulnerabilities detected.")
        print("The image violates the security policy — deployment is BLOCKED.")
        if result["details"]:
            print()
            print("Threshold vulnerabilities:")
            for v in result["details"]:
                print(f"  [{v['Severity']}] {v['VulnerabilityID']}")
                print(f"    Package: {v['PkgName']}")
                print(f"    Title:   {v['Title']}")
                if v["FixedVersion"]:
                    print(f"    Fixed:   {v['FixedVersion']}")

    print("=" * 60)


def main():
    """CLI entry point for the security gate."""
    parser = argparse.ArgumentParser(
        description=(
            "Security gate: scan a Docker image with Trivy and enforce a "
            "HIGH/CRITICAL vulnerability policy. Exits 0 on PASS, 1 on FAIL."
        )
    )
    parser.add_argument(
        "--image",
        default=DEFAULT_IMAGE,
        help="Docker image to scan (default: %(default)s)",
    )
    parser.add_argument(
        "--severity",
        default=",".join(VULNERABILITY_SEVERITY_THRESHOLD),
        help="Comma-separated severity levels (default: %(default)s)",
    )
    parser.add_argument(
        "--report-dir",
        default=str(REPORT_DIR),
        help="Directory to save the JSON vulnerability report (default: %(default)s)",
    )
    args = parser.parse_args()

    severity = resolve_severity(
        args.severity.split(",") if args.severity else None
    )

    report_dir = Path(args.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "vulnerability-report.json"

    print(f"Scanning image:  {args.image}")
    print(f"Severity policy: {', '.join(severity)}")
    print(f"Report:          {report_path}")
    print("(downloading Trivy DB on first run, then scanning...)")
    print()

    exit_code, json_output, stderr_log = run_trivy_scan(
        image=args.image,
        severity=severity,
    )

    # Print Trivy's informational / progress log
    if stderr_log.strip():
        for line in stderr_log.strip().splitlines():
            print(f"  {line.strip()}")

    # Save the machine-readable JSON report
    if json_output.strip():
        save_report(json_output, str(report_path))

    # Evaluate the report
    if json_output.strip():
        report_data = json.loads(json_output)
        result = evaluate_report(report_data, severity=severity)
    else:
        # Scanner error — treat as FAIL
        result = {
            "pass": False,
            "total_vulns": -1,
            "all_vulns_count": 0,
            "by_severity": {},
            "details": [],
        }

    print_summary(result, exit_code, args.image)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())


