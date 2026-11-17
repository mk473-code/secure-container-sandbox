"""Dependency vulnerability scanning (Layer 1).

Scans the project's requirements.txt and installed packages for known
vulnerabilities using the `safety` database when available, or falls
back to a lightweight local check of pinned vs unpinned dependencies.
No network required for the fallback mode.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = PROJECT_ROOT / "requirements.txt"
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "dependency-scan.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_requirements(
        requirements_path: Path = REQUIREMENTS) -> list[dict[str, str]]:
    """Parse requirements.txt into a list of {name, version, pinned} entries."""
    deps: list[dict[str, str]] = []
    requirements_path = Path(requirements_path)
    if not requirements_path.exists():
        return deps
    with open(requirements_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "==" in line:
                name, version = line.split("==", 1)
                deps.append({"name": name.strip(), "version": version.strip(),
                             "pinned": "true"})
            elif ">=" in line or "<=" in line or "~=" in line:
                name = line.split(">=")[0].split("<=")[0].split("~=")[0].strip()
                deps.append({"name": name, "version": "unpinned",
                             "pinned": "false"})
            else:
                deps.append({"name": line, "version": "unspecified",
                             "pinned": "false"})
    return deps


def scan_dependencies(
        requirements_path: Path = REQUIREMENTS) -> dict[str, Any]:
    """Run dependency scan and return results.

    Checks:
        - All dependencies have pinned versions (==).
        - Optionally runs `safety check` if installed.
    """
    deps = read_requirements(requirements_path)
    findings: list[dict[str, Any]] = []
    unpinned = [d for d in deps if d["pinned"] != "true"]

    for dep in unpinned:
        findings.append({
            "package": dep["name"],
            "severity": "MEDIUM",
            "issue": "unpinned_dependency",
            "detail": f"Dependency {dep['name']} is not pinned to an exact "
                      f"version (current: {dep['version']})",
            "recommendation": f"Pin {dep['name']} to a specific version "
                              f"using == in requirements.txt",
        })

    # Try `safety check` if available (network may be required).
    safety_available = False
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "safety", "check", "--json"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            safety_data = json.loads(proc.stdout)
            safety_available = True
            for vuln in safety_data:
                findings.append({
                    "package": vuln.get("package", "unknown"),
                    "severity": vuln.get("severity", "UNKNOWN"),
                    "issue": "known_vulnerability",
                    "detail": vuln.get("advisory", ""),
                    "vulnerability_id": vuln.get("id", "unknown"),
                })
    except (subprocess.TimeoutExpired, FileNotFoundError,
            json.JSONDecodeError, OSError):
        pass

    return {
        "scan_time": _utc_now(),
        "requirements_file": str(requirements_path),
        "total_dependencies": len(deps),
        "pinned_dependencies": len(deps) - len(unpinned),
        "unpinned_dependencies": len(unpinned),
        "safety_available": safety_available,
        "findings": findings,
        "passed": len([f for f in findings
                       if f.get("severity") in ("CRITICAL", "HIGH")]) == 0,
    }


def save_report(report: dict[str, Any],
                output_path: Path = DEFAULT_OUTPUT) -> None:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dependency scan.")
    parser.add_argument("--requirements", type=Path, default=REQUIREMENTS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    report = scan_dependencies(args.requirements)
    save_report(report, args.output)
    print(f"Dependency scan: {report['total_dependencies']} dependencies, "
          f"{report['unpinned_dependencies']} unpinned, "
          f"{len(report['findings'])} findings")
    print(f"Output: {args.output}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
