"""Run all supply-chain checks and write an honest summary (Layer 1).

Runs, always with stdlib only:
- SBOM generation (declared dependencies from requirements.txt)
- secret scan of the repository
- dependency scan (pinned/unpinned + `safety` when available)
- static Dockerfile security checks

Image integrity checks run only when an image name is given AND the
Docker CLI responds; otherwise the summary records them as skipped with
the reason, never as passed.

Per-tool JSON reports and an aggregate supply-chain-summary.json are
written to the reports directory.
"""

from __future__ import annotations

import argparse
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from supply_chain import (
    dependency_scan,
    dockerfile_check,
    image_integrity,
    sbom,
    secret_scan,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "security" / "reports"
SUMMARY_FILENAME = "supply-chain-summary.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_all_checks(project_root: Path = PROJECT_ROOT,
                   reports_dir: Path = DEFAULT_REPORTS_DIR,
                   image: str | None = None,
                   include_installed: bool = False) -> dict[str, Any]:
    """Run every supply-chain check; return the aggregate summary dict."""
    project_root = Path(project_root)
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    tools: dict[str, Any] = {}

    # --- SBOM --------------------------------------------------------------
    try:
        sbom_doc = sbom.generate_sbom(
            output_path=reports_dir / "sbom.json",
            include_installed=include_installed,
            requirements_path=project_root / "requirements.txt",
        )
        tools["sbom"] = {
            "status": "passed",
            "detail": f"{sbom_doc['component_count']} components "
                      f"(source: {sbom_doc['source']})",
        }
    except OSError as exc:
        tools["sbom"] = {"status": "failed", "detail": str(exc)}

    # --- Secret scan --------------------------------------------------------
    try:
        secret_report = secret_scan.scan_repository(project_root)
        secret_scan.save_report(secret_report,
                                reports_dir / "secret-scan.json")
        tools["secret_scan"] = {
            "status": "passed" if secret_report["passed"] else "failed",
            "detail": f"{secret_report['files_scanned']} files, "
                      f"{secret_report['total_findings']} findings "
                      f"({secret_report['critical_findings']} critical, "
                      f"{secret_report['high_findings']} high)",
        }
    except OSError as exc:
        tools["secret_scan"] = {"status": "failed", "detail": str(exc)}

    # --- Dependency scan -----------------------------------------------------
    try:
        dep_report = dependency_scan.scan_dependencies(
            project_root / "requirements.txt")
        dependency_scan.save_report(dep_report,
                                    reports_dir / "dependency-scan.json")
        tools["dependency_scan"] = {
            "status": "passed" if dep_report["passed"] else "failed",
            "detail": f"{dep_report['total_dependencies']} dependencies, "
                      f"{dep_report['unpinned_dependencies']} unpinned, "
                      f"{len(dep_report['findings'])} findings"
                      + ("" if dep_report["safety_available"]
                         else " (safety DB not available; local checks only)"),
        }
    except OSError as exc:
        tools["dependency_scan"] = {"status": "failed", "detail": str(exc)}

    # --- Dockerfile static checks --------------------------------------------
    try:
        df_report = dockerfile_check.check_dockerfile(
            project_root / "Dockerfile")
        dockerfile_check.save_report(df_report,
                                     reports_dir / "dockerfile-check.json")
        if not df_report.get("available"):
            tools["dockerfile_check"] = {
                "status": "failed",
                "detail": df_report.get("error", "Dockerfile not found"),
            }
        else:
            tools["dockerfile_check"] = {
                "status": "passed" if df_report["passed"] else "failed",
                "detail": "; ".join(
                    f"{name}: {'ok' if c['passed'] else 'FAIL'}"
                    for name, c in df_report["checks"].items()),
            }
    except OSError as exc:
        tools["dockerfile_check"] = {"status": "failed", "detail": str(exc)}

    # --- Image integrity (optional, needs Docker) ----------------------------
    if image is None:
        tools["image_integrity"] = {
            "status": "skipped",
            "detail": "no image name given; run with --image on a machine "
                      "with the built image",
        }
    elif shutil.which("docker") is None:
        tools["image_integrity"] = {
            "status": "skipped",
            "detail": "docker CLI not available on this machine",
        }
    else:
        img_report = image_integrity.check_image_security(image)
        image_integrity.save_report(img_report,
                                    reports_dir / "image-integrity.json")
        if not img_report.get("available"):
            tools["image_integrity"] = {
                "status": "skipped",
                "detail": f"image {image} not available: "
                          f"{img_report.get('error')}",
            }
        else:
            tools["image_integrity"] = {
                "status": "passed" if img_report["passed"] else "failed",
                "detail": "; ".join(
                    f"{name}: {'ok' if c['passed'] else 'FAIL'}"
                    for name, c in img_report["checks"].items()),
            }

    failed = [name for name, t in tools.items() if t["status"] == "failed"]
    summary = {
        "scan_time": _utc_now(),
        "project_root": str(project_root),
        "reports_dir": str(reports_dir),
        "tools": tools,
        "failed_tools": failed,
        "passed": not failed,
    }
    with open(reports_dir / SUMMARY_FILENAME, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run all supply-chain checks and write a summary.")
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--image", default=None,
                        help="image name for integrity checks (needs Docker); "
                             "skipped with a recorded reason when omitted")
    parser.add_argument("--installed", action="store_true",
                        help="SBOM also lists the current environment's "
                             "installed packages")
    args = parser.parse_args(argv)

    summary = run_all_checks(project_root=args.project_root,
                             reports_dir=args.reports_dir,
                             image=args.image,
                             include_installed=args.installed)
    for name, tool in summary["tools"].items():
        print(f"{name:18s} {tool['status']:8s} {tool['detail']}")
    print(f"Summary: {Path(args.reports_dir) / SUMMARY_FILENAME}")
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
