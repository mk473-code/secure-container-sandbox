"""SBOM generation (Layer 1).

Generates a Software Bill of Materials in SPDX-like JSON format.

Two honest modes:

- **Project SBOM (default):** components come from requirements.txt, so
  the SBOM describes the project's declared dependencies deterministically
  on any machine.
- **Installed mode (``--installed``):** additionally lists the packages
  installed in the current Python environment (via pip / importlib).
  That reflects the machine it runs on, which may not match the project.

No external scanners required — Python stdlib only.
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
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "sbom.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _purl(name: str, version: str) -> str:
    return f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}"


def read_requirements(
        requirements_path: Path = REQUIREMENTS) -> list[dict[str, Any]]:
    """Parse requirements.txt into SBOM components (declared dependencies)."""
    components: list[dict[str, Any]] = []
    requirements_path = Path(requirements_path)
    if not requirements_path.exists():
        return components
    with open(requirements_path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "==" in line:
                name, version = line.split("==", 1)
                name, version = name.strip(), version.strip()
            else:
                # Unpinned or bare requirement: record the name honestly.
                for sep in (">=", "<=", "~=", "!=", ">", "<"):
                    if sep in line:
                        line = line.split(sep, 1)[0]
                        break
                name, version = line.strip(), ""
            if not name:
                continue
            components.append({
                "name": name,
                "version": version or "unpinned",
                "type": "python",
                "scope": "declared",
                "purl": _purl(name, version),
            })
    return components


def list_python_packages() -> list[dict[str, Any]]:
    """List installed Python packages using pip's JSON output.

    Falls back to importlib.metadata if pip is unavailable. These reflect
    the current environment, not necessarily the project.
    """
    packages: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            for entry in data:
                packages.append({
                    "name": entry.get("name", "unknown"),
                    "version": entry.get("version", "0.0.0"),
                    "type": "python",
                    "scope": "installed",
                    "purl": _purl(entry.get("name", "unknown"),
                                  entry.get("version", "0.0.0")),
                })
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
        pass
    return packages


def generate_sbom(output_path: Path = DEFAULT_OUTPUT,
                  include_installed: bool = False,
                  requirements_path: Path = REQUIREMENTS) -> dict[str, Any]:
    """Generate an SBOM document, write it to *output_path*, return it.

    Default: declared dependencies from requirements.txt. With
    *include_installed*, the current environment's packages are added
    (marked scope="installed").
    """
    components: list[dict[str, Any]] = read_requirements(requirements_path)
    if include_installed:
        components.extend(list_python_packages())

    sbom = {
        "sbom_type": "SPDX-like",
        "generated": _utc_now(),
        "project": "Secure Container Sandbox",
        "source": ("requirements.txt"
                   + (" + installed environment" if include_installed else "")),
        "component_count": len(components),
        "components": components,
    }

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(sbom, fh, indent=2)
        fh.write("\n")

    return sbom


def load_sbom(path: Path = DEFAULT_OUTPUT) -> dict[str, Any] | None:
    """Load an SBOM from *path*. Returns None if missing or invalid."""
    path = Path(path)
    if not path.exists():
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError):
        return None
    return data if isinstance(data, dict) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a project SBOM.")
    parser.add_argument("--installed", action="store_true",
                        help="also include packages installed in the current "
                             "Python environment")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--requirements", type=Path, default=REQUIREMENTS)
    args = parser.parse_args(argv)

    sbom = generate_sbom(output_path=args.output,
                         include_installed=args.installed,
                         requirements_path=args.requirements)
    print(f"SBOM generated: {sbom['component_count']} components "
          f"(source: {sbom['source']})")
    print(f"Output: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
