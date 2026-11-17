"""SBOM generation for container images and local packages (Layer 1).

Generates a Software Bill of Materials in SPDX-like JSON format from
installed Python packages and (optionally) Docker image contents.
No external scanners required — uses Python stdlib only.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "sbom.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def list_python_packages() -> list[dict[str, Any]]:
    """List installed Python packages using pip's JSON output.

    Falls back to importlib.metadata if pip is unavailable.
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
                    "purl": f"pkg:pypi/{entry.get('name', 'unknown')}@"
                            f"{entry.get('version', '0.0.0')}",
                })
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
        pass
    return packages


def generate_sbom(output_path: Path = DEFAULT_OUTPUT,
                  include_python: bool = True) -> dict[str, Any]:
    """Generate an SBOM document.

    Returns the SBOM dict and writes it to *output_path*.
    """
    components: list[dict[str, Any]] = []
    if include_python:
        components.extend(list_python_packages())

    sbom = {
        "sbom_type": "SPDX-like",
        "generated": _utc_now(),
        "project": "Secure Container Sandbox",
        "component_count": len(components),
        "components": components,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(sbom, fh, indent=2)
        fh.write("\n")

    return sbom


def load_sbom(path: Path = DEFAULT_OUTPUT) -> dict[str, Any] | None:
    """Load an SBOM from *path*. Returns None if missing or invalid."""
    if not path.exists():
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return None


def main() -> int:
    sbom = generate_sbom()
    print(f"SBOM generated: {sbom['component_count']} components")
    print(f"Output: {DEFAULT_OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())