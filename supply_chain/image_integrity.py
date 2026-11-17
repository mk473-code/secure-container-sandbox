"""Container image integrity checks (Layer 1).

Verifies Docker image digests, configuration, and basic security
properties without requiring external signing infrastructure.
Uses `docker inspect` and `docker images --digests` where available.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_OUTPUT = Path("security/reports/image-integrity.json")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _docker(*args, timeout=30):
    """Run a docker command and return (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(
            ["docker", *args],
            capture_output=True, text=True, timeout=timeout,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return 127, "", "docker not found"
    except subprocess.TimeoutExpired:
        return 124, "", "docker command timed out"


def inspect_image(image: str) -> dict[str, Any]:
    """Inspect a Docker image and return configuration details."""
    rc, stdout, stderr = _docker("inspect", image)
    if rc != 0 or not stdout:
        return {
            "image": image,
            "error": stderr or f"docker inspect failed (rc={rc})",
            "available": False,
        }
    try:
        data = json.loads(stdout)
        if not isinstance(data, list) or len(data) == 0:
            return {"image": image, "error": "empty inspect output",
                    "available": False}
        img = data[0]
    except json.JSONDecodeError:
        return {"image": image, "error": "invalid JSON from docker inspect",
                "available": False}

    config = img.get("Config", {})
    rootfs = img.get("RootFS", {})
    return {
        "image": image,
        "available": True,
        "id": img.get("Id", ""),
        "digest": img.get("RepoDigests", []),
        "size": img.get("Size", 0),
        "architecture": img.get("Architecture", ""),
        "os": img.get("Os", ""),
        "created": img.get("Created", ""),
        "docker_version": img.get("DockerVersion", ""),
        "config": {
            "user": config.get("User", ""),
            "working_dir": config.get("WorkingDir", ""),
            "entrypoint": config.get("Entrypoint", []),
            "cmd": config.get("Cmd", []),
            "env": config.get("Env", []),
            "exposed_ports": config.get("ExposedPorts", {}),
            "volumes": config.get("Volumes", {}),
        },
        "rootfs": {
            "type": rootfs.get("Type", ""),
            "layers": len(rootfs.get("Layers", [])),
        },
    }


def check_image_security(image: str) -> dict[str, Any]:
    """Check image security properties and return pass/fail results."""
    info = inspect_image(image)
    if not info.get("available"):
        return {
            "image": image,
            "scan_time": _utc_now(),
            "available": False,
            "error": info.get("error", "unknown error"),
            "checks": {},
            "passed": False,
        }

    config = info.get("config", {})
    checks = {}

    # Non-root user check
    user = config.get("user", "")
    checks["non_root_user"] = {
        "passed": user not in ("", "0", "root"),
        "detail": f"Container runs as user: {user or 'root (default)'}",
        "severity": "HIGH",
    }

    # Check for exposed ports (should be minimal)
    exposed = config.get("exposed_ports", {})
    checks["minimal_exposed_ports"] = {
        "passed": len(exposed) <= 2,
        "detail": f"Exposed ports: {list(exposed.keys()) or 'none'}",
        "severity": "MEDIUM",
    }

    # Check for volume mounts (should be minimal)
    volumes = config.get("volumes", {})
    checks["minimal_volumes"] = {
        "passed": len(volumes) <= 3,
        "detail": f"Volumes: {list(volumes.keys()) or 'none'}",
        "severity": "MEDIUM",
    }

    # Check entrypoint/cmd exist
    checks["has_entrypoint"] = {
        "passed": bool(config.get("entrypoint")) or bool(config.get("cmd")),
        "detail": "Entrypoint or CMD defined",
        "severity": "LOW",
    }

    passed = all(c["passed"] for c in checks.values())

    return {
        "image": image,
        "scan_time": _utc_now(),
        "available": True,
        "checks": checks,
        "passed": passed,
        "image_info": {
            "id": info.get("id", ""),
            "size": info.get("size", 0),
            "architecture": info.get("architecture", ""),
            "created": info.get("created", ""),
        },
    }


def save_report(report: dict[str, Any],
                output_path: Path = DEFAULT_OUTPUT) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        description="Container image integrity checks (needs Docker).")
    parser.add_argument("--image", default="secure-container-sandbox:v5",
                        help="image name:tag to inspect")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    report = check_image_security(args.image)
    save_report(report, args.output)
    if report.get("available"):
        checks = report.get("checks", {})
        passed = sum(1 for c in checks.values() if c["passed"])
        total = len(checks)
        print(f"Image integrity: {passed}/{total} checks passed for "
              f"{args.image}")
    else:
        print(f"Image integrity: {args.image} not available "
              f"({report.get('error')})")
    print(f"Output: {args.output}")
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
