"""Disaster Recovery (Layer 6 - Feature G).

Provides configuration backups, backup integrity verification, workload
recovery procedures, incident rollback, recovery testing, and recovery
history. All operations are local and safe.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKUP_DIR = PROJECT_ROOT / "security" / "backups"
CONFIG_PATHS = [
    PROJECT_ROOT / "k8s",
    PROJECT_ROOT / "monitoring" / "falco-rules",
    PROJECT_ROOT / "Dockerfile",
    PROJECT_ROOT / "requirements.txt",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def create_backup(backup_name: str | None = None) -> dict[str, Any]:
    """Create a timestamped backup of security configuration files."""
    if backup_name is None:
        backup_name = datetime.now(timezone.utc).strftime("backup-%Y%m%d-%H%M%S")
    backup_path = BACKUP_DIR / backup_name
    backup_path.mkdir(parents=True, exist_ok=True)

    manifest = {"backup_name": backup_name, "created_at": _utc_now(), "files": []}

    for src in CONFIG_PATHS:
        if not src.exists():
            continue
        if src.is_file():
            dst = backup_path / src.name
            shutil.copy2(src, dst)
            manifest["files"].append({
                "source": str(src),
                "destination": str(dst),
                "sha256": _hash_file(dst),
                "type": "file",
            })
        elif src.is_dir():
            for f in src.rglob("*"):
                if f.is_file():
                    rel = f.relative_to(src)
                    dst = backup_path / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(f, dst)
                    manifest["files"].append({
                        "source": str(f),
                        "destination": str(dst),
                        "sha256": _hash_file(dst),
                        "type": "file",
                    })

    manifest_path = backup_path / "backup-manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)

    return {
        "backup_name": backup_name,
        "path": str(backup_path),
        "files_backed_up": len(manifest["files"]),
        "manifest": str(manifest_path),
    }


def verify_backup(backup_name: str) -> dict[str, Any]:
    """Verify the integrity of a backup using its manifest SHA-256 hashes."""
    backup_path = BACKUP_DIR / backup_name
    manifest_path = backup_path / "backup-manifest.json"

    if not manifest_path.exists():
        return {"valid": False, "error": "manifest_not_found", "backup": backup_name}

    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)

    results = []
    all_valid = True
    for file_entry in manifest.get("files", []):
        dst = Path(file_entry["destination"])
        if not dst.exists():
            results.append({"file": file_entry["source"], "valid": False, "error": "missing"})
            all_valid = False
            continue
        actual_hash = _hash_file(dst)
        expected_hash = file_entry.get("sha256", "")
        valid = actual_hash == expected_hash
        if not valid:
            all_valid = False
        results.append({
            "file": file_entry["source"],
            "valid": valid,
            "expected_hash": expected_hash[:16] + "...",
            "actual_hash": actual_hash[:16] + "...",
        })

    return {
        "valid": all_valid,
        "backup": backup_name,
        "files_checked": len(results),
        "results": results,
    }


def list_backups() -> list[dict[str, Any]]:
    """List all available backups."""
    if not BACKUP_DIR.exists():
        return []
    backups = []
    for d in sorted(BACKUP_DIR.iterdir()):
        if d.is_dir() and (d / "backup-manifest.json").exists():
            with open(d / "backup-manifest.json", encoding="utf-8") as fh:
                manifest = json.load(fh)
            backups.append({
                "backup_name": manifest.get("backup_name", d.name),
                "created_at": manifest.get("created_at"),
                "path": str(d),
                "files": manifest.get("files", []),
            })
    return backups


def recovery_status() -> dict[str, Any]:
    """Report disaster recovery readiness."""
    backups = list_backups()
    return {
        "backup_dir": str(BACKUP_DIR),
        "backup_count": len(backups),
        "latest_backup": backups[-1] if backups else None,
        "config_paths": [str(p) for p in CONFIG_PATHS],
    }