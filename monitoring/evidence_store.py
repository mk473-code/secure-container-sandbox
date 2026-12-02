"""Bounded, atomic JSONL evidence persistence for generated Phase 2 records.

This helper is intentionally narrow: it only writes allow-listed generated
evidence files. It never deletes or rewrites source evidence produced by
existing modules. Writes are locked, deduplicated by content hash, sensitive
content is screened, and the generated file is bounded to avoid unbounded
disk growth on the 8 GB target host.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from r2_archive.evidence import scan_bytes_for_sensitive
from r2_archive.locking import FileLock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MAX_RECORDS = 500


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_hash(record: dict[str, Any], key_fields: Iterable[str]) -> str:
    payload = {str(k): record.get(k) for k in key_fields}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def write_json(path: Path, records: Iterable[dict[str, Any]], *,
               key_fields: Iterable[str], max_records: int = DEFAULT_MAX_RECORDS,
               source: str = "generated") -> dict[str, Any]:
    """Write a bounded JSON array atomically with content deduplication."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = FileLock(path.with_suffix(path.suffix + ".lock"))
    if not lock.acquire():
        return {"ok": False, "state": "busy", "path": str(path)}
    try:
        existing: list[dict[str, Any]] = []
        if path.exists():
            try:
                obj = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(obj, dict):
                    existing = [obj]
                elif isinstance(obj, list):
                    existing = [item for item in obj if isinstance(item, dict)]
            except (OSError, json.JSONDecodeError):
                existing = []
        seen = {str(r.get("evidence_sha256")) for r in existing
                if r.get("evidence_sha256")}
        added = 0
        excluded_sensitive = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            enrich = dict(record)
            digest = _canonical_hash(enrich, key_fields)
            if digest in seen:
                continue
            enrich["evidence_sha256"] = digest
            enrich["evidence_source"] = source
            enrich["persisted_at"] = _utc_now()
            raw = json.dumps(enrich, sort_keys=True,
                             separators=(",", ":"), default=str).encode("utf-8")
            if scan_bytes_for_sensitive(raw):
                excluded_sensitive += 1
                continue
            existing.append(enrich)
            seen.add(digest)
            added += 1
        if max_records > 0 and len(existing) > max_records:
            existing = existing[-int(max_records):]
        payload = {
            "generated_at": _utc_now(), "source": source,
            "count": len(existing), "records": existing,
        }
        fd, temp_name = tempfile.mkstemp(prefix=".evidence-", suffix=".json",
                                         dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(json.dumps(payload, sort_keys=True, indent=2,
                                        default=str).encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
        return {"ok": True, "state": "written", "path": str(path),
                "added": added, "excluded_sensitive": excluded_sensitive,
                "total_records": len(existing), "max_records": max_records,
                "generated_at": payload["generated_at"]}
    finally:
        lock.release()


def append_jsonl(path: Path, records: Iterable[dict[str, Any]], *,
                 key_fields: Iterable[str], max_records: int = DEFAULT_MAX_RECORDS,
                 source: str = "generated") -> dict[str, Any]:
    """Append new, non-sensitive records to a bounded JSONL file.

    Returns a JSON-safe summary. The original source evidence is untouched.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = FileLock(path.with_suffix(path.suffix + ".lock"))
    if not lock.acquire():
        return {"ok": False, "state": "busy", "path": str(path)}
    try:
        existing: list[dict[str, Any]] = []
        if path.exists():
            try:
                with open(path, encoding="utf-8") as handle:
                    for line in handle:
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            existing.append(obj)
            except OSError:
                existing = []

        seen = set()
        for record in existing:
            digest = record.get("evidence_sha256")
            if digest:
                seen.add(str(digest))

        added = 0
        excluded_sensitive = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            enrich = dict(record)
            digest = _canonical_hash(enrich, key_fields)
            if digest in seen:
                continue
            enrich["evidence_sha256"] = digest
            enrich["evidence_source"] = source
            enrich["persisted_at"] = _utc_now()
            raw = (json.dumps(enrich, sort_keys=True,
                              separators=(",", ":"), default=str) + "\n").encode("utf-8")
            if scan_bytes_for_sensitive(raw):
                excluded_sensitive += 1
                continue
            existing.append(enrich)
            seen.add(digest)
            added += 1

        if max_records > 0 and len(existing) > max_records:
            existing = existing[-int(max_records):]

        fd, temp_name = tempfile.mkstemp(
            prefix=".evidence-", suffix=".jsonl", dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                for record in existing:
                    line = json.dumps(record, sort_keys=True,
                                      separators=(",", ":"), default=str)
                    handle.write(line.encode("utf-8") + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

        return {
            "ok": True,
            "state": "written",
            "path": str(path),
            "added": added,
            "excluded_sensitive": excluded_sensitive,
            "total_records": len(existing),
            "max_records": max_records,
            "generated_at": _utc_now(),
        }
    finally:
        lock.release()
