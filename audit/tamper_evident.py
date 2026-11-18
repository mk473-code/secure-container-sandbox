"""Tamper-evident hash-chained audit logging (Layer 6).

Each audit record is chained to the previous record via SHA-256 hashing.
Provides verification to detect modified or missing historical records.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_AUDIT_LOG = Path("monitoring/audit/audit-log.jsonl")
GENESIS_HASH = "genesis"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _compute_hash(record, previous_hash):
    content = {
        "event_id": record.get("event_id", ""),
        "timestamp": record.get("timestamp", ""),
        "event_type": record.get("event_type", ""),
        "actor": record.get("actor", ""),
        "affected_workload": record.get("affected_workload", ""),
        "action": record.get("action", ""),
        "result": record.get("result", ""),
        "previous_hash": previous_hash,
    }
    payload = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _load_records(path):
    records = []
    if not path.exists():
        return records
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict):
                    records.append(rec)
    except OSError:
        pass
    return records


def _get_last_hash(path):
    records = _load_records(path)
    if not records:
        return GENESIS_HASH
    return records[-1].get("current_hash", GENESIS_HASH)


def append_audit_record(event_type, actor, affected_workload, action, result,
                        log_path=DEFAULT_AUDIT_LOG):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    previous_hash = _get_last_hash(log_path)

    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": _utc_now(),
        "event_type": event_type,
        "actor": actor,
        "affected_workload": affected_workload,
        "action": action,
        "result": result,
        "previous_hash": previous_hash,
    }
    record["current_hash"] = _compute_hash(record, previous_hash)

    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")

    return record


def verify_audit_chain(log_path=DEFAULT_AUDIT_LOG):
    records = _load_records(log_path)
    if not records:
        return {
            "valid": True,
            "record_count": 0,
            "first_error": None,
            "error_at_record": None,
        }

    expected_previous = GENESIS_HASH
    for idx, rec in enumerate(records):
        if rec.get("previous_hash") != expected_previous:
            return {
                "valid": False,
                "record_count": len(records),
                "first_error": (
                    f"Record {idx}: previous_hash mismatch. "
                    f"Expected {expected_previous[:16]}..., "
                    f"got {rec.get('previous_hash', 'MISSING')[:16] if rec.get('previous_hash') else 'MISSING'}..."
                ),
                "error_at_record": idx,
            }

        expected_hash = _compute_hash(rec, rec.get("previous_hash", ""))
        if rec.get("current_hash") != expected_hash:
            return {
                "valid": False,
                "record_count": len(records),
                "first_error": (
                    f"Record {idx}: current_hash mismatch. "
                    f"Record may have been tampered with."
                ),
                "error_at_record": idx,
            }

        expected_previous = rec.get("current_hash", "")

    return {
        "valid": True,
        "record_count": len(records),
        "first_error": None,
        "error_at_record": None,
    }


def get_audit_summary(log_path=DEFAULT_AUDIT_LOG):
    records = _load_records(log_path)
    verification = verify_audit_chain(log_path)

    event_types = {}
    actors = {}
    results = {}
    for rec in records:
        et = rec.get("event_type", "unknown")
        event_types[et] = event_types.get(et, 0) + 1
        actor = rec.get("actor", "unknown")
        actors[actor] = actors.get(actor, 0) + 1
        result = rec.get("result", "unknown")
        results[result] = results.get(result, 0) + 1

    return {
        "record_count": len(records),
        "chain_valid": verification["valid"],
        "event_types": event_types,
        "actors": actors,
        "results": results,
        "first_record": records[0] if records else None,
        "last_record": records[-1] if records else None,
    }


def main():
    rec = append_audit_record(
        event_type="test",
        actor="system",
        affected_workload="secure-container-sandbox",
        action="verify",
        result="ok",
    )
    print(f"Appended audit record: {rec['event_id'][:8]}...")
    verification = verify_audit_chain()
    print(f"Chain valid: {verification['valid']}, records: {verification['record_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())