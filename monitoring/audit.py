"""Tamper-evident hash-chained audit log (spec 4C).

Every record appended to a chained JSONL log carries:

- ``prev_hash``: the ``record_hash`` of the previous line (or "GENESIS")
- ``record_hash``: SHA-256 over the canonical JSON of the record
  (without its hash fields) plus ``prev_hash``

Editing, deleting or reordering any earlier line breaks every later
hash, which ``verify_chain`` detects and localises. This is tamper
EVIDENCE, not tamper proofing: anyone with write access to the file can
rewrite the whole chain, so the log must also be treated as
append-only operationally.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

GENESIS = "GENESIS"
_HASH_FIELDS = ("prev_hash", "record_hash")


def canonical(record: dict[str, Any]) -> str:
    """Canonical JSON of a record without its hash fields."""
    stripped = {k: v for k, v in record.items() if k not in _HASH_FIELDS}
    return json.dumps(stripped, sort_keys=True, separators=(",", ":"))


def chain_record(record: dict[str, Any], prev_hash: str = GENESIS) -> dict[str, Any]:
    """Return a copy of *record* with chain fields attached."""
    chained = dict(record)
    chained["prev_hash"] = prev_hash
    digest = hashlib.sha256(
        (canonical(record) + "|" + prev_hash).encode("utf-8"))
    chained["record_hash"] = digest.hexdigest()
    return chained


def read_chain(path: Path) -> list[dict[str, Any]]:
    """Read all chained records (skips blank/non-JSON lines)."""
    records: list[dict[str, Any]] = []
    path = Path(path)
    if not path.exists():
        return records
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict):
                records.append(rec)
    return records


def last_hash(path: Path) -> str:
    """record_hash of the most recent chained line, or GENESIS."""
    records = read_chain(path)
    if not records:
        return GENESIS
    return records[-1].get("record_hash", GENESIS)


def append_chained(record: dict[str, Any], path: Path) -> dict[str, Any]:
    """Append *record* to the chained log at *path*; returns the chained copy."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    chained = chain_record(record, last_hash(path))
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(chained, separators=(",", ":")) + "\n")
    return chained


def verify_chain(path: Path) -> dict[str, Any]:
    """Verify chain integrity.

    Returns {"ok": bool, "records": int, "first_bad": index|None,
             "detail": str}. Unchained legacy records (no hash fields)
    are reported separately and do not break the chain.
    """
    records = read_chain(path)
    prev = GENESIS
    legacy = 0
    for i, rec in enumerate(records):
        if "record_hash" not in rec or "prev_hash" not in rec:
            legacy += 1
            continue
        if rec["prev_hash"] != prev:
            return {"ok": False, "records": len(records), "first_bad": i,
                    "detail": f"record {i}: prev_hash does not match the "
                              f"previous record_hash (reorder/delete/edit)"}
        expected = hashlib.sha256(
            (canonical(rec) + "|" + prev).encode("utf-8")).hexdigest()
        if expected != rec["record_hash"]:
            return {"ok": False, "records": len(records), "first_bad": i,
                    "detail": f"record {i}: record_hash mismatch "
                              f"(content edited)"}
        prev = rec["record_hash"]
    return {"ok": True, "records": len(records), "first_bad": None,
            "legacy_records": legacy,
            "detail": f"{len(records) - legacy} chained records verified"
                      + (f" ({legacy} legacy unchained)" if legacy else "")}
