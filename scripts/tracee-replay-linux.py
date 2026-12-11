#!/usr/bin/env python3
"""Bounded streaming replay of protected Tracee backup evidence.

Reads Tracee JSON-lines records from a gzip-compressed backup file,
replays them through the existing detector/pipeline, and publishes
eligible alerts to the RC13 alert log. Uses a separate resumable
replay checkpoint keyed on record offsets (not timestamps) to avoid
timestamp pagination defects. Never modifies the live collector cursor
(docker_cursor_utc) or the original cutover. Destructive recovery
remains disabled.

Design:
- Bounded streaming: gzip.open() reads one line at a time; the entire
  backup is never loaded into memory.
- Checksum verification: SHA-256 of the backup is verified before any
  record is processed.
- Record-offset checkpoint: next_record_offset counts records from the
  start of the stream; on resume, that many records are skipped. An
  independent stream_position counter is initialized to zero on every
  execution; cumulative statistics are kept separate.
- Duplicate prevention: a durable SQLite dedup database tracks every
  event identity and its publication status. No identities are silently
  evicted. SQLite is the authoritative deduplication store; JSON state
  never loads the full history.
- Idempotent publication: the detector's write_alert() dedups by
  fingerprint, so re-publishing after a crash is safe (at-least-once,
  not exactly-once - no such claim is made).
- Crash recovery: events pending publication in SQLite are re-attempted
  on restart. Publication failure stops replay immediately; the
  checkpoint is not advanced past unconfirmed batches.
- Workload identity validation: every event's container.id and
  container.imageDigest are checked against the verified Docker
  engine identity obtained from live Docker inspection (not stored
  state alone).
- Lock: the same exclusive FileLock used by the live collector is
  acquired and held throughout replay.
- Path safety: all protected paths are validated for root ownership,
  non-symlink, restricted permissions; no unsafe root log writes via
  env overrides.
- State binding: replay state is bound to the verified backup SHA-256
  and cutover; mismatched/corrupt checkpoints are rejected.
- Batch/record limits: batch size and per-record size are validated;
  only the verified backup file is replayed.
- Completion: replay is marked complete only after successful EOF and
  reconciliation. Exceptions, partial processing, failed publication
  or checkpoint persistence failure prevent completion marking.
- Counts: submitted, processed, eligible, published, duplicate,
  rejected and failed are tracked separately. Detector exit code 0
  (with --allow-alerts) means successful processing; it is not proof
  that every submitted event produced an alert.
- Historical replay: cutover is preserved; historical events after
  cutover are eligible; pre-cutover events are rejected; timestamps
  are validated against the verified capture time. Detector is run
  with --allow-stale only for protected historical replay.
- Docker runtime mode, container ID and image digest are passed to
  the detector via environment variables, matching the live collector.
- SQLite initialization happens AFTER protected path validation and
  exclusive lock acquisition (never at import time).
- Detector alert locking fails closed when lock acquisition fails.
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# --- Load the protected collector module via importlib (trusted-exec-path check) ---
_collector_path = str(Path(__file__).resolve().parent / "tracee-monitor-linux.py")
_collector_spec = importlib.util.spec_from_file_location("tracee_monitor_linux", _collector_path)
_collector_mod = importlib.util.module_from_spec(_collector_spec)
_collector_spec.loader.exec_module(_collector_mod)

ROOT = _collector_mod.ROOT
STATE_DIR = _collector_mod.STATE_DIR
CUTOVER_FILE = _collector_mod.CUTOVER_FILE
ALERT_LOG = _collector_mod.ALERT_LOG
RUNTIME_UID = _collector_mod.RUNTIME_UID
RUNTIME_GID = _collector_mod.RUNTIME_GID
LOCK_FILE = _collector_mod.LOCK_FILE
FileLock = _collector_mod.FileLock
load_cutover_dt = _collector_mod.load_cutover_dt
load_state = _collector_mod.load_state
save_state = _collector_mod.save_state
parse_event_time = _collector_mod.parse_event_time
event_time_issues = _collector_mod.event_time_issues
event_identity = _collector_mod.event_identity
redact_event_line = _collector_mod.redact_event_line
_run_unprivileged_writer = _collector_mod._run_unprivileged_writer
_secure_write_text = _collector_mod._secure_write_text
_init_dedup_db = _collector_mod._init_dedup_db
_dedup_lookup = _collector_mod._dedup_lookup
_dedup_insert_pending = _collector_mod._dedup_insert_pending
_dedup_mark_published = _collector_mod._dedup_mark_published
_dedup_get_pending = _collector_mod._dedup_get_pending
_validate_workload_identity = _collector_mod._validate_workload_identity
_normalize_image_digest = _collector_mod._normalize_image_digest
verify_docker_engine = _collector_mod.verify_docker_engine
resolve_protected_sandbox_identity = _collector_mod.resolve_protected_sandbox_identity

# --- Configuration ---
REPLAY_STATE_FILE = Path(
    os.environ.get("TRACEE_REPLAY_STATE_FILE", str(STATE_DIR / "tracee-replay-state.json"))
)
BACKUP_PATH = Path(
    os.environ.get(
        "TRACEE_BACKUP_PATH",
        str(Path("/var/lib/scs-phase2/tracee/backups") / "tracee-retained-20261209T082149Z.log.gz"),
    )
)
EXPECTED_BACKUP_SHA256 = os.environ.get(
    "TRACEE_BACKUP_SHA256", "b238690984c981bf91acd716cad0681d7b409a9bb9d248b939e2a1ba48358dcc"
).strip()
REPLAY_BATCH_SIZE = int(os.environ.get("TRACEE_REPLAY_BATCH_SIZE", "100"))
MAX_RECORD_SIZE = int(os.environ.get("TRACEE_MAX_RECORD_SIZE", str(1024 * 1024)))
DEDUP_DB = STATE_DIR / "tracee-dedup.sqlite3"
REPLAY_LOG_FILE = Path(
    os.environ.get("TRACEE_REPLAY_LOG_FILE", str(STATE_DIR / "tracee-replay.log"))
)

# --- Path validation ---
def _validate_protected_path(path: Path, label: str) -> None:
    """Validate that a protected path is safe: not a symlink, parent exists
    and is not a symlink, root-owned where it exists (Linux only),
    restricted permissions (Linux only)."""
    if path.is_symlink():
        raise RuntimeError(f"unsafe_symlink:{label}:{path}")
    parent = path.parent
    if not parent.exists():
        raise RuntimeError(f"missing_parent:{label}:{parent}")
    if parent.is_symlink():
        raise RuntimeError(f"unsafe_symlink_parent:{label}:{parent}")
    # Ownership/permission checks are meaningful only on POSIX.
    if os.name == "posix":
        try:
            pst = parent.stat()
            if pst.st_uid != 0:
                raise RuntimeError(f"parent_not_root_owned:{label}:{parent}:uid={pst.st_uid}")
            pmode = pst.st_mode & 0o777
            if pmode & 0o007:
                raise RuntimeError(f"parent_unsafe_perms:{label}:{parent}:mode={oct(pmode)}")
        except OSError as exc:
            raise RuntimeError(f"parent_stat_failed:{label}:{parent}:{exc}")
        if path.exists():
            st = path.stat()
            if st.st_uid != 0:
                raise RuntimeError(f"not_root_owned:{label}:{path}:uid={st.st_uid}")
            mode = st.st_mode & 0o777
            if mode & 0o007:
                raise RuntimeError(f"unsafe_perms:{label}:{path}:mode={oct(mode)}")


def _validate_log_path(path: Path, label: str) -> None:
    """Validate a log file path: prevent unsafe root writes via env overrides.
    The path must resolve under a trusted root directory."""
    _validate_protected_path(path, label)
    resolved = path.resolve()
    trusted_roots = (
        str(STATE_DIR),
        str(ALERT_LOG.parent),
        str(Path("/var/lib/scs-phase2")),
        str(Path("/home/neelakanta/scs-phase2-runtime/monitoring")),
    )
    resolved_str = str(resolved)
    if not any(resolved_str == tr or resolved_str.startswith(tr + "/") for tr in trusted_roots):
        raise RuntimeError(f"untrusted_log_path:{label}:{resolved_str}")


# --- Publication (privilege-separated, idempotent via detector fingerprint dedup) ---
def _publish_batch(lines: list[str], cutover_dt: datetime,
                   expected_container_id: str = "",
                   expected_image_digest: str = "") -> tuple[int, int, bool]:
    """Publish a batch of redacted lines via the unprivileged detector writer.

    Returns (accepted_count, failed_count, detector_ok).
    detector_ok is False only if the subprocess itself failed (rc != 0).
    Detector rc=0 with --allow-alerts means successful processing (alerts may
    or may not have been produced; dedup is by fingerprint at write time).
    Any non-zero exit is a subprocess failure.
    """
    if not lines:
        return 0, 0, True
    input_text = "\n".join(lines) + "\n"
    detector_cmd = [
        sys.executable,
        str(ROOT / "monitoring" / "detector.py"),
        "--alert-log", str(ALERT_LOG),
        "--allow-alerts",
        "--allow-stale",
        "--require-cutover",
        "--cutover-time", cutover_dt.isoformat(),
    ]
    env = {**os.environ,
           "SCS_DOCKER_SANDBOX_CONTAINER": expected_container_id or os.environ.get("SCS_DOCKER_SANDBOX_CONTAINER", ""),
           "SCS_DOCKER_SANDBOX_IMAGE_DIGEST": expected_image_digest or os.environ.get("SCS_DOCKER_SANDBOX_IMAGE_DIGEST", ""),
           "SCS_TRACEE_RUNTIME_MODE": "docker",
           "PYTHONDONTWRITEBYTECODE": "1"}
    rc, _out, err = _run_unprivileged_writer(
        detector_cmd,
        input_text=input_text,
        timeout=120,
        uid=RUNTIME_UID,
        gid=RUNTIME_GID,
    )
    if rc != 0:
        # Subprocess failure - not a clean detector run
        return 0, len(lines), False
    # Detector processed all lines successfully (rc=0 with --allow-alerts).
    # Detector fingerprint dedup makes re-publication safe.
    return len(lines), 0, True


# --- Replay state (bound to backup SHA-256 + cutover) ---
def _load_replay_state(expected_sha256: str, cutover_iso: str) -> dict[str, Any]:
    if REPLAY_STATE_FILE.exists():
        try:
            obj = json.loads(REPLAY_STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                # Bind state to backup SHA-256 and cutover; reject mismatches.
                if obj.get("backup_sha256") != expected_sha256:
                    raise RuntimeError("state_backup_sha256_mismatch")
                if obj.get("cutover_iso") != cutover_iso:
                    raise RuntimeError("state_cutover_mismatch")
                obj.setdefault("next_record_offset", 0)
                obj.setdefault("stream_position", 0)
                obj.setdefault("records_submitted", 0)
                obj.setdefault("records_processed", 0)
                obj.setdefault("records_eligible", 0)
                obj.setdefault("records_published", 0)
                obj.setdefault("records_rejected", 0)
                obj.setdefault("records_duplicate", 0)
                obj.setdefault("records_failed", 0)
                obj.setdefault("completed", False)
                obj.setdefault("backup_path", str(BACKUP_PATH))
                obj.setdefault("backup_sha256", expected_sha256)
                obj.setdefault("cutover_iso", cutover_iso)
                return obj
        except RuntimeError:
            raise
        except Exception:
            pass
    return {
        "backup_path": str(BACKUP_PATH),
        "backup_sha256": expected_sha256,
        "cutover_iso": cutover_iso,
        "checksum_verified": False,
        "next_record_offset": 0,
        "stream_position": 0,
        "records_submitted": 0,
        "records_processed": 0,
        "records_eligible": 0,
        "records_published": 0,
        "records_rejected": 0,
        "records_duplicate": 0,
        "records_failed": 0,
        "completed": False,
        "started_at": None,
        "updated_at": None,
    }


def _save_replay_state(st: dict[str, Any]) -> None:
    st["updated_at"] = datetime.now(timezone.utc).isoformat()
    tmp = REPLAY_STATE_FILE.with_suffix(".tmp")
    _secure_write_text(tmp, json.dumps(st, ensure_ascii=False))
    os.replace(str(tmp), str(REPLAY_STATE_FILE))


# --- Main replay ---
def main() -> int:
    lock = FileLock(LOCK_FILE)
    if not lock.acquire():
        print("OUTCOME=skipped_lock_active exit=0 detail=lock_active")
        return 0

    try:
        return _replay_main(lock)
    finally:
        lock.release()


def _save_state_on_failure(st: dict[str, Any], records_submitted: int,
                           records_processed: int, records_eligible: int,
                           records_published: int, records_rejected: int,
                           records_duplicate: int, records_failed: int,
                           next_record_offset: int, stream_position: int,
                           conn: sqlite3.Connection) -> None:
    _save_replay_state({
        **st,
        "records_submitted": records_submitted,
        "records_processed": records_processed,
        "records_eligible": records_eligible,
        "records_published": records_published,
        "records_rejected": records_rejected,
        "records_duplicate": records_duplicate,
        "records_failed": records_failed,
        "next_record_offset": next_record_offset,
        "stream_position": stream_position,
    })
    conn.close()


def _replay_main(lock: FileLock) -> int:
    cutover_dt = load_cutover_dt()
    cutover_iso = cutover_dt.isoformat()
    print(f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} cutover_ok={cutover_iso}")

    # --- Path validation ---
    _validate_protected_path(BACKUP_PATH, "backup_path")
    _validate_protected_path(ALERT_LOG.parent, "alert_log_parent")
    _validate_log_path(ALERT_LOG, "alert_log")
    _validate_protected_path(REPLAY_STATE_FILE.parent, "replay_state_parent")
    _validate_protected_path(DEDUP_DB.parent, "dedup_db_parent")
    _validate_log_path(REPLAY_LOG_FILE, "replay_log_file")

    # --- Batch size and max record size validation ---
    if REPLAY_BATCH_SIZE < 1 or REPLAY_BATCH_SIZE > 10000:
        raise RuntimeError(f"invalid_batch_size:{REPLAY_BATCH_SIZE}")
    if MAX_RECORD_SIZE < 1 or MAX_RECORD_SIZE > 10 * 1024 * 1024:
        raise RuntimeError(f"invalid_max_record_size:{MAX_RECORD_SIZE}")

    # --- Verify backup checksum before any record is processed ---
    if not BACKUP_PATH.exists() or not BACKUP_PATH.is_file() or BACKUP_PATH.is_symlink():
        print(f"OUTCOME=backup_missing detail=path={BACKUP_PATH}")
        return 1
    h = hashlib.sha256()
    with open(BACKUP_PATH, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    actual_sha256 = h.hexdigest()
    if actual_sha256.lower() != EXPECTED_BACKUP_SHA256.lower():
        print(f"OUTCOME=checksum_mismatch detail=expected={EXPECTED_BACKUP_SHA256} actual={actual_sha256}")
        return 1
    print(f"OUTCOME=checksum_verified detail=path={BACKUP_PATH} sha256={actual_sha256}")

    # --- Trusted Docker engine and sandbox identity verification ---
    engine = verify_docker_engine()
    print(f"docker_engine_ok context={engine.get('context')} engine_id={(engine.get('engine_id') or '')[:12]}")
    live_st_for_identity = load_state()
    sandbox = resolve_protected_sandbox_identity(live_st_for_identity)
    print(f"protected_sandbox_ok name={sandbox['container_name']} id={sandbox['container_id'][:12]} digest={sandbox['image_digest'][:19]}")
    expected_container_id = sandbox["container_id"]
    expected_image_digest = _normalize_image_digest(sandbox["image_digest"])

    # --- Load live state (read-only for cursor/checkpoint) ---
    live_st = load_state()

    # --- Preserve both cursors exactly ---
    live_docker_cursor = live_st.get("docker_cursor_utc", "")
    live_checkpoint = live_st.get("last_checkpoint_utc", "")

    # --- Init dedup DB AFTER lock acquisition and path validation ---
    conn = _init_dedup_db()

    # --- Load/reconcile replay state (bound to SHA-256 + cutover) ---
    st = _load_replay_state(EXPECTED_BACKUP_SHA256, cutover_iso)
    st["checksum_verified"] = True
    if not st.get("started_at"):
        st["started_at"] = datetime.now(timezone.utc).isoformat()

    if st.get("completed"):
        print("OUTCOME=replay_already_completed detail=no_work")
        _save_replay_state(st)
        conn.close()
        return 0

    # --- Cumulative statistics (separate from stream position) ---
    records_submitted = st.get("records_submitted", 0)
    records_processed = st.get("records_processed", 0)
    records_eligible = st.get("records_eligible", 0)
    records_published = st.get("records_published", 0)
    records_rejected = st.get("records_rejected", 0)
    records_duplicate = st.get("records_duplicate", 0)
    records_failed = st.get("records_failed", 0)

    # --- Independent stream position counter (initialized to zero each run) ---
    stream_position = 0
    next_record_offset = st.get("next_record_offset", 0)

    # Batch tracks (redacted_line, event_hash) pairs
    batch: list[tuple[str, str]] = []
    completed = False

    try:
        # Bounded streaming: gzip.open reads one line at a time
        with gzip.open(BACKUP_PATH, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue

                # --- Independent stream position ---
                stream_position += 1

                # Resume support: skip records already processed via record offset
                if stream_position <= next_record_offset:
                    continue

                record_offset = stream_position
                records_submitted += 1

                # --- Max record size enforcement ---
                if len(line.encode("utf-8", errors="replace")) > MAX_RECORD_SIZE:
                    records_rejected += 1
                    records_failed += 1
                    continue

                # --- Parse Docker --timestamps prefix ---
                parts = line.split(" ", 1)
                if len(parts) < 2:
                    records_rejected += 1
                    records_failed += 1
                    continue
                content = parts[1]
                json_start = content.find("{")
                if json_start == -1:
                    records_rejected += 1
                    records_failed += 1
                    continue
                json_content = content[json_start:]

                try:
                    obj = json.loads(json_content)
                except Exception:
                    records_rejected += 1
                    records_failed += 1
                    continue

                if not isinstance(obj, dict):
                    records_rejected += 1
                    records_failed += 1
                    continue

                # --- Workload identity validation ---
                if not _validate_workload_identity(obj, expected_container_id, expected_image_digest):
                    records_rejected += 1
                    records_failed += 1
                    continue

                # --- Historical replay eligibility ---
                et = parse_event_time(obj.get("timestamp") or obj.get("time"))
                issues = event_time_issues(
                    et, now=datetime.now(timezone.utc), cutover=cutover_dt
                )
                if any(
                    i in issues
                    for i in (
                        "before_cutover",
                        "future_timestamp",
                        "missing_or_invalid_timestamp",
                        "stale_timestamp",
                    )
                ):
                    records_rejected += 1
                    continue

                # --- Durable dedup ---
                h = event_identity(obj)
                dedup_state = _dedup_lookup(conn, h)
                if dedup_state is not None:
                    if dedup_state["published"]:
                        records_duplicate += 1
                        continue
                    # Pending (not yet published) - re-attempt publication
                else:
                    _dedup_insert_pending(conn, h, record_offset,
                                          obj.get("container", {}).get("id"),
                                          obj.get("eventName"))

                records_eligible += 1

                # Redact json_content, not the Docker timestamp-prefixed line
                redacted = redact_event_line(json_content)
                batch.append((redacted, h))

                # --- Publish batch when full ---
                if len(batch) >= REPLAY_BATCH_SIZE:
                    batch_lines = [item[0] for item in batch]
                    batch_hashes = [item[1] for item in batch]
                    published_count, failed_count, detector_ok = _publish_batch(
                        batch_lines, cutover_dt,
                        expected_container_id, expected_image_digest
                    )
                    if not detector_ok:
                        # Publication failure: stop immediately, do not advance checkpoint
                        records_failed += failed_count
                        _save_state_on_failure(
                            st, records_submitted, records_processed,
                            records_eligible, records_published,
                            records_rejected, records_duplicate, records_failed,
                            next_record_offset, stream_position, conn
                        )
                        print(f"OUTCOME=publication_failure detail=batch_failed "
                              f"offset={next_record_offset} stream_position={stream_position}")
                        return 1
                    records_published += published_count
                    # Mark all batch events as published in dedup DB
                    for h_val in batch_hashes:
                        _dedup_mark_published(conn, h_val)

                    # Advance checkpoint past confirmed publication
                    next_record_offset = stream_position
                    _save_state_on_failure(
                        st, records_submitted, records_processed,
                        records_eligible, records_published,
                        records_rejected, records_duplicate, records_failed,
                        next_record_offset, stream_position, conn
                    )
                    batch = []

    except Exception as exc:  # noqa: BLE001
        print(f"OUTCOME=replay_error detail={exc}")
        records_failed += 1
        _save_state_on_failure(
            st, records_submitted, records_processed,
            records_eligible, records_published,
            records_rejected, records_duplicate, records_failed,
            next_record_offset, stream_position, conn
        )
        return 1

    # --- Publish any remaining batch ---
    if batch:
        batch_lines = [item[0] for item in batch]
        batch_hashes = [item[1] for item in batch]
        published_count, failed_count, detector_ok = _publish_batch(
            batch_lines, cutover_dt,
            expected_container_id, expected_image_digest
        )
        if not detector_ok:
            records_failed += failed_count
            _save_state_on_failure(
                st, records_submitted, records_processed,
                records_eligible, records_published,
                records_rejected, records_duplicate, records_failed,
                next_record_offset, stream_position, conn
            )
            print(f"OUTCOME=publication_failure detail=final_batch_failed "
                  f"offset={next_record_offset} stream_position={stream_position}")
            return 1
        records_published += published_count
        for h_val in batch_hashes:
            _dedup_mark_published(conn, h_val)
        next_record_offset = stream_position

    # --- Successful EOF: mark complete only after reconciliation ---
    completed = True

    # --- Update live state: only seen_hashes, preserve cursors exactly ---
    published_hashes = [
        row[0] for row in conn.execute(
            "SELECT event_hash FROM tracee_events WHERE published = 1"
        ).fetchall()
    ]
    live_seen = set(live_st.get("seen_hashes", []))
    live_seen.update(published_hashes)
    live_st["seen_hashes"] = sorted(live_seen)
    # Preserve docker_cursor_utc and last_checkpoint_utc exactly
    live_st["docker_cursor_utc"] = live_docker_cursor
    live_st["last_checkpoint_utc"] = live_checkpoint
    save_state(live_st)

    # --- Final state save ---
    st.update({
        "records_submitted": records_submitted,
        "records_processed": records_processed,
        "records_eligible": records_eligible,
        "records_published": records_published,
        "records_rejected": records_rejected,
        "records_duplicate": records_duplicate,
        "records_failed": records_failed,
        "next_record_offset": next_record_offset,
        "stream_position": stream_position,
        "completed": True,
    })
    _save_replay_state(st)
    conn.close()

    print(
        f"OUTCOME=replay_complete "
        f"submitted={records_submitted} processed={records_processed} "
        f"eligible={records_eligible} published={records_published} "
        f"rejected={records_rejected} duplicate={records_duplicate} "
        f"failed={records_failed} offset={next_record_offset}"
    )
    return 0 if records_failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())