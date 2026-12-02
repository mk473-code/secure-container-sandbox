"""Synchronization engine: local evidence -> private Cloudflare R2 bucket.

Guarantees
----------
* Local files are opened read-only; nothing is deleted or moved.
* Object keys are content-addressed (``<prefix>/<category>/<sha256>.ext``)
  so re-running a sync is idempotent and duplicate-safe.
* Files are snapshotted in a stable-read loop and (for JSONL) trimmed to a
  complete record boundary before hashing.
* Transient failures are retried with capped exponential backoff; every
  attempt is persisted in SQLite so a later run can resume.
* One worker at a time per host (advisory file lock).
"""

from __future__ import annotations

import random
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from .client import R2Error, build_client
from .config import PROJECT_ROOT, load_config
from .evidence import discover
from .integrity import (FileTooLarge, UnstableFile, read_stable_snapshot,
                        sha256_bytes)
from .ledger import Ledger
from .locking import FileLock

MODES = ("full", "retry", "verify")
_ALLOWED_SUFFIXES = {".jsonl", ".json", ".md", ".log", ".ndjson", ".txt"}
STOP_EVENT = threading.Event()


def request_stop():
    STOP_EVENT.set()


def clear_stop():
    STOP_EVENT.clear()


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _object_key(config, category, sha256, suffix):
    suffix = suffix.lower()
    if suffix not in _ALLOWED_SUFFIXES:
        suffix = ".bin"
    return "{}/{}/{}{}".format(config.prefix, category, sha256, suffix)


def _remote_sha(stat):
    metadata = getattr(stat, "metadata", None) or {}
    for name in ("x-amz-meta-sha256", "X-Amz-Meta-Sha256", "sha256"):
        value = metadata.get(name)
        if value:
            return str(value).strip().lower()
    return ""


def _retry_delay(attempt, base=1.0, cap=8.0):
    """Capped exponential backoff with jitter (attempt starting at 0)."""
    return min(cap, base * (2 ** attempt)) + random.uniform(0, 0.25)


def with_backoff(operation, attempts=3, sleep=time.sleep, base=1.0,
                 cap=8.0, stop_event=None):
    """Run ``operation`` with capped exponential backoff on R2Error."""
    last_error = None
    for attempt in range(max(1, attempts)):
        if stop_event is not None and stop_event.is_set():
            raise R2Error("stopped", "synchronization stop requested")
        try:
            return operation()
        except R2Error as error:
            last_error = error
            if not error.retryable or attempt >= attempts - 1:
                raise
            sleep(_retry_delay(attempt, base=base, cap=cap))
    raise last_error or R2Error("retry_exhausted")


def _safe_redacted(config):
    return config.redacted()


def _empty_result(mode, dry_run, state, config):
    return {
        "ok": state in ("healthy", "idle"),
        "state": state,
        "mode": mode,
        "dry_run": dry_run,
        "started_at": _utc_now(),
        "finished_at": "",
        "duration_ms": 0,
        "uploaded": 0,
        "skipped": 0,
        "failed": 0,
        "deferred": 0,
        "verified": 0,
        "bytes_uploaded": 0,
        "would_upload": 0,
        "would_upload_bytes": 0,
        "candidates": 0,
        "excluded": {},
        "connection": {},
        "errors": [],
        "config": _safe_redacted(config) if config else {},
    }


def run_sync(config=None, mode="full", dry_run=False, client=None,
             ledger=None, root=PROJECT_ROOT, sleep=time.sleep,
             stop_event=None):
    """Run one synchronization cycle and return a JSON-safe summary.

    ``client``, ``ledger``, ``root`` and ``sleep`` are injectable so the
    engine can be tested without a network or the real project tree.
    """
    if mode not in MODES:
        raise ValueError("invalid sync mode")
    config = config or load_config()
    stop_event = stop_event or STOP_EVENT
    result = _empty_result(mode, dry_run, "disabled", config)
    started = time.time()

    state_dir = Path(config.state_dir)
    ledger = ledger or Ledger(state_dir / "r2-ledger.sqlite3")
    result["state"] = "unconfigured" if config.enabled else "disabled"

    if not config.enabled:
        result["ok"] = True
        result["finished_at"] = _utc_now()
        result["duration_ms"] = round((time.time() - started) * 1000, 1)
        ledger.set_state("last_state", "disabled")
        return result

    result["state"] = "unconfigured"
    if not config.configured:
        result["errors"] = list(config.problems)
        result["finished_at"] = _utc_now()
        result["duration_ms"] = round((time.time() - started) * 1000, 1)
        ledger.set_state("last_state", "unconfigured")
        return result

    if client is None:
        try:
            client = build_client(config)
        except R2Error as error:
            result["ok"] = False
            result["state"] = "offline"
            result["errors"] = [error.code]
            result["finished_at"] = _utc_now()
            result["duration_ms"] = round((time.time() - started) * 1000, 1)
            ledger.set_state("last_state", "offline")
            ledger.set_state("last_error", error.code)
            return result

    lock = FileLock(state_dir / "r2-sync.lock")
    if not lock.acquire():
        result.update({"ok": False, "state": "busy",
                       "errors": ["sync_in_progress"]})
        result["finished_at"] = _utc_now()
        result["duration_ms"] = round((time.time() - started) * 1000, 1)
        return result

    run_id = uuid.uuid4().hex
    try:
        ledger.start_run(run_id, mode)
        connection = client.probe()
        result["connection"] = connection
        now = _utc_now()
        ledger.set_state("probe_ok", bool(connection.get("ok")))
        ledger.set_state("probe_at", now)
        ledger.set_state("probe_latency_ms",
                         connection.get("latency_ms", 0))
        ledger.set_state("probe_error", connection.get("error", ""))
        if not connection.get("ok"):
            result["ok"] = False
            result["state"] = "offline"
            result["errors"] = [connection.get("error", "offline")]
            ledger.set_state("last_state", "offline")
            ledger.set_state("last_error",
                             connection.get("error", "offline"))
            stats = ledger.stats(config.bucket)
            result["pending_total"] = stats["pending_objects"]
            result["failed_total"] = stats["failed_objects"]
            result["verified_objects"] = stats["verified_objects"]
            result["total_objects"] = stats["total_objects"]
            result["uploaded_bytes"] = stats["uploaded_bytes"]
            ledger.finish_run(
                run_id, "offline", uploaded=0, skipped=0, failed=0,
                bytes_uploaded=0,
                detail={"errors": result["errors"][:10]})
            return result

        discovery = discover(config, root=root)
        result["candidates"] = len(discovery.candidates)
        result["excluded"] = discovery.summary()

        if mode == "verify":
            _verify_existing(config, ledger, client, result, sleep,
                             stop_event)
        else:
            _sync_candidates(config, ledger, client, discovery,
                             result, dry_run, mode, sleep, stop_event,
                             root=root)

        stats = ledger.stats(config.bucket)
        result["pending_total"] = stats["pending_objects"]
        result["failed_total"] = stats["failed_objects"]
        result["verified_objects"] = stats["verified_objects"]
        result["total_objects"] = stats["total_objects"]
        result["uploaded_bytes"] = stats["uploaded_bytes"]

        if result["failed"] or stats["failed_objects"]:
            state = "degraded"
        elif not result["uploaded"] and not result["skipped"]:
            state = "healthy"
        else:
            state = "healthy"
        if stop_event.is_set():
            state = "stopped"
        result["state"] = state
        result["ok"] = state in ("healthy", "stopped")

        ledger.set_state("last_state", state)
        ledger.set_state("last_attempt", _utc_now())
        if state in ("healthy", "stopped") and not result["failed"]:
            ledger.set_state("last_success", _utc_now())
        if result["errors"]:
            ledger.set_state("last_error", result["errors"][-1])
        else:
            ledger.set_state("last_error", "")
        ledger.set_state("last_uploaded", result["uploaded"])
        ledger.set_state("last_skipped", result["skipped"])
        ledger.set_state("last_failed", result["failed"])
        ledger.set_state("last_bytes", result["bytes_uploaded"])
        ledger.finish_run(run_id, state, uploaded=result["uploaded"],
                          skipped=result["skipped"], failed=result["failed"],
                          bytes_uploaded=result["bytes_uploaded"],
                          detail={"errors": result["errors"][:10],
                                  "excluded": result["excluded"]})
        return result
    except Exception as exc:  # noqa: BLE001 - never leak a traceback to API
        error = exc if isinstance(exc, R2Error) else R2Error(
            "sync_error", "synchronization failed unexpectedly")
        result.update({"ok": False, "state": "error",
                       "errors": result["errors"] + [error.code]})
        ledger.set_state("last_state", "error")
        ledger.set_state("last_error", error.code)
        try:
            ledger.finish_run(run_id, "error", detail={"error": error.code})
        except Exception:  # noqa: BLE001
            pass
        return result
    finally:
        result["finished_at"] = _utc_now()
        result["duration_ms"] = round((time.time() - started) * 1000, 1)
        lock.release()


def _sync_candidates(config, ledger, client, discovery, result, dry_run,
                     mode, sleep, stop_event, root=PROJECT_ROOT):
    if mode == "retry":
        rows = ledger.pending_objects(limit=config.batch_limit)
        rows += ledger.failed_objects(limit=config.batch_limit)
        _sync_ledger_rows(config, ledger, client, rows, result, dry_run,
                          sleep, stop_event, reset_failed=True, root=root)
        return

    processed = 0
    for candidate in discovery.candidates:
        if stop_event.is_set():
            break
        if processed >= config.batch_limit:
            break
        processed += 1
        try:
            snapshot = read_stable_snapshot(
                candidate.path, Path(config.state_dir) / "tmp",
                config.max_file_bytes)
        except FileTooLarge:
            result["excluded"]["too_large"] = (
                result["excluded"].get("too_large", 0) + 1)
            continue
        except UnstableFile:
            result["deferred"] += 1
            continue
        except OSError:
            result["deferred"] += 1
            continue

        try:
            key = _object_key(config, candidate.category, snapshot.sha256,
                              candidate.path.suffix)
            row = ledger.get(config.bucket, key)
            if row and row["status"] == "uploaded" and row["verified_at"]:
                result["skipped"] += 1
                continue
            if row and row["status"] == "failed" and mode == "full":
                # A persistently failed object is retried only by the
                # explicit `retry` mode so a broken file cannot starve the
                # queue. New content produces a new key and uploads.
                result["skipped"] += 1
                continue

            ledger.begin_attempt(
                config.bucket, key, snapshot.sha256, snapshot.size,
                candidate.category, candidate.label, candidate.relpath,
                candidate.content_type)

            try:
                already_remote = _remote_matches(
                    client, config, key, snapshot.sha256, snapshot.size)
            except R2Error:
                # A transient stat failure is not proof of absence; let the
                # upload path retry with backoff and surface any real error.
                already_remote = False
            if already_remote:
                ledger.mark_uploaded(config.bucket, key, verified=True)
                result["skipped"] += 1
                result["verified"] += 1
                continue

            if dry_run:
                result["would_upload"] += 1
                result["would_upload_bytes"] += snapshot.size
                continue

            _upload_one(config, ledger, client, key, snapshot,
                        candidate, result, sleep, stop_event)
        finally:
            snapshot.cleanup()


def _sync_ledger_rows(config, ledger, client, rows, result, dry_run,
                      sleep, stop_event, reset_failed=False, root=PROJECT_ROOT):
    for row in rows:
        if stop_event.is_set():
            break
        local = Path(root) / row["local_relpath"] if row.get(
            "local_relpath") else None
        if local is None or not local.is_file():
            # The local file is gone. Never delete the ledger row or claim
            # success; keep the failure visible for the operator.
            if row["status"] != "failed":
                ledger.mark_failed(config.bucket, row["key"],
                                   "local_file_missing",
                                   config.max_attempts)
            result["failed"] += 1
            continue
        if reset_failed and row["status"] == "failed":
            ledger.mark_pending(config.bucket, row["key"])
        try:
            snapshot = read_stable_snapshot(
                local, Path(config.state_dir) / "tmp", config.max_file_bytes)
        except (FileTooLarge, UnstableFile, OSError) as exc:
            result["deferred"] += 1
            ledger.mark_failed(config.bucket, row["key"],
                               type(exc).__name__.lower(),
                               config.max_attempts)
            continue
        try:
            key = _object_key(config, row["category"], snapshot.sha256,
                              Path(row["local_relpath"]).suffix)
            if key != row["key"]:
                # Content changed since the original attempt; record the
                # new content-addressed key as a fresh upload instead of
                # overwriting history.
                ledger.begin_attempt(
                    config.bucket, key, snapshot.sha256, snapshot.size,
                    row["category"], row.get("label", ""),
                    row["local_relpath"],
                    row.get("content_type", "application/octet-stream"))
            try:
                already_remote = _remote_matches(
                    client, config, key, snapshot.sha256, snapshot.size)
            except R2Error:
                already_remote = False
            if already_remote:
                ledger.mark_uploaded(config.bucket, key, verified=True)
                result["skipped"] += 1
                result["verified"] += 1
                continue
            if dry_run:
                result["would_upload"] += 1
                result["would_upload_bytes"] += snapshot.size
                continue
            candidate = SimpleNamespace(
                category=row["category"],
                label=row.get("label", ""),
                relpath=row["local_relpath"],
                content_type=row.get("content_type",
                                     "application/octet-stream"),
            )
            _upload_one(config, ledger, client, key, snapshot, candidate,
                        result, sleep, stop_event)
        finally:
            snapshot.cleanup()


def _remote_matches(client, config, key, sha256, size):
    try:
        stat = client.stat(key)
    except R2Error as error:
        if error.code in ("NoSuchKey", "NoSuchObject", "NotFound"):
            return False
        # A transient stat failure must not be treated as "absent"; let the
        # upload path retry and surface the real error.
        raise
    remote_sha = _remote_sha(stat)
    remote_size = int(getattr(stat, "size", -1))
    return remote_sha == sha256 and remote_size == size


def _upload_one(config, ledger, client, key, snapshot, candidate, result,
                sleep, stop_event):
    def operation():
        client.put_file(
            key, snapshot.path, candidate.content_type, snapshot.sha256,
            metadata={"source": candidate.relpath,
                      "category": candidate.category})
        stat = client.stat(key)
        if int(getattr(stat, "size", -1)) != snapshot.size:
            raise R2Error("integrity_mismatch",
                          "uploaded object size does not match the snapshot")
        if _remote_sha(stat) != snapshot.sha256:
            raise R2Error("integrity_mismatch",
                          "uploaded object SHA-256 does not match")
        return stat

    try:
        stat = with_backoff(operation, attempts=config.max_attempts,
                            sleep=sleep, stop_event=stop_event)
    except R2Error as error:
        ledger.mark_failed(config.bucket, key, error.code,
                           config.max_attempts)
        result["failed"] += 1
        result["errors"].append(error.code)
        return
    ledger.mark_uploaded(config.bucket, key,
                         etag=getattr(stat, "etag", "") or "",
                         verified=True)
    result["uploaded"] += 1
    result["verified"] += 1
    result["bytes_uploaded"] += snapshot.size


def _verify_existing(config, ledger, client, result, sleep, stop_event):
    rows, _total = ledger.list_objects(limit=config.batch_limit)
    for row in rows:
        if stop_event.is_set():
            break
        if row["bucket"] != config.bucket:
            continue
        key = row["key"]
        try:
            stat = with_backoff(lambda: client.stat(key),
                                attempts=config.max_attempts, sleep=sleep,
                                stop_event=stop_event)
            if int(getattr(stat, "size", -1)) != row["size"]:
                raise R2Error("integrity_mismatch",
                              "remote size differs from the ledger")
            if _remote_sha(stat) != row["sha256"]:
                raise R2Error("integrity_mismatch",
                              "remote SHA-256 differs from the ledger")
            if config.full_verify:
                data = client.read_all(key, max_bytes=config.max_file_bytes)
                if sha256_bytes(data) != row["sha256"]:
                    raise R2Error("integrity_mismatch",
                                  "downloaded SHA-256 differs")
            ledger.mark_verified(config.bucket, key)
            result["verified"] += 1
        except R2Error as error:
            if error.code in ("NoSuchKey", "NoSuchObject", "NotFound"):
                ledger.mark_failed(config.bucket, key, "remote_missing",
                                   config.max_attempts)
            else:
                ledger.mark_failed(config.bucket, key, error.code,
                                   config.max_attempts)
            result["failed"] += 1
            result["errors"].append(error.code)
