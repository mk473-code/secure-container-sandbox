"""Accurate, redaction-safe status reporting for the R2 mirror."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .client import R2Error, build_client
from .config import PROJECT_ROOT, load_config
from .evidence import CATEGORIES
from .ledger import Ledger
from .locking import is_locked
from . import scheduler as scheduler_module

_PROBE_KEYS = ("probe_ok", "probe_at", "probe_latency_ms", "probe_error",
               "probe_error_detail", "probe_http_status", "probe_request_id")


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _age_seconds(timestamp):
    if not timestamp:
        return None
    try:
        parsed = datetime.fromisoformat(str(timestamp))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return max(0.0, (datetime.now(timezone.utc) - parsed).total_seconds())


def _ledger(config):
    return Ledger(Path(config.state_dir) / "r2-ledger.sqlite3")


def _local_presence(config):
    present = []
    for category in CATEGORIES:
        if not config.category_enabled(category.name):
            continue
        if any(any(PROJECT_ROOT.glob(pattern))
               for pattern in category.patterns):
            present.append(category.name)
    return present


def _cached_connection(config, ledger):
    state = ledger.get_many(_PROBE_KEYS)
    if "probe_ok" not in state:
        return {"ok": None, "state": "unknown", "checked_at": "",
                "latency_ms": None, "error": "", "error_detail": "",
                "http_status": 0, "request_id": "", "stale": True}
    checked = state.get("probe_at", "")
    age = _age_seconds(checked)
    stale = (age is None
             or age > max(1, config.probe_cache_seconds) * 2)
    ok = bool(state.get("probe_ok"))
    return {
        "ok": ok,
        "state": "online" if ok else "offline",
        "checked_at": checked,
        "latency_ms": state.get("probe_latency_ms"),
        "error": state.get("probe_error", ""),
        "error_detail": state.get("probe_error_detail", ""),
        "http_status": state.get("probe_http_status", 0),
        "request_id": state.get("probe_request_id", ""),
        "stale": stale,
        "age_seconds": None if age is None else round(age, 1),
    }


def _live_connection(config, ledger):
    try:
        client = build_client(config)
    except R2Error as error:
        result = {"ok": False, "state": "offline", "checked_at": _utc_now(),
                  "latency_ms": None, "error": error.code,
                  "error_detail": error.message,
                  "http_status": error.status,
                  "request_id": error.request_id, "stale": False}
    else:
        probe = client.probe()
        result = {
            "ok": bool(probe.get("ok")),
            "state": "online" if probe.get("ok") else "offline",
            "checked_at": _utc_now(),
            "latency_ms": probe.get("latency_ms"),
            "error": probe.get("error", ""),
            "error_detail": probe.get("error_detail", ""),
            "http_status": probe.get("http_status", 0),
            "request_id": probe.get("request_id", ""),
            "stale": False,
        }
        ledger.set_state("probe_ok", bool(probe.get("ok")))
        ledger.set_state("probe_at", result["checked_at"])
        ledger.set_state("probe_latency_ms", probe.get("latency_ms", 0))
        ledger.set_state("probe_error", probe.get("error", ""))
        ledger.set_state("probe_error_detail", probe.get("error_detail", ""))
        ledger.set_state("probe_http_status", probe.get("http_status", 0))
        ledger.set_state("probe_request_id", probe.get("request_id", ""))
    return result


def build_status(config=None, probe=False, inventory=False,
                 inventory_limit=50):
    """Return the dashboard/API status object.

    Metrics come from the SQLite ledger and real probe results. When the
    cloud is unconfigured or unreachable, ``metrics.source`` is ``local``
    and no upload is ever implied.
    """
    config = config or load_config()
    ledger = _ledger(config)
    stats = ledger.stats(config.bucket)
    state_values = ledger.get_many(
        ("last_state", "last_success", "last_attempt", "last_error",
         "last_uploaded", "last_skipped", "last_failed", "last_bytes"))
    schedule = scheduler_module.status(config)

    if not config.enabled:
        connection = {"ok": None, "state": "disabled", "checked_at": "",
                      "latency_ms": None, "error": "", "stale": False}
    elif not config.configured:
        connection = {"ok": None, "state": "not_configured",
                      "checked_at": "", "latency_ms": None,
                      "error": "", "stale": False}
    elif probe:
        connection = _live_connection(config, ledger)
    else:
        connection = _cached_connection(config, ledger)

    if not config.enabled:
        overall = "disabled"
    elif not config.configured:
        overall = "unconfigured"
    elif is_locked(Path(config.state_dir) / "r2-sync.lock"):
        overall = "syncing"
    elif connection.get("ok") is False:
        overall = "offline"
    elif stats["failed_objects"]:
        overall = "degraded"
    elif stats["uploaded_objects"] or stats["verified_objects"]:
        overall = "healthy"
    elif state_values.get("last_state") == "offline":
        overall = "offline"
    else:
        overall = "idle"

    category_counts = {row["category"]: row
                       for row in stats.get("categories", [])}
    categories = []
    for category in CATEGORIES:
        counts = category_counts.get(category.name, {})
        categories.append({
            "name": category.name,
            "label": category.label,
            "enabled": bool(config.category_enabled(category.name)),
            "objects": int(counts.get("n", 0)),
            "bytes": int(counts.get("bytes", 0)),
        })

    result = {
        "ok": True,
        "generated_at": _utc_now(),
        "state": overall,
        "integration": {
            "enabled": bool(config.enabled),
            "configured": bool(config.configured),
            "provider": "cloudflare_r2",
            "bucket": config.bucket,
            "region": config.region,
            "region_auto": config.region == "auto",
            "config_file_present": bool(config.config_file_present),
            "config_source": ("environment+file" if config.config_file_present
                              else "environment"),
            "warnings": list(config.warnings),
            "problems": list(config.problems),
        },
        "connection": connection,
        "scheduler": schedule,
        "sync": {
            # `state` is the last *synchronization* result, NOT whether the
            # scheduler is alive. `scheduler_running` is separate.
            "state": state_values.get("last_state", ""),
            "last_sync_state": state_values.get("last_state", ""),
            "last_state": state_values.get("last_state", ""),
            "last_success_at": state_values.get("last_success", ""),
            "last_attempt_at": state_values.get("last_attempt", ""),
            "last_error": state_values.get("last_error", ""),
            "busy": is_locked(Path(config.state_dir) / "r2-sync.lock"),
            "scheduler_running": bool(schedule.get("running")),
            "scheduler_state": schedule.get("state", ""),
            "next_run_at": schedule.get("next_run_at", ""),
            "interval_seconds": config.interval_seconds,
            "consistent": not (
                state_values.get("last_state") == "stopped"
                and schedule.get("running")),
        },
        "metrics": {
            "source": "ledger",
            "total_objects": stats["total_objects"],
            "uploaded_objects": stats["uploaded_objects"],
            "pending_objects": stats["pending_objects"],
            "failed_objects": stats["failed_objects"],
            "verified_objects": stats["verified_objects"],
            "uploaded_bytes": stats["uploaded_bytes"],
            "pending_bytes": stats["pending_bytes"],
            "last_uploaded": state_values.get("last_uploaded", 0),
            "last_skipped": state_values.get("last_skipped", 0),
            "last_failed": state_values.get("last_failed", 0),
            "last_bytes": state_values.get("last_bytes", 0),
        },
        "categories": categories,
        "local": {
            "authoritative": True,
            "available": True,
            "categories_present": _local_presence(config),
            "note": ("Local files remain the source of truth; the mirror "
                     "never deletes or moves them."),
        },
        "retention": {
            "retention_days": config.retention_days,
            "auto_delete": False,
        },
        "limits": {
            "max_file_bytes": config.max_file_bytes,
            "max_attempts": config.max_attempts,
            "timeout_seconds": config.timeout_seconds,
            "batch_limit": config.batch_limit,
        },
        "config": config.redacted(),
    }

    if inventory:
        result["inventory"] = _inventory(config, connection,
                                         inventory_limit)
    return result


def _inventory(config, connection, limit):
    if not config.enabled or not config.configured:
        return {"available": False, "reason": "not_configured",
                "objects": [], "next_cursor": None}
    if connection.get("ok") is not True:
        return {"available": False, "reason": "offline",
                "objects": [], "next_cursor": None}
    try:
        client = build_client(config)
        objects, cursor = client.list_page(limit=limit)
    except R2Error as error:
        return {"available": False, "reason": error.code,
                "objects": [], "next_cursor": None}
    return {"available": True, "reason": "", "objects": objects,
            "next_cursor": cursor}


def list_remote(config=None, limit=100, cursor=None):
    """Remote listing with pagination; raises R2Error when unavailable."""
    config = config or load_config()
    if not config.enabled:
        raise R2Error("disabled", "R2 integration is disabled")
    if not config.configured:
        raise R2Error("not_configured", "R2 configuration is incomplete")
    client = build_client(config)
    objects, next_cursor = client.list_page(
        start_after=cursor, limit=limit)
    return {
        "available": True,
        "source": "remote",
        "objects": objects,
        "count": len(objects),
        "next_cursor": next_cursor,
    }


def quick_status(config=None):
    """Cheap, side-effect-free summary for the ``/api/modules`` registry.

    Never creates the ledger, probes the network, or exposes credentials.
    """
    config = config or load_config()
    info = config.redacted()
    metrics = {
        "total_objects": 0,
        "uploaded_objects": 0,
        "pending_objects": 0,
        "failed_objects": 0,
        "verified_objects": 0,
        "uploaded_bytes": 0,
    }
    last_state = ""
    last_success = ""
    db_path = Path(config.state_dir) / "r2-ledger.sqlite3"
    if db_path.is_file():
        try:
            ledger = Ledger(db_path)
            stats = ledger.stats(config.bucket)
            for name in metrics:
                metrics[name] = stats.get(name, 0)
            state = ledger.get_many(("last_state", "last_success"))
            last_state = state.get("last_state", "") or ""
            last_success = state.get("last_success", "") or ""
        except Exception:  # noqa: BLE001 - status must never break modules
            pass
    if not config.enabled:
        state = "disabled"
    elif not config.configured:
        state = "unconfigured"
    else:
        state = last_state or "idle"
    return {
        "enabled": bool(config.enabled),
        "configured": bool(config.configured),
        "provider": "cloudflare_r2",
        "state": state,
        "last_success_at": last_success,
        "metrics": metrics,
        "problems": list(config.problems),
        "config": info,
    }


def list_local(config=None, limit=100, offset=0, status=None):
    """Ledger-backed inventory (works fully offline)."""
    config = config or load_config()
    ledger = _ledger(config)
    rows, total = ledger.list_objects(limit=limit, offset=offset,
                                      status=status, bucket=config.bucket)
    objects = []
    for row in rows:
        objects.append({
            "key": row["key"],
            "sha256": row["sha256"],
            "size": row["size"],
            "category": row["category"],
            "status": row["status"],
            "verified": bool(row["verified_at"]),
            "attempts": row["attempts"],
            "last_error": row["last_error"],
            "uploaded_at": row["uploaded_at"],
            "created_at": row["created_at"],
        })
    return {
        "available": True,
        "source": "ledger",
        "objects": objects,
        "count": len(objects),
        "total": total,
        "next_cursor": None,
    }
