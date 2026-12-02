"""Phase 2 SOC API with server-side authentication and RBAC.

Every endpoint requires the shared Phase 2 session created by
`phase2.auth_api`. Role and permission checks are enforced here; the frontend
is never trusted. Actions that can change data are admin-only unless they are
the user's own concern submission or profile update.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import Blueprint, current_app, g, jsonify, request, session

from .auth import AuthStore
from .auth_api import _store, require_admin, require_auth
from . import enhancements

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PHASE2_STATE = Path(os.getenv("SCS_PHASE2_STATE_DIR", "") or
                    str(PROJECT_ROOT / "monitoring" / "phase2"))
if not PHASE2_STATE.is_absolute():
    PHASE2_STATE = PROJECT_ROOT / PHASE2_STATE
CONCERN_LOG = PHASE2_STATE / "user-concerns.jsonl"
RECOVERY_DIR = PHASE2_STATE / "recovered"
REPORT_DIR = PHASE2_STATE / "reports"
RECOVERY_LOG = PHASE2_STATE / "recovery-history.jsonl"

phase2_bp = Blueprint("phase2_bp", __name__, url_prefix="/api/phase2")
_STARTED_AT = time.time()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(data: Any = None, message: str | None = None,
          status: int = 200, error: str | None = None):
    payload: dict[str, Any] = {
        "ok": error is None,
        "error": error,
        "data": {} if data is None else data,
        "csrf_token": session.get("csrf"),
        "generated_at": _utc_now(),
    }
    if message:
        payload["message"] = message
    return jsonify(payload), status


def _fail(error: str, message: str, status: int = 400):
    return _json(error=error, message=message, status=status)


def _body() -> dict[str, Any]:
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


def _scoped_records(sess: dict[str, Any], records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Restrict non-admin users to their explicitly assigned workloads."""
    user = sess["user"]
    if user["role"] == "admin":
        return records
    allowed = set(str(item) for item in (user.get("allowed_workloads") or []))
    if not allowed:
        return []
    scoped = []
    for record in records:
        values = {str(record.get(key, "")) for key in
                  ("workload", "deployment", "container", "namespace", "resource")}
        if values & allowed:
            scoped.append(record)
    return scoped


def _audit(sess: dict[str, Any], event: str, outcome: str = "success",
           detail: dict[str, Any] | None = None) -> None:
    store: AuthStore = current_app.config["PHASE2_AUTH_STORE"]
    store.audit(event, outcome, user_id=sess["user"]["id"],
                username=sess["user"]["username"],
                ip=request.remote_addr or "unknown",
                user_agent=(request.headers.get("User-Agent") or "")[:500],
                detail=detail or {"path": request.path})


def needs(permission: str) -> Callable:
    """Server-side permission check on top of session authentication."""

    def decorate(view: Callable) -> Callable:
        @wraps(view)
        def wrapper(sess: dict[str, Any], *args: Any, **kwargs: Any):
            user = sess["user"]
            if not AuthStore.has_permission(user, permission):
                _audit(sess, "permission_denied", "failure",
                       {"permission": permission, "path": request.path})
                return _fail("forbidden", "Permission denied: " + permission,
                             403)
            return view(sess, *args, **kwargs)
        return wrapper
    return decorate


def _read_jsonl(path: Path, limit: int = 200) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.exists():
        return records
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
                if len(records) >= limit:
                    break
    except OSError:
        pass
    return records


def _safe_call(func: Callable, *args: Any, **kwargs: Any):
    try:
        return func(*args, **kwargs), None
    except Exception as exc:  # noqa: BLE001 - never leak tracebacks
        return None, _fail("internal_error",
                           "Operation failed: " + type(exc).__name__, 500)


# ---------------------------------------------------------------------------
# Read-only dashboards
# ---------------------------------------------------------------------------


@phase2_bp.get("/overview")
@require_auth
@needs("metrics:read")
def overview(sess: dict[str, Any]):
    risk, error = _safe_call(enhancements.container_risk_score)
    if error:
        return error
    notifications, error = _safe_call(enhancements.notification_events)
    if error:
        return error
    from r2_archive.config import load_config
    from r2_archive.status import build_status
    r2_status, error = _safe_call(lambda: build_status(load_config()))
    if error:
        return error
    return _json({
        "risk_score": risk.get("score"),
        "risk_level": risk.get("risk_level"),
        "missing_sources": risk.get("missing_sources", []),
        "notification_count": notifications.get("count", 0),
        "scheduler": r2_status.get("scheduler", {}),
        "r2_connection": r2_status.get("connection", {}),
        "r2_metrics": r2_status.get("metrics", {}),
        "api_uptime_seconds": round(time.time() - _STARTED_AT, 1),
    })


@phase2_bp.get("/risk")
@require_auth
@needs("metrics:read")
def risk(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.container_risk_score)
    return error or _json(data)


@phase2_bp.get("/correlation")
@require_auth
@needs("alerts:read")
def correlation(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.correlate_events)
    return error or _json(data)


@phase2_bp.get("/mitre")
@require_auth
@needs("alerts:read")
def mitre(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.mitre_mappings)
    return error or _json(data)


@phase2_bp.get("/supply-chain")
@require_auth
@needs("metrics:read")
def supply_chain(sess: dict[str, Any]):
    names = ("sbom.json", "dependency-scan.json", "secret-scan.json",
             "image-integrity.json", "image-signing.json",
             "k8s-policy-validation.json")
    reports = []
    for name in names:
        path = PROJECT_ROOT / "security" / "reports" / name
        if not path.exists():
            reports.append({"name": name, "state": "unavailable"})
            continue
        try:
            obj = json.loads(path.read_text(encoding="utf-8"))
            summary = {k: obj[k] for k in list(obj)[:8] if k != "components"}
            reports.append({"name": name, "state": "available",
                            "summary": summary})
        except (OSError, json.JSONDecodeError):
            reports.append({"name": name, "state": "unavailable"})
    return _json({"reports": reports, "available_count": sum(
        1 for item in reports if item["state"] == "available")})


@phase2_bp.route("/incidents", methods=["GET", "POST"])
@require_auth
def incidents(sess: dict[str, Any]):
    if request.method == "GET":
        if not AuthStore.has_permission(sess["user"], "incidents:read"):
            return _fail("forbidden", "Permission denied: incidents:read", 403)
        records = _read_jsonl(
            PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl")
        records = _scoped_records(sess, records)
        return _json({"incidents": records, "count": len(records)})

    data = _body()
    concern = str(data.get("concern", "")).strip()
    workload = str(data.get("workload", "")).strip()[:120]
    severity = str(data.get("severity", "INFO")).upper()[:20]
    if not concern or len(concern) > 2000:
        return _fail("invalid_request", "concern must be 1-2000 characters", 400)
    if severity not in ("INFO", "WARNING", "CRITICAL"):
        return _fail("invalid_request", "invalid severity", 400)
    from monitoring.evidence_store import append_jsonl
    record = {"time": _utc_now(), "submitted_by": sess["user"]["username"],
              "workload": workload, "severity": severity,
              "concern": concern}
    result = append_jsonl(CONCERN_LOG, [record],
                          key_fields=("time", "submitted_by", "concern"),
                          max_records=500, source="user-concern")
    if not result.get("ok"):
        return _fail(result.get("state", "write_failed"),
                     "Concern could not be stored", 503)
    _audit(sess, "concern_submitted", detail={"workload": workload,
                                               "severity": severity})
    return _json(result, message="Security concern recorded", status=201)


@phase2_bp.get("/timeline")
@require_auth
@needs("incidents:read")
def timeline(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.incident_timeline)
    if error:
        return error
    if isinstance(data, dict) and "timeline" in data:
        data["timeline"] = _scoped_records(sess, data["timeline"])
        data["event_count"] = len(data["timeline"])
    return _json(data)


@phase2_bp.route("/response", methods=["GET", "POST"])
@require_auth
@needs("incidents:read")
def response(sess: dict[str, Any]):
    if request.method == "GET":
        incidents = _read_jsonl(
            PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl")
        return _json({"incidents": incidents,
                      "history": [item.get("response_action") for item in incidents],
                      "actions": ["plan", "dry-run"]})
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action == "plan":
        from monitoring.response import response_action_for
        severity = str(_body().get("severity", "WARNING")).upper()
        planned = response_action_for(severity)
        _audit(sess, "response_plan", detail={"severity": severity,
                                               "planned": planned})
        return _json({"severity": severity, "planned_action": planned,
                      "executed": False})
    if action == "dry-run":
        return _json({"executed": False, "state": "requires_operator",
                      "detail": "Use scripts/demo-automated-response.sh --dry-run"})
    return _fail("invalid_action", "Unknown response action", 400)


@phase2_bp.get("/compliance")
@require_auth
@needs("audit:read")
def compliance(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.cis_kubernetes_subset)
    return error or _json(data)


@phase2_bp.route("/ai", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def ai(sess: dict[str, Any]):
    if request.method == "GET":
        records = _read_jsonl(
            PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl")
        return _json({"analysis": records, "count": len(records)})
    question = str(_body().get("question", "")).strip()
    if not question or len(question) > 1000:
        return _fail("invalid_request", "question must be 1-1000 characters", 400)
    # Offline, deterministic explanation only. No external AI call, no command
    # execution, and no raw evidence beyond the bounded risk summary.
    risk, error = _safe_call(enhancements.container_risk_score)
    if error:
        return error
    answer = (
        "Advisory only. Current risk score is " + str(risk.get("score")) +
        " (" + str(risk.get("risk_level")) + "). " +
        "Interpretation: " + "; ".join(
            str(item.get("label", item.get("name", "factor")))
            for item in risk.get("factors", [])[:3]) + ". " +
        "No command was executed."
    )
    _audit(sess, "ai_question", detail={"length": len(question)})
    return _json({"answer": answer, "facts": {"risk_score": risk.get("score")},
                  "interpretation": True, "executed_commands": []})


@phase2_bp.route("/evidence", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def evidence(sess: dict[str, Any]):
    from r2_archive.config import load_config
    from r2_archive.status import list_local
    if request.method == "GET":
        data, error = _safe_call(
            lambda: list_local(load_config(), limit=200))
        return error or _json(data)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "recover":
        return _fail("invalid_action", "Unknown evidence action", 400)
    key = str(_body().get("key", "")).strip()
    if (not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$", key)
            or ".." in key or key.startswith("/")):
        return _fail("invalid_key", "Invalid evidence key", 400)
    from r2_archive.client import build_client
    from r2_archive.integrity import sha256_bytes
    from r2_archive.ledger import Ledger
    cfg = load_config()
    if not key.startswith(cfg.prefix + "/"):
        return _fail("invalid_key", "Key is outside the evidence prefix", 400)
    row = Ledger(Path(cfg.state_dir) / "r2-ledger.sqlite3").get(cfg.bucket, key)
    if row is None:
        return _fail("key_not_allowed", "Key is not in the local ledger", 403)
    client = build_client(cfg)
    data_bytes = client.read_all(key, max_bytes=cfg.max_file_bytes)
    digest = sha256_bytes(data_bytes)
    if digest != row["sha256"]:
        return _fail("integrity_mismatch", "Recovered SHA-256 mismatch", 502)
    RECOVERY_DIR.mkdir(parents=True, exist_ok=True)
    name = Path(key).name or "evidence.bin"
    target = RECOVERY_DIR / name
    if target.exists():
        return _fail("output_exists", "Refusing to overwrite recovered evidence", 409)
    fd, temp_name = tempfile.mkstemp(prefix=".recovery-", dir=str(RECOVERY_DIR))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    from monitoring.evidence_store import append_jsonl
    append_jsonl(RECOVERY_LOG, [{
        "time": _utc_now(), "key": key, "sha256": digest,
        "recovered_by": sess["user"]["username"],
        "destination_name": target.name,
    }], key_fields=("key", "sha256", "recovered_by"), max_records=500,
         source="evidence-recovery")
    _audit(sess, "evidence_recovered", detail={"key": key, "sha256": digest})
    return _json({"key": key, "destination_name": target.name,
                  "sha256": digest, "verified": True})


@phase2_bp.route("/r2", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def r2(sess: dict[str, Any]):
    from r2_archive.config import load_config
    from r2_archive.status import build_status, list_local
    if request.method == "GET":
        data, error = _safe_call(lambda: build_status(load_config()))
        if error:
            return error
        inventory, inv_error = _safe_call(lambda: list_local(load_config(), limit=100))
        data["inventory"] = {} if inv_error else inventory
        return _json(data)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action not in ("full", "retry", "verify"):
        return _fail("invalid_action", "Unknown R2 action", 400)
    from r2_archive.sync import run_sync
    result, error = _safe_call(lambda: run_sync(config=load_config(), mode=action))
    if error:
        return error
    _audit(sess, "r2_sync", detail={"mode": action,
                                    "state": result.get("state")})
    return _json(result, message="Synchronization completed")


@phase2_bp.route("/fim", methods=["GET", "POST"])
@require_auth
@needs("audit:read")
def fim(sess: dict[str, Any]):
    if request.method == "GET":
        data, error = _safe_call(enhancements.file_integrity_check)
        return error or _json(data)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action == "baseline":
        data, error = _safe_call(enhancements.file_integrity_baseline)
    elif action == "check":
        data, error = _safe_call(enhancements.file_integrity_check)
    else:
        return _fail("invalid_action", "Unknown FIM action", 400)
    _audit(sess, "fim_action", detail={"action": action})
    return error or _json(data)


@phase2_bp.route("/audit", methods=["GET", "POST"])
@require_auth
@needs("audit:read")
def audit(sess: dict[str, Any]):
    from audit.tamper_evident import get_audit_summary, verify_audit_chain
    if request.method == "GET":
        summary, error = _safe_call(get_audit_summary)
        return error or _json(summary)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "verify":
        return _fail("invalid_action", "Unknown audit action", 400)
    result, error = _safe_call(verify_audit_chain)
    _audit(sess, "audit_chain_verified")
    return error or _json(result)


@phase2_bp.route("/reports", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def reports(sess: dict[str, Any]):
    if request.method == "GET":
        items = []
        if REPORT_DIR.exists():
            items = [{"name": path.name, "size": path.stat().st_size}
                     for path in sorted(REPORT_DIR.glob("*"))
                     if path.is_file()]
        return _json({"reports": items, "count": len(items)})
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "generate":
        return _fail("invalid_action", "Unknown report action", 400)
    report, error = _safe_call(enhancements.security_report_json)
    if error:
        return error
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = REPORT_DIR / ("security-report-" + stamp + ".json")
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True),
                         encoding="utf-8")
    pdf, error = _safe_call(enhancements.security_report_pdf)
    if error:
        return error
    pdf_path = REPORT_DIR / ("security-report-" + stamp + ".pdf")
    pdf_path.write_bytes(pdf)
    _audit(sess, "report_generated", detail={"files": [json_path.name,
                                                         pdf_path.name]})
    return _json({"json": json_path.name, "pdf": pdf_path.name,
                  "bytes_pdf": len(pdf)})


@phase2_bp.route("/notifications", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def notifications(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.notification_events)
    if error:
        return error
    if request.method == "GET":
        return _json(data)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "test":
        return _fail("invalid_action", "Unknown notification action", 400)
    from monitoring.evidence_store import append_jsonl
    event = {"time": _utc_now(), "kind": "operator_test",
             "severity": "INFO", "message": "In-app notification test",
             "delivery": "in_app"}
    result = append_jsonl(PHASE2_STATE / "notification-test.jsonl", [event],
                          key_fields=("time", "kind"), max_records=100,
                          source="notification-test")
    _audit(sess, "notification_test")
    try:
        from .delivery import delivery_status as _email_status
        email_state = "configured" if _email_status().get("configured") else "unavailable"
    except Exception:
        email_state = "unavailable"
    result["external_channels"] = {
        "email": email_state,
        "telegram": "configured" if os.getenv("SCS_TELEGRAM_TOKEN") else "unavailable",
    }
    return _json(result)


@phase2_bp.get("/health")
@require_auth
@needs("metrics:read")
def health(sess: dict[str, Any]):
    from r2_archive.config import load_config
    from r2_archive.scheduler import status as scheduler_status
    return _json({
        "api": "healthy",
        "uptime_seconds": round(time.time() - _STARTED_AT, 1),
        "scheduler": scheduler_status(load_config()),
        "phase2_state_dir": str(PHASE2_STATE),
    })


@phase2_bp.get("/users")
@require_admin
def users(sess: dict[str, Any]):
    store: AuthStore = _store()
    result = store.list_users(
        limit=max(1, min(int(request.args.get("limit", 50)), 200)),
        offset=max(0, int(request.args.get("offset", 0))))
    return _json(result)


@phase2_bp.route("/settings", methods=["GET", "POST"])
@require_auth
def settings(sess: dict[str, Any]):
    user = sess["user"]
    if request.method == "GET":
        return _json({"user": user, "permissions": user["permissions"],
                      "is_admin": user["role"] == "admin"})
    data = _body()
    email = data.get("email")
    display_name = data.get("display_name")
    if email is None and display_name is None:
        return _fail("invalid_request", "No settings supplied", 400)
    store: AuthStore = _store()
    update = getattr(store, "update_profile", None)
    if update is None:
        return _fail("not_supported", "Profile update unavailable", 503)
    try:
        updated = update(user["id"], email=email,
                         display_name=display_name)
    except ValueError as exc:
        return _fail(str(exc) or "update_failed",
                     "Profile could not be updated", 400)
    _audit(sess, "profile_updated")
    return _json({"user": updated}, message="Profile updated")
