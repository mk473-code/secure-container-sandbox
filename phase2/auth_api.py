"""Flask blueprint exposing the Phase 2 authentication and RBAC HTTP API.

Register it on an app with::

    from phase2.auth_api import phase2_auth_bp
    app.register_blueprint(phase2_auth_bp)

The app may supply its own store via ``app.config['PHASE2_AUTH_STORE']``;
otherwise a lazily created ``AuthStore`` using ``SCS_PHASE2_STATE_DIR`` is used.
Session signing uses ``SCS_PHASE2_SECRET_KEY`` (or a per-process random key).

Every JSON response has the shape::

    {"ok": bool, "error": str|null, "data": {...}, "csrf_token": str,
     "message": str (optional)}

State-changing endpoints require the CSRF token in ``X-CSRF-Token`` (a JSON
body field ``csrf_token`` is accepted as a fallback).  Authenticated state
changes additionally require the bearer token or the HttpOnly session cookie.
"""

from __future__ import annotations

import hmac
import json
import secrets
import time
from functools import wraps
from typing import Any, Callable, Dict, Optional, Tuple

from flask import (
    Blueprint,
    Flask,
    current_app,
    g,
    jsonify,
    request,
    session,
)

from .auth import (
    AuthStore,
    SESSION_TTL_SECONDS,
    get_default_store,
    get_session_secret,
    hash_token,
    validate_password,
)

phase2_auth_bp = Blueprint("phase2_auth_bp", __name__, url_prefix="/api/auth")

_AUTH_COOKIE = "phase2_auth"
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "testserver"})
_MFA_ENROLLMENT_PATHS = frozenset({
    "/api/auth/me", "/api/auth/logout", "/api/auth/totp/setup",
    "/api/auth/totp/verify",
})


# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------


@phase2_auth_bp.record_once
def _configure_app(state: Any) -> None:
    app: Flask = state.app
    if "PHASE2_AUTH_STORE" not in app.config:
        app.config["PHASE2_AUTH_STORE"] = get_default_store()
    if not app.secret_key:
        app.secret_key = get_session_secret()
    app.config.setdefault("SESSION_COOKIE_NAME", "phase2_csrf_state")
    app.config.setdefault("SESSION_COOKIE_HTTPONLY", True)
    app.config.setdefault("SESSION_COOKIE_SAMESITE", "Lax")
    app.config.setdefault("SESSION_COOKIE_SECURE", False)
    app.config.setdefault("PERMANENT_SESSION_LIFETIME", SESSION_TTL_SECONDS)


def _is_localhost() -> bool:
    host = (request.host or "").split(":")[0].strip("[]").lower()
    return host in _LOCAL_HOSTS


def _store() -> AuthStore:
    return current_app.config["PHASE2_AUTH_STORE"]


def _client_ip() -> str:
    # X-Forwarded-For is intentionally ignored: it is client-controlled and
    # would let an attacker bypass the per-IP login throttle.
    return request.remote_addr or "unknown"


def _user_agent() -> str:
    return (request.headers.get("User-Agent") or "")[:500]


def _body() -> Dict[str, Any]:
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def _json(
    ok: bool = True,
    data: Optional[Dict[str, Any]] = None,
    error: Optional[str] = None,
    message: Optional[str] = None,
    status: int = 200,
):
    payload: Dict[str, Any] = {
        "ok": ok,
        "error": error,
        "data": data or {},
        "csrf_token": getattr(g, "phase2_csrf", None),
    }
    if message:
        payload["message"] = message
    return jsonify(payload), status


def _fail(error: str, message: str, status: int):
    return _json(False, error=error, message=message, status=status)


# ---------------------------------------------------------------------------
# CSRF / authentication helpers
# ---------------------------------------------------------------------------


def _supplied_csrf() -> Optional[str]:
    header = request.headers.get("X-CSRF-Token")
    if header is not None:
        return header
    return _body().get("csrf_token")


def _csrf_matches(expected: str, stored_is_digest: bool = False) -> bool:
    supplied = _supplied_csrf()
    if not supplied or not isinstance(supplied, str):
        return False
    candidate = hash_token(supplied) if stored_is_digest else supplied
    return hmac.compare_digest(candidate, str(expected))


def _public_csrf_error():
    if not _csrf_matches(str(getattr(g, "phase2_csrf", ""))):
        return _fail("csrf_invalid", "Invalid or missing CSRF token", 403)
    return None


def _bearer_token() -> Optional[str]:
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.cookies.get(_AUTH_COOKIE)


def _expire_access_grants(store: AuthStore) -> None:
    # Enforce expiry during authorization checks (non-destructive, best-effort).
    # Only request-managed grants are removed; legitimate admin-assigned permissions/workloads are preserved.
    try:
        now = time.time()
        with store._connection(write=True) as conn:
            rows = conn.execute(
                """SELECT name FROM sqlite_master WHERE type='table' AND name='access_requests'"""
            ).fetchone()
            if not rows:
                return
            expired_rows = conn.execute(
                """SELECT DISTINCT requester_user_id FROM access_requests
                   WHERE status IN ('approved','partially_approved') AND expires_at IS NOT NULL AND expires_at <= ?""",
                (now,)).fetchall()
            if not expired_rows:
                return
            conn.execute(
                """UPDATE access_requests SET status='expired', updated_at=? WHERE status IN ('approved','partially_approved') AND expires_at IS NOT NULL AND expires_at <= ?""",
                (now, now))
            for r in expired_rows:
                uid = int(r["requester_user_id"])
                try:
                    from .requests_api import _sync_user_grants as _sync_req_grants
                    _sync_req_grants(conn, uid, now)
                except Exception:
                    # fail-safe: do not remove unrelated grants; leave as-is
                    continue
    except Exception:
        return


def _authenticate(require_csrf: bool) -> Tuple[Optional[Dict[str, Any]], Any]:
    """Return ``(session_info, error_response)`` for a request."""
    store = _store()
    sess = store.get_session(_bearer_token())
    if sess is None:
        return None, _fail("unauthorized", "Authentication required", 401)

    _expire_access_grants(store)
    # Refresh user snapshot after possible expiry sync
    fresh = store.get_user(sess["user"]["id"])
    if fresh:
        sess["user"] = fresh
    user = sess["user"]
    if user["status"] != "active":
        code = "account_suspended" if user["status"] == "suspended" else "account_pending"
        store.audit(
            "access_denied",
            "failure",
            user_id=user["id"],
            username=user["username"],
            ip=_client_ip(),
            user_agent=_user_agent(),
            detail={"reason": user["status"], "path": request.path},
        )
        return None, _fail(code, "Account is not active", 403)

    # Privileged accounts must complete MFA enrollment before any privileged
    # API is reachable. Only the safe enrollment endpoints are allowed.
    if (user["role"] == "admin" and not user.get("totp_enabled")
            and request.path not in _MFA_ENROLLMENT_PATHS):
        store.audit(
            "mfa_enrollment_required", "failure", user_id=user["id"],
            username=user["username"], ip=_client_ip(),
            user_agent=_user_agent(), detail={"path": request.path})
        return None, _fail("mfa_enrollment_required",
                           "Administrator MFA enrollment is required", 403)

    if require_csrf and not _csrf_matches(sess["csrf_token"], stored_is_digest=True):
        store.audit(
            "csrf_rejected",
            "failure",
            user_id=user["id"],
            username=user["username"],
            ip=_client_ip(),
            user_agent=_user_agent(),
            detail={"path": request.path},
        )
        return None, _fail("csrf_invalid", "Invalid or missing CSRF token", 403)

    return sess, None


def require_auth(view: Callable) -> Callable:
    """Require an active session and (for writes) a matching CSRF token."""

    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        sess, error = _authenticate(require_csrf=request.method not in ("GET", "HEAD", "OPTIONS"))
        if error is not None:
            return error
        return view(sess, *args, **kwargs)

    return wrapper


def require_admin(view: Callable) -> Callable:
    """Require an active admin session; role is checked server-side."""

    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        sess, error = _authenticate(
            require_csrf=request.method not in ("GET", "HEAD", "OPTIONS")
        )
        if error is not None:
            return error
        user = sess["user"]
        if user["role"] != "admin":
            _store().audit(
                "admin_access_denied",
                "failure",
                user_id=user["id"],
                username=user["username"],
                ip=_client_ip(),
                user_agent=_user_agent(),
                detail={"path": request.path, "role": user["role"]},
            )
            return _fail("forbidden", "Administrator role required", 403)
        return view(sess, *args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Request/response middleware
# ---------------------------------------------------------------------------


@phase2_auth_bp.before_request
def _prepare_request() -> None:
    g.phase2_csrf = session.get("csrf")
    if not g.phase2_csrf:
        g.phase2_csrf = secrets.token_urlsafe(24)
        session["csrf"] = g.phase2_csrf
    # Secure cookies for every non-local host, including the Flask session
    # cookie which carries the CSRF token.
    current_app.config["SESSION_COOKIE_SECURE"] = not _is_localhost()


@phase2_auth_bp.after_request
def _apply_cookie_policy(response):
    token = getattr(g, "auth_cookie_token", None)
    if token:
        response.set_cookie(
            _AUTH_COOKIE,
            token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            samesite="Lax",
            secure=not _is_localhost(),
            path="/",
        )
    elif getattr(g, "clear_auth_cookie", False):
        response.delete_cookie(_AUTH_COOKIE, path="/")
    return response


# ---------------------------------------------------------------------------
# Login helpers
# ---------------------------------------------------------------------------


def _issue_session(user: Dict[str, Any]) -> Any:
    """Rotate CSRF/session state and create a new server-side session."""
    store = _store()
    # Revoke existing presented session on successful account switch to a different user.
    existing = store.get_session(_bearer_token())
    if existing is not None and existing["user"]["id"] != user["id"]:
        store.revoke_session_hash(existing["token_hash"])
        store.audit("login_replaced_session", "success",
                    user_id=existing["user"]["id"], username=existing["user"]["username"],
                    ip=_client_ip(), user_agent=_user_agent(),
                    detail={"reason": "account_switch", "new_user_id": user["id"]})
    # Session fixation prevention: discard any pre-authentication session state,
    # including a cookie value an attacker may have planted.
    session.clear()
    fresh_csrf = secrets.token_urlsafe(24)
    session["csrf"] = fresh_csrf
    g.phase2_csrf = fresh_csrf
    created = store.create_session(
        user["id"], fresh_csrf, ip=_client_ip(), user_agent=_user_agent()
    )
    g.auth_cookie_token = created["token"]
    g.clear_auth_cookie = False
    return _json(
        True,
        data={
            "user": user,
            "token": created["token"],
            "expires_at": created["expires_at"],
            "is_admin": user["role"] == "admin",
            "mfa_enrollment_required": bool(
                user["role"] == "admin" and not user.get("totp_enabled")),
            "landing": "/admin" if user["role"] == "admin" else "/dashboard",
        },
        message="Login successful",
    )


# ---------------------------------------------------------------------------
# Public endpoints
# ---------------------------------------------------------------------------


@phase2_auth_bp.post("/register")
def register():
    error = _public_csrf_error()
    if error:
        return error
    data = _body()
    username = data.get("username")
    email = data.get("email")
    if not username and isinstance(email, str) and "@" in email:
        username = email.split("@", 1)[0]
    if isinstance(username, str) and "@" in username:
        username = username.split("@", 1)[0]
    try:
        user = _store().register_user(username, email, data.get("password"))
    except ValueError as exc:
        code = str(exc)
        status = 409 if code == "user_exists" else 400
        return _fail(code, "Registration could not be completed", status)
    return _json(
        True,
        data={"user": user},
        status=201,
        message="Registration received; awaiting administrator approval",
    )


@phase2_auth_bp.post("/login")
def login():
    error = _public_csrf_error()
    if error:
        return error
    store = _store()
    data = _body()
    ip = _client_ip()
    username = data.get("username")
    password = data.get("password")

    # Account-switch / stale-session safety: clear any existing browser auth cookie
    # on login attempts so failed/stale account switches do not retain privileged UI state.
    # Existing server-side session is revoked only when a replacement session is issued.
    existing = store.get_session(_bearer_token())
    g.clear_auth_cookie = True
    g.auth_cookie_token = None

    # Step 2 of MFA: exchange a short-lived challenge for a full session.
    mfa_token = data.get("mfa_token")
    if mfa_token is not None:
        if store.is_rate_limited(ip):
            store.audit("login_rate_limited", "failure", ip=ip, user_agent=_user_agent())
            return _fail("rate_limited", "Too many login attempts", 429)
        user_id = store.get_mfa_challenge(mfa_token)
        if user_id is None:
            return _fail("invalid_token", "MFA challenge is invalid or expired", 400)
        user = store.get_user(user_id)
        if user is None or user["status"] != "active":
            code = "account_suspended" if user and user["status"] == "suspended" else "account_pending"
            return _fail(code, "Account is not active", 403)
        code = data.get("code")
        if not store.verify_totp(user_id, code if isinstance(code, str) else ""):
            store.record_failed_login(user["username"], ip)
            store.audit(
                "login_mfa",
                "failure",
                user_id=user_id,
                username=user["username"],
                ip=ip,
                user_agent=_user_agent(),
            )
            return _fail("invalid_code", "Invalid authentication code", 400)
        store.consume_mfa_challenge(mfa_token)
        store.audit(
            "login_mfa",
            "success",
            user_id=user_id,
            username=user["username"],
            ip=ip,
            user_agent=_user_agent(),
            detail={"role": user["role"]},
        )
        return _issue_session(user)

    if not isinstance(username, str) or not isinstance(password, str):
        return _fail("invalid_request", "Username and password are required", 400)

    if store.is_rate_limited(ip):
        store.audit(
            "login_rate_limited",
            "failure",
            username=username[:100],
            ip=ip,
            user_agent=_user_agent(),
        )
        return _fail("rate_limited", "Too many login attempts", 429)

    user = (store.get_user_by_email(username)
            if "@" in str(username) else
            store.get_user_by_username(username))
    login_key = user["username"] if user else username
    if user and store.is_locked(login_key):
        store.audit(
            "login_locked",
            "failure",
            user_id=user["id"],
            username=user["username"],
            ip=ip,
            user_agent=_user_agent(),
        )
        return _fail("account_locked", "Account temporarily locked", 423)

    if store.is_rate_limited(ip, login_key):
        store.audit(
            "login_rate_limited",
            "failure",
            username=username[:100],
            ip=ip,
            user_agent=_user_agent(),
        )
        return _fail("rate_limited", "Too many login attempts", 429)

    if user is None or not store.verify_password(user["id"], password):
        store.record_failed_login(login_key, ip)
        store.audit(
            "login_failure",
            "failure",
            user_id=user["id"] if user else None,
            username=username[:100],
            ip=ip,
            user_agent=_user_agent(),
        )
        # Deliberately identical for unknown users and wrong passwords.
        return _fail("invalid_credentials", "Invalid username or password", 401)

    if user["status"] != "active":
        code = "account_suspended" if user["status"] == "suspended" else "account_pending"
        store.audit(
            "login_denied",
            "failure",
            user_id=user["id"],
            username=user["username"],
            ip=ip,
            user_agent=_user_agent(),
            detail={"status": user["status"]},
        )
        return _fail(code, "Account is not active", 403)

    store.clear_login_failures(login_key, ip)
    store.audit(
        "login_success",
        "success",
        user_id=user["id"],
        username=user["username"],
        ip=ip,
        user_agent=_user_agent(),
        detail={"role": user["role"]},
    )

    if store.totp_enabled(user["id"]):
        challenge = store.create_mfa_challenge(user["id"])
        return _json(
            True,
            data={"mfa_required": True, "mfa_token": challenge, "user": user},
            message="Second factor required",
        )

    return _issue_session(user)


@phase2_auth_bp.post("/logout")
@require_auth
def logout(sess: Dict[str, Any]):
    _store().revoke_session_hash(sess["token_hash"])
    _store().audit(
        "logout",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
    )
    session.clear()
    fresh_csrf = secrets.token_urlsafe(24)
    session["csrf"] = fresh_csrf
    g.phase2_csrf = fresh_csrf
    g.clear_auth_cookie = True
    return _json(True, message="Logged out")


@phase2_auth_bp.get("/me")
@require_auth
def me(sess: Dict[str, Any]):
    user = sess["user"]
    mfa_enrollment_required = bool(user["role"] == "admin" and not user.get("totp_enabled"))
    return _json(
        True,
        data={
            "user": user,
            "permissions": user["permissions"],
            "is_admin": user["role"] == "admin",
            "mfa_enrollment_required": mfa_enrollment_required,
            "totp_enabled": user["totp_enabled"],
            "session_expires_at": sess["expires_at"],
        },
    )


@phase2_auth_bp.post("/change-password")
@require_auth
def change_password(sess: Dict[str, Any]):
    data = _body()
    current = data.get("current_password")
    new = data.get("new_password")
    if not isinstance(current, str) or not isinstance(new, str):
        return _fail("invalid_request", "Both passwords are required", 400)
    ok, code = validate_password(new, sess["user"]["username"])
    if not ok:
        return _fail(code, "New password does not meet the policy", 400)
    store = _store()
    changed, code = store.change_password(
        sess["user"]["id"], current, new, keep_token_hash=sess["token_hash"]
    )
    if not changed:
        return _fail(code, "Password could not be changed", 400)
    fresh_csrf = secrets.token_urlsafe(24)
    session["csrf"] = fresh_csrf
    g.phase2_csrf = fresh_csrf
    store.rotate_session_csrf(sess["token_hash"], fresh_csrf)
    return _json(True, message="Password changed; other sessions revoked")


@phase2_auth_bp.get("/recovery-status")
def recovery_status():
    from .delivery import delivery_status
    return _json(True, data=delivery_status())


@phase2_auth_bp.post("/request-reset")
def request_reset():
    error = _public_csrf_error()
    if error:
        return error
    from .delivery import delivery_status, send_recovery_email
    if not delivery_status()["configured"]:
        # Fail closed: never claim delivery when no channel is configured.
        return _fail(
            "delivery_unavailable",
            "Password recovery is not configured for this deployment", 503)
    data = _body()
    email = data.get("email")
    token = None
    user = None
    if isinstance(email, str):
        store = _store()
        token = store.request_reset(email.strip())
        if token:
            user = store.get_user_by_email(email.strip())
    if token:
        delivered, _code = send_recovery_email(
            email.strip(), token, (user or {}).get("username"))
        if not delivered:
            if user:
                _store().revoke_reset_tokens(user["id"])
            return _fail(
                "delivery_failed",
                "Recovery instructions could not be delivered; try again later",
                503)
    # Identical response for known and unknown accounts prevents enumeration.
    return _json(True, message="If the account exists, recovery instructions were issued")


@phase2_auth_bp.post("/reset-password")
def reset_password():
    error = _public_csrf_error()
    if error:
        return error
    data = _body()
    token = data.get("token")
    new = data.get("new_password")
    if not isinstance(token, str) or not token:
        return _fail("invalid_token", "Recovery token is invalid", 400)
    if not isinstance(new, str):
        return _fail("invalid_request", "New password is required", 400)
    ok, code = validate_password(new)
    if not ok:
        return _fail(code, "New password does not meet the policy", 400)
    changed, code = _store().reset_password(token, new)
    if not changed:
        return _fail(code, "Recovery token is invalid or expired", 400)
    return _json(True, message="Password reset; please log in again")


# ---------------------------------------------------------------------------
# Admin endpoints (server-side RBAC)
# ---------------------------------------------------------------------------


@phase2_auth_bp.get("/admin/users")
@require_admin
def admin_users(sess: Dict[str, Any]):
    try:
        limit = int(request.args.get("limit", 50))
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        return _fail("invalid_request", "Invalid pagination parameters", 400)
    result = _store().list_users(limit=limit, offset=offset)
    _store().audit(
        "admin_users_listed",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
    )
    return _json(True, data=result)


@phase2_auth_bp.post("/admin/approve/<int:user_id>")
@require_admin
def admin_approve(sess: Dict[str, Any], user_id: int):
    try:
        user = _store().approve_user(user_id)
    except LookupError:
        return _fail("user_not_found", "User not found", 404)
    _store().audit(
        "admin_approve",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
        detail={"target_user_id": user_id},
    )
    return _json(True, data={"user": user}, message="User approved")


@phase2_auth_bp.post("/admin/deactivate/<int:user_id>")
@require_admin
def admin_deactivate(sess: Dict[str, Any], user_id: int):
    if user_id == sess["user"]["id"]:
        return _fail("forbidden_self", "You cannot deactivate your own account", 403)
    try:
        user = _store().deactivate_user(user_id)
    except LookupError:
        return _fail("user_not_found", "User not found", 404)
    _store().audit(
        "admin_deactivate",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
        detail={"target_user_id": user_id},
    )
    return _json(True, data={"user": user}, message="User deactivated and sessions revoked")


@phase2_auth_bp.post("/admin/activate/<int:user_id>")
@require_admin
def admin_activate(sess: Dict[str, Any], user_id: int):
    try:
        user = _store().activate_user(user_id)
    except LookupError:
        return _fail("user_not_found", "User not found", 404)
    _store().audit(
        "admin_activate",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
        detail={"target_user_id": user_id},
    )
    return _json(True, data={"user": user}, message="User activated")


@phase2_auth_bp.post("/admin/permissions/<int:user_id>")
@require_admin
def admin_permissions(sess: Dict[str, Any], user_id: int):
    from .auth import validate_permissions  # local import keeps the module surface small

    data = _body()
    ok, permissions = validate_permissions(data.get("permissions"))
    if not ok:
        return _fail(
            "invalid_permissions", "Permissions list contains unknown entries", 400
        )
    try:
        user = _store().set_permissions(user_id, permissions)
    except LookupError:
        return _fail("user_not_found", "User not found", 404)
    _store().audit(
        "admin_permissions",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
        detail={"target_user_id": user_id, "role_unchanged": True},
    )
    # Role is never accepted from the request body: privilege escalation via
    # this endpoint is impossible.
    return _json(True, data={"user": user}, message="Permissions updated")


@phase2_auth_bp.post("/admin/workloads/<int:user_id>")
@require_admin
def admin_workloads(sess: Dict[str, Any], user_id: int):
    data = _body()
    workloads = data.get("workloads")
    if not isinstance(workloads, list):
        return _fail("invalid_request", "workloads must be a list", 400)
    try:
        user = _store().set_workloads(user_id, workloads)
    except LookupError:
        return _fail("user_not_found", "User not found", 404)
    except ValueError as exc:
        return _fail(str(exc) or "invalid_workloads",
                     "Workload scope could not be updated", 400)
    _store().audit(
        "admin_workloads", "success", user_id=sess["user"]["id"],
        username=sess["user"]["username"], ip=_client_ip(),
        user_agent=_user_agent(),
        detail={"target_user_id": user_id, "count": len(workloads)})
    return _json(True, data={"user": user}, message="Workload scope updated")


# ---------------------------------------------------------------------------
# TOTP endpoints
# ---------------------------------------------------------------------------


@phase2_auth_bp.post("/totp/setup")
@require_auth
def totp_setup(sess: Dict[str, Any]):
    store = _store()
    if sess["user"].get("totp_enabled"):
        current_code = _body().get("current_code")
        if (not isinstance(current_code, str)
                or not store.verify_totp(sess["user"]["id"], current_code)):
            store.audit("mfa_replacement_denied", "failure",
                        user_id=sess["user"]["id"],
                        username=sess["user"]["username"],
                        ip=_client_ip(), user_agent=_user_agent())
            return _fail("invalid_current_code",
                         "A valid current second factor is required", 403)
    secret, codes = store.setup_totp(sess["user"]["id"])
    _store().audit(
        "totp_setup",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
    )
    label = "SCS%20Phase%202%3A" + sess["user"]["username"]
    uri = (
        "otpauth://totp/"
        + label
        + "?secret="
        + secret
        + "&issuer=SCS%20Phase%202&algorithm=SHA1&digits=6&period=30"
    )
    return _json(
        True,
        data={
            "secret": secret,
            "provisioning_uri": uri,
            "recovery_code_count": len(codes),
            "confirmed": False,
        },
        message="Scan the secret, then confirm with POST /totp/verify",
    )


@phase2_auth_bp.post("/totp/verify")
@require_auth
def totp_verify(sess: Dict[str, Any]):
    data = _body()
    code = data.get("code")
    if not isinstance(code, str) or not code.strip():
        return _fail("invalid_request", "A verification code is required", 400)
    store = _store()
    if not store.verify_totp(sess["user"]["id"], code):
        store.audit(
            "totp_verify",
            "failure",
            user_id=sess["user"]["id"],
            username=sess["user"]["username"],
            ip=_client_ip(),
            user_agent=_user_agent(),
        )
        return _fail("invalid_code", "Invalid verification code", 400)
    store.confirm_totp(sess["user"]["id"])
    store.audit(
        "totp_verify",
        "success",
        user_id=sess["user"]["id"],
        username=sess["user"]["username"],
        ip=_client_ip(),
        user_agent=_user_agent(),
        detail={"totp_enabled": True},
    )
    return _json(True, data={"totp_enabled": True}, message="Two-factor authentication enabled")


@phase2_auth_bp.get("/totp/recovery-codes")
@require_auth
def totp_recovery_code_count(sess: Dict[str, Any]):
    """Return only the unused-code count; plaintext codes are never retrievable."""
    count = _store().recovery_code_count(sess["user"]["id"])
    return _json(True, data={"count": count, "retrievable": False})


@phase2_auth_bp.post("/totp/recovery-codes/regenerate")
@require_auth
def totp_recovery_codes_regenerate(sess: Dict[str, Any]):
    try:
        codes = _store().regenerate_recovery_codes(sess["user"]["id"])
    except ValueError as exc:
        return _fail(str(exc) or "regeneration_failed",
                     "Recovery codes could not be regenerated", 400)
    return _json(
        True,
        data={"codes": codes, "count": len(codes)},
        message="Previous recovery codes were invalidated; save these now",
    )


__all__ = ["phase2_auth_bp", "require_auth", "require_admin"]
