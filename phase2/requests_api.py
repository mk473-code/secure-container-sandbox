from __future__ import annotations

import json
import time
from typing import Any

from flask import Blueprint, current_app, jsonify, request, session

from .auth_api import require_admin, require_auth

requests_bp = Blueprint("phase2_requests_bp", __name__, url_prefix="/api/phase2")


def _store():
    return current_app.config["PHASE2_AUTH_STORE"]


def _json(data=None, status=200, error=None, message=None):
    payload = {"ok": error is None, "error": error, "data": data if data is not None else {}, "csrf_token": session.get("csrf")}
    if message:
        payload["message"] = message
    return jsonify(payload), status


def _fail(code, message, status=400):
    return _json(error=code, message=message, status=status)


def _body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _ensure_tables(store):
    # Non-destructive migration: create if missing.
    with store._connection(write=True) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS access_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            requester_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            resource TEXT NOT NULL,
            requested_permission TEXT NOT NULL,
            reason TEXT NOT NULL,
            duration_hours INTEGER,
            status TEXT NOT NULL CHECK (status IN ('pending','approved','partially_approved','rejected','revoked','expired','cancelled')),
            decision_note TEXT,
            decided_by INTEGER REFERENCES users(id),
            decided_at REAL,
            expires_at REAL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_access_requests_user ON access_requests(requester_user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests(status)")
        conn.execute("""CREATE TABLE IF NOT EXISTS support_tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            requester_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            subject TEXT NOT NULL,
            message TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('open','in_progress','answered','closed')),
            admin_reply TEXT,
            replied_by INTEGER REFERENCES users(id),
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_support_tickets_user ON support_tickets(requester_user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_support_tickets_status ON support_tickets(status)")
        # Tracks grants actually applied by request workflow (so we don't remove admin-assigned overlapping grants).
        conn.execute("""CREATE TABLE IF NOT EXISTS access_request_grant_ledger (
            user_id INTEGER NOT NULL,
            permission TEXT NOT NULL,
            resource TEXT NOT NULL,
            created_at REAL NOT NULL,
            PRIMARY KEY (user_id, permission, resource)
        )""")


def _row(r):
    return dict(r) if r is not None else None


def _sync_user_grants(conn, user_id: int, now: float):
    # Preserve admin-assigned grants. Only add active request grants and remove request-managed
    # grants that no longer have ANY active overlapping request. Grants are removable only if they
    # were applied by the request workflow (ledger), preventing removal of overlapping admin-assigned grants.
    active_rows = conn.execute(
        """SELECT requested_permission, resource FROM access_requests
           WHERE requester_user_id=? AND status IN ('approved','partially_approved')
             AND (expires_at IS NULL OR expires_at > ?)""",
        (int(user_id), now)).fetchall()
    active_perms = {str(r["requested_permission"]) for r in active_rows if r["requested_permission"]}
    active_workloads = {str(r["resource"]) for r in active_rows if r["resource"]}

    managed_rows = conn.execute(
        """SELECT requested_permission, resource, status, expires_at FROM access_requests
           WHERE requester_user_id=? AND status IN ('approved','partially_approved','revoked','expired')""",
        (int(user_id),)).fetchall()

    user = conn.execute("SELECT permissions, allowed_workloads FROM users WHERE id=?", (int(user_id),)).fetchone()
    if user is None:
        return
    try:
        current_perms = {str(x) for x in (json.loads(user["permissions"] or "[]")) if str(x)}
    except Exception:
        current_perms = set()
    try:
        current_workloads = {str(x) for x in (json.loads(user["allowed_workloads"] or "[]")) if str(x)}
    except Exception:
        current_workloads = set()

    # Ledger of grants applied by this workflow.
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS access_request_grant_ledger (
            user_id INTEGER NOT NULL, permission TEXT NOT NULL, resource TEXT NOT NULL, created_at REAL NOT NULL,
            PRIMARY KEY (user_id, permission, resource)
        )""")
        ledger_rows = conn.execute("SELECT permission, resource FROM access_request_grant_ledger WHERE user_id=?", (int(user_id),)).fetchall()
        ledger_perms = {str(r["permission"]) for r in ledger_rows if str(r["permission"] or '') not in ('', '__resource_only__')}
        ledger_workloads = {str(r["resource"]) for r in ledger_rows if str(r["resource"] or '') not in ('', '__perm_only__')}
    except Exception:
        # Backward-safe fallback: if ledger missing, behave like before (request-managed only).
        ledger_perms = {str(r["requested_permission"]) for r in managed_rows if r["requested_permission"]}
        ledger_workloads = {str(r["resource"]) for r in managed_rows if r["resource"]}

    inactive_managed_perms = set()
    inactive_managed_workloads = set()
    for r in managed_rows:
        perm = str(r["requested_permission"] or "")
        res = str(r["resource"] or "")
        is_active = (r["status"] in ("approved", "partially_approved")) and (r["expires_at"] is None or float(r["expires_at"]) > now)
        if perm and not is_active and perm not in active_perms and perm in ledger_perms:
            inactive_managed_perms.add(perm)
        if res and not is_active and res not in active_workloads and res in ledger_workloads:
            inactive_managed_workloads.add(res)

    final_perms = (current_perms - inactive_managed_perms) | active_perms
    final_workloads = (current_workloads - inactive_managed_workloads) | active_workloads
    conn.execute("UPDATE users SET permissions=?, allowed_workloads=?, updated_at=? WHERE id=?",
                 (json.dumps(sorted(final_perms)), json.dumps(sorted(final_workloads)), now, int(user_id)))


def _expire(store):
    now = time.time()
    with store._connection(write=True) as conn:
        expired_rows = conn.execute(
            """SELECT DISTINCT requester_user_id FROM access_requests
               WHERE status IN ('approved','partially_approved') AND expires_at IS NOT NULL AND expires_at <= ?""",
            (now,)).fetchall()
        conn.execute(
            """UPDATE access_requests SET status='expired', updated_at=? WHERE status IN ('approved','partially_approved') AND expires_at IS NOT NULL AND expires_at <= ?""",
            (now, now))
        for r in expired_rows:
            _sync_user_grants(conn, int(r["requester_user_id"]), now)


@requests_bp.get("/access-requests")
@require_auth
def list_access_requests(sess):
    store = _store(); _ensure_tables(store); _expire(store)
    status = (request.args.get("status") or "").strip() or None
    q = "SELECT ar.*, u.username AS requester_username FROM access_requests ar JOIN users u ON u.id=ar.requester_user_id"
    args = []
    where = []
    if sess["user"]["role"] != "admin":
        where.append("ar.requester_user_id=?"); args.append(sess["user"]["id"])
    if status:
        where.append("ar.status=?"); args.append(status)
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY ar.id DESC LIMIT 300"
    with store._connection() as conn:
        rows = conn.execute(q, args).fetchall()
    return _json({"items": [_row(r) for r in rows]})


@requests_bp.post("/access-requests")
@require_auth
def create_access_request(sess):
    store = _store(); _ensure_tables(store); _expire(store)
    b = _body()
    resource = str(b.get("resource") or "").strip()
    permission = str(b.get("requested_permission") or b.get("permission") or "").strip()
    reason = str(b.get("reason") or "").strip()
    duration = b.get("duration_hours")
    if not resource or len(resource) > 120:
        return _fail("invalid_resource", "Resource is required")
    if not permission or len(permission) > 120:
        return _fail("invalid_permission", "Permission is required")
    if len(reason) < 5 or len(reason) > 1000:
        return _fail("invalid_reason", "Reason is required")
    duration_hours = None
    if duration not in (None, ""):
        try:
            duration_hours = int(duration)
        except Exception:
            return _fail("invalid_duration", "Duration must be an integer hour value")
        if duration_hours <= 0 or duration_hours > 24*30:
            return _fail("invalid_duration", "Duration must be between 1 and 720 hours")
    now = time.time()
    with store._connection(write=True) as conn:
        dup = conn.execute(
            "SELECT id FROM access_requests WHERE requester_user_id=? AND resource=? AND requested_permission=? AND status='pending'",
            (sess["user"]["id"], resource, permission)).fetchone()
        if dup:
            return _fail("duplicate_pending_request", "A pending request for this resource/permission already exists", 409)
        cur = conn.execute(
            """INSERT INTO access_requests (requester_user_id, resource, requested_permission, reason, duration_hours, status, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
            (sess["user"]["id"], resource, permission, reason, duration_hours, now, now))
        row = conn.execute("SELECT * FROM access_requests WHERE id=?", (int(cur.lastrowid),)).fetchone()
    store.audit("access_request_created", "success", user_id=sess["user"]["id"], username=sess["user"]["username"], detail={"resource": resource, "permission": permission})
    return _json({"request": _row(row)}, status=201, message="Access request submitted")


@requests_bp.post("/access-requests/<int:req_id>/cancel")
@require_auth
def cancel_access_request(sess, req_id: int):
    store = _store(); _ensure_tables(store)
    now = time.time()
    with store._connection(write=True) as conn:
        row = conn.execute("SELECT * FROM access_requests WHERE id=? AND requester_user_id=?", (req_id, sess["user"]["id"])).fetchone()
        if row is None:
            return _fail("not_found", "Request not found", 404)
        if row["status"] != "pending":
            return _fail("invalid_state", "Only pending requests can be cancelled", 409)
        conn.execute("UPDATE access_requests SET status='cancelled', updated_at=? WHERE id=?", (now, req_id))
        row2 = conn.execute("SELECT * FROM access_requests WHERE id=?", (req_id,)).fetchone()
    store.audit("access_request_cancelled", "success", user_id=sess["user"]["id"], username=sess["user"]["username"], detail={"request_id": req_id})
    return _json({"request": _row(row2)}, message="Request cancelled")


@requests_bp.post("/access-requests/<int:req_id>/decision")
@require_admin
def decide_access_request(sess, req_id: int):
    store = _store(); _ensure_tables(store); _expire(store)
    b = _body()
    decision = str(b.get("decision") or "").strip().lower()
    note = str(b.get("note") or b.get("decision_note") or "").strip()[:1000]
    if decision not in ("approved", "partially_approved", "rejected", "revoked"):
        return _fail("invalid_decision", "Invalid decision")
    now = time.time()
    with store._connection(write=True) as conn:
        row = conn.execute("SELECT * FROM access_requests WHERE id=?", (req_id,)).fetchone()
        if row is None:
            return _fail("not_found", "Request not found", 404)
        status = row["status"]
        if decision in ("approved","partially_approved","rejected") and status != "pending":
            return _fail("invalid_state", "Only pending requests can be decided", 409)
        if decision == "revoked" and status not in ("approved","partially_approved"):
            return _fail("invalid_state", "Only active grants can be revoked", 409)
        expires_at = row["expires_at"]
        if decision in ("approved","partially_approved") and row["duration_hours"]:
            expires_at = now + int(row["duration_hours"]) * 3600
        conn.execute(
            """UPDATE access_requests SET status=?, decision_note=?, decided_by=?, decided_at=?, expires_at=?, updated_at=? WHERE id=?""",
            (decision, note, sess["user"]["id"], now, expires_at, now, req_id))
        row2 = conn.execute("SELECT * FROM access_requests WHERE id=?", (req_id,)).fetchone()
        # Record grants applied by request workflow so overlap with admin-assigned grants is preserved.
        # If the user already had the grant before approval, treat it as admin-assigned/preexisting (do not ledger it).
        if decision in ("approved", "partially_approved"):
            urow = conn.execute("SELECT permissions, allowed_workloads FROM users WHERE id=?", (int(row["requester_user_id"]),)).fetchone()
            try:
                existing_perms = {str(x) for x in (json.loads((urow["permissions"] if urow else "[]") or "[]")) if str(x)}
            except Exception:
                existing_perms = set()
            try:
                existing_workloads = {str(x) for x in (json.loads((urow["allowed_workloads"] if urow else "[]") or "[]")) if str(x)}
            except Exception:
                existing_workloads = set()
            perm = str(row["requested_permission"])
            res = str(row["resource"])
            if perm and perm not in existing_perms:
                conn.execute("""INSERT OR IGNORE INTO access_request_grant_ledger(user_id, permission, resource, created_at)
                               VALUES (?, ?, '', ?)""", (int(row["requester_user_id"]), perm, now))
            if res and res not in existing_workloads:
                conn.execute("""INSERT OR IGNORE INTO access_request_grant_ledger(user_id, permission, resource, created_at)
                               VALUES (?, '', ?, ?)""", (int(row["requester_user_id"]), res, now))
        # Apply/recompute least-privilege grants from active requests only (no role escalation).
        _sync_user_grants(conn, int(row["requester_user_id"]), now)
    store.audit("access_request_decision", "success", user_id=sess["user"]["id"], username=sess["user"]["username"],
                detail={"request_id": req_id, "decision": decision, "target_user_id": row["requester_user_id"]})
    return _json({"request": _row(row2)}, message="Request updated")


# Support tickets -----------------------------------------------------------

@requests_bp.get("/support-tickets")
@require_auth
def list_support_tickets(sess):
    store = _store(); _ensure_tables(store)
    status = (request.args.get("status") or "").strip() or None
    q = "SELECT st.*, u.username AS requester_username FROM support_tickets st JOIN users u ON u.id=st.requester_user_id"
    args = []
    where = []
    if sess["user"]["role"] != "admin":
        where.append("st.requester_user_id=?"); args.append(sess["user"]["id"])
    if status:
        where.append("st.status=?"); args.append(status)
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY st.id DESC LIMIT 300"
    with store._connection() as conn:
        rows = conn.execute(q, args).fetchall()
    return _json({"items": [_row(r) for r in rows]})


@requests_bp.post("/support-tickets")
@require_auth
def create_support_ticket(sess):
    store = _store(); _ensure_tables(store)
    b = _body()
    subject = str(b.get("subject") or "").strip()
    message = str(b.get("message") or "").strip()
    if len(subject) < 3 or len(subject) > 160:
        return _fail("invalid_subject", "Subject is required")
    if len(message) < 5 or len(message) > 4000:
        return _fail("invalid_message", "Message is required")
    now = time.time()
    with store._connection(write=True) as conn:
        cur = conn.execute(
            """INSERT INTO support_tickets (requester_user_id, subject, message, status, created_at, updated_at)
                 VALUES (?, ?, ?, 'open', ?, ?)""",
            (sess["user"]["id"], subject, message, now, now))
        row = conn.execute("SELECT * FROM support_tickets WHERE id=?", (int(cur.lastrowid),)).fetchone()
    store.audit("support_ticket_created", "success", user_id=sess["user"]["id"], username=sess["user"]["username"], detail={"ticket_id": row["id"]})
    return _json({"ticket": _row(row)}, status=201, message="Support ticket submitted")


@requests_bp.post("/support-tickets/<int:ticket_id>/reply")
@require_admin
def reply_support_ticket(sess, ticket_id: int):
    store = _store(); _ensure_tables(store)
    b = _body()
    reply = str(b.get("reply") or b.get("admin_reply") or "").strip()
    status = str(b.get("status") or "answered").strip().lower()
    if len(reply) < 1 or len(reply) > 4000:
        return _fail("invalid_reply", "Reply is required")
    if status not in ("open","in_progress","answered","closed"):
        return _fail("invalid_status", "Invalid status")
    now = time.time()
    with store._connection(write=True) as conn:
        row = conn.execute("SELECT * FROM support_tickets WHERE id=?", (ticket_id,)).fetchone()
        if row is None:
            return _fail("not_found", "Ticket not found", 404)
        conn.execute("UPDATE support_tickets SET admin_reply=?, replied_by=?, status=?, updated_at=? WHERE id=?",
                     (reply, sess["user"]["id"], status, now, ticket_id))
        row2 = conn.execute("SELECT * FROM support_tickets WHERE id=?", (ticket_id,)).fetchone()
    store.audit("support_ticket_reply", "success", user_id=sess["user"]["id"], username=sess["user"]["username"], detail={"ticket_id": ticket_id, "status": status})
    return _json({"ticket": _row(row2)}, message="Ticket updated")
