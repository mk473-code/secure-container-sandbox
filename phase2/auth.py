"""SQLite-backed authentication and RBAC store for the Phase 2 site.

Design notes
------------
* All state lives in ``<state_dir>/auth.sqlite3`` where ``state_dir`` is
  ``SCS_PHASE2_STATE_DIR`` when set, otherwise ``monitoring/phase2`` at the
  repository root.  Journal/WAL sidecars and the local encryption key live in
  the same directory, so the whole directory should be gitignored.
* Every SQL statement uses ``?`` placeholders.  No value is ever interpolated
  into SQL text.
* Writes run inside ``BEGIN IMMEDIATE`` transactions guarded by a process-local
  re-entrant lock, so multi-step operations (register, reset, approval, ...) are
  atomic.  Foreign keys are enabled on every connection.
* Passwords are hashed with argon2-cffi's ``PasswordHasher`` (Argon2id).
  Tokens are never stored verbatim: only their SHA-256 digests are persisted.
  TOTP secrets are encrypted at rest with AES-256-GCM (versioned envelope,
  authenticated associated data) using a locally generated 256-bit key that
  is never printed or transmitted. Recovery codes are one-way SHA-256 hashes
  and can only be displayed at creation or authorized regeneration.
* This module never prints or logs secrets.  Audit rows contain identifiers,
  event names, IPs and user agents only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterable, List, Optional, Tuple

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from Crypto.Cipher import AES

# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

ROLES: Tuple[str, ...] = ("user", "admin")
STATUSES: Tuple[str, ...] = ("pending", "active", "suspended")

#: Permissions that can be granted through the admin API.  Roles are immutable
#: through the API (only the bootstrap CLI can create an admin), so granting a
#: permission can never escalate a user into the admin role.
ALL_PERMISSIONS = frozenset(
    {
        "metrics:read",
        "alerts:read",
        "alerts:write",
        "incidents:read",
        "incidents:write",
        "audit:read",
        "users:read",
        "users:write",
        "system:configure",
    }
)

MAX_FAILED_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 15 * 60
LOCKOUT_SECONDS = 15 * 60
SESSION_TTL_SECONDS = 8 * 60 * 60
MFA_CHALLENGE_TTL_SECONDS = 5 * 60
RESET_TOKEN_TTL_SECONDS = 60 * 60
TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1
RECOVERY_CODE_COUNT = 10

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
MAX_DISPLAY_NAME_LENGTH = 80

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_STATE_DIR = os.path.join(_REPO_ROOT, "monitoring", "phase2")

_hasher = PasswordHasher()
_write_lock = threading.RLock()

# Session signing secret: environment value when supplied, otherwise an
# in-process random value.  It is never printed or persisted.
_ephemeral_secret: Optional[str] = None


def get_session_secret() -> str:
    """Return the secret used to sign Flask session cookies.

    Precedence: ``SCS_PHASE2_SECRET_KEY``, then the gitignored local file
    ``<state_dir>/.session-key``, then a per-process random value. The local
    file is generated with restrictive permissions and is never printed.
    """
    global _ephemeral_secret
    configured = os.getenv("SCS_PHASE2_SECRET_KEY")
    if configured:
        return configured
    if _ephemeral_secret is None:
        state_dir = default_state_dir()
        key_path = os.path.join(state_dir, ".session-key")
        try:
            with open(key_path, encoding="utf-8") as handle:
                stored = handle.read().strip()
            if len(stored) >= 64:
                _ephemeral_secret = stored
                return _ephemeral_secret
        except (OSError, ValueError):
            pass
        os.makedirs(state_dir, exist_ok=True)
        generated = secrets.token_hex(32)
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(generated + "\n")
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
            _ephemeral_secret = generated
        except FileExistsError:
            with open(key_path, encoding="utf-8") as handle:
                _ephemeral_secret = handle.read().strip()
    return _ephemeral_secret


def default_state_dir() -> str:
    """Resolve the directory that holds all Phase 2 auth state."""
    configured = os.getenv("SCS_PHASE2_STATE_DIR")
    if configured:
        return os.path.abspath(configured)
    return _DEFAULT_STATE_DIR


_default_store: Optional["AuthStore"] = None
_default_store_lock = threading.Lock()


def get_default_store() -> "AuthStore":
    """Lazily create the process-wide default store (never at import time)."""
    global _default_store
    if _default_store is None:
        with _default_store_lock:
            if _default_store is None:
                _default_store = AuthStore()
    return _default_store


# ---------------------------------------------------------------------------
# Validation and primitive helpers
# ---------------------------------------------------------------------------

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def validate_username(username: Any) -> bool:
    return isinstance(username, str) and bool(_USERNAME_RE.fullmatch(username.strip()))


def validate_email(email: Any) -> bool:
    return (
        isinstance(email, str)
        and len(email) <= 254
        and bool(_EMAIL_RE.fullmatch(email.strip()))
    )


def validate_display_name(value: Any) -> Tuple[bool, str]:
    """Validate an optional display name (max 80 printable characters)."""
    if not isinstance(value, str):
        return False, "invalid_display_name"
    if len(value) > MAX_DISPLAY_NAME_LENGTH or not all(ch.isprintable() for ch in value):
        return False, "invalid_display_name"
    return True, ""


def validate_password(password: Any, username: Optional[str] = None) -> Tuple[bool, str]:
    """Check password policy.  Returns ``(ok, error_code)``."""
    if not isinstance(password, str):
        return False, "weak_password"
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        return False, "weak_password"
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return False, "weak_password"
    if username and username.strip().lower() in password.lower():
        return False, "weak_password"
    return True, ""


def validate_permissions(value: Any) -> Tuple[bool, List[str]]:
    """Validate and normalize a permission list from an API request."""
    if not isinstance(value, list):
        return False, []
    cleaned: List[str] = []
    for item in value:
        if not isinstance(item, str) or item not in ALL_PERMISSIONS:
            return False, []
        if item not in cleaned:
            cleaned.append(item)
    return True, cleaned


def hash_token(token: str) -> str:
    """Digest a bearer/recovery/reset token for storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _b32_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, at_time: Optional[float] = None, step: int = TOTP_STEP_SECONDS) -> str:
    """Generate an RFC 6238 TOTP code (SHA-1, 6 digits, 30-second step)."""
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((time.time() if at_time is None else at_time) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> List[str]:
    """Return high-entropy, human-typeable one-time recovery codes."""
    return [
        "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(16))
        for _ in range(count)
    ]


# ---------------------------------------------------------------------------
# AuthStore
# ---------------------------------------------------------------------------


class AuthStore:
    """SQLite-backed user, session, recovery and authentication-audit store."""

    def __init__(self, state_dir: Optional[str] = None) -> None:
        self.state_dir = os.path.abspath(state_dir or default_state_dir())
        os.makedirs(self.state_dir, exist_ok=True)
        self.db_path = os.path.join(self.state_dir, "auth.sqlite3")
        self._key_path = os.path.join(self.state_dir, ".auth-key")
        self._key = self._load_or_create_key()
        self._init_db()

    # -- key management / encryption ----------------------------------------

    def _load_or_create_key(self) -> bytes:
        try:
            with open(self._key_path, "rb") as handle:
                key = handle.read()
            if len(key) == 32:
                return key
        except FileNotFoundError:
            pass
        key = secrets.token_bytes(32)
        try:
            fd = os.open(self._key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(key)
            try:
                os.chmod(self._key_path, 0o600)
            except OSError:
                pass  # Windows may not implement POSIX mode bits.
        except FileExistsError:
            with open(self._key_path, "rb") as handle:
                key = handle.read()
        if len(key) != 32:
            raise RuntimeError("Phase 2 encryption key is invalid")
        return key

    _ENCRYPTION_VERSION = "v1"
    _AAD = b"scs-phase2-auth-v1"

    def _encrypt(self, plaintext: str) -> str:
        """Encrypt with AES-256-GCM; return a versioned authenticated envelope."""
        nonce = secrets.token_bytes(12)
        cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce)
        cipher.update(self._AAD)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
        payload = base64.urlsafe_b64encode(nonce + tag + ciphertext).decode("ascii")
        return self._ENCRYPTION_VERSION + "." + payload

    def _decrypt(self, blob: str) -> str:
        try:
            version, payload = str(blob).split(".", 1)
            if version != self._ENCRYPTION_VERSION:
                raise ValueError("unsupported encryption version")
            raw = base64.urlsafe_b64decode(payload.encode("ascii"))
            nonce, tag, ciphertext = raw[:12], raw[12:28], raw[28:]
            if len(nonce) != 12 or len(tag) != 16:
                raise ValueError("invalid encrypted envelope")
            cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce)
            cipher.update(self._AAD)
            return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")
        except Exception as exc:  # noqa: BLE001 - never leak cipher details
            raise ValueError("stored secret could not be decrypted") from exc

    # -- connection / transaction helpers ------------------------------------

    @contextmanager
    def _connection(self, write: bool = False):
        """Yield a connection; writes are serialized and atomic."""
        if write:
            lock = _write_lock
        else:
            lock = _write_lock  # sqlite itself allows concurrent readers
        with lock:
            conn = sqlite3.connect(self.db_path, timeout=10.0)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA busy_timeout = 10000")
                if write:
                    conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_db(self) -> None:
        statements = (
            """CREATE TABLE IF NOT EXISTS users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                   email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                   display_name TEXT,
                   password_hash TEXT NOT NULL,
                   role TEXT NOT NULL CHECK (role IN ('user','admin')),
                   status TEXT NOT NULL CHECK (status IN ('pending','active','suspended')),
                   permissions TEXT NOT NULL DEFAULT '[]',
                   allowed_workloads TEXT NOT NULL DEFAULT '[]',
                   failed_attempts INTEGER NOT NULL DEFAULT 0,
                   locked_until REAL,
                   totp_secret TEXT,
                   totp_confirmed INTEGER NOT NULL DEFAULT 0,
                   created_at REAL NOT NULL,
                   updated_at REAL NOT NULL,
                   last_login_at REAL
               )""",
            """CREATE TABLE IF NOT EXISTS sessions (
                   token_hash TEXT PRIMARY KEY,
                   user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   csrf_token TEXT NOT NULL,
                   created_at REAL NOT NULL,
                   expires_at REAL NOT NULL,
                   revoked_at REAL,
                   last_seen_at REAL,
                   ip TEXT,
                   user_agent TEXT
               )""",
            "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
            """CREATE TABLE IF NOT EXISTS login_attempts (
                   key TEXT PRIMARY KEY,
                   window_start REAL NOT NULL,
                   count INTEGER NOT NULL,
                   updated_at REAL NOT NULL
               )""",
            """CREATE TABLE IF NOT EXISTS reset_tokens (
                   token_hash TEXT PRIMARY KEY,
                   user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   created_at REAL NOT NULL,
                   expires_at REAL NOT NULL,
                   used_at REAL
               )""",
            "CREATE INDEX IF NOT EXISTS idx_reset_user ON reset_tokens(user_id)",
            """CREATE TABLE IF NOT EXISTS recovery_codes (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   code_enc TEXT NOT NULL,
                   created_at REAL NOT NULL,
                   used_at REAL
               )""",
            "CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id)",
            """CREATE TABLE IF NOT EXISTS mfa_challenges (
                   token_hash TEXT PRIMARY KEY,
                   user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   created_at REAL NOT NULL,
                   expires_at REAL NOT NULL
               )""",
            """CREATE TABLE IF NOT EXISTS audit_log (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts REAL NOT NULL,
                   user_id INTEGER,
                   username TEXT,
                   event TEXT NOT NULL,
                   outcome TEXT NOT NULL CHECK (outcome IN ('success','failure')),
                   ip TEXT,
                   user_agent TEXT,
                   detail TEXT
               )""",
            "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)",
            """CREATE TABLE IF NOT EXISTS access_requests (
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
               )""",
            "CREATE INDEX IF NOT EXISTS idx_access_requests_user ON access_requests(requester_user_id)",
            "CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests(status)",
            """CREATE TABLE IF NOT EXISTS support_tickets (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   requester_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   subject TEXT NOT NULL,
                   message TEXT NOT NULL,
                   status TEXT NOT NULL CHECK (status IN ('open','in_progress','answered','closed')),
                   admin_reply TEXT,
                   replied_by INTEGER REFERENCES users(id),
                   created_at REAL NOT NULL,
                   updated_at REAL NOT NULL
               )""",
            "CREATE INDEX IF NOT EXISTS idx_support_tickets_user ON support_tickets(requester_user_id)",
            "CREATE INDEX IF NOT EXISTS idx_support_tickets_status ON support_tickets(status)",
        )
        with self._connection(write=True) as conn:
            for statement in statements:
                conn.execute(statement)
            # Low-risk forward migration: databases created before the profile
            # feature simply gain a nullable column.  No rebuild or data copy.
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
            if "display_name" not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN display_name TEXT")
            if "allowed_workloads" not in columns:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN allowed_workloads TEXT NOT NULL DEFAULT '[]'")

    # -- row conversion ------------------------------------------------------

    @staticmethod
    def _public_user(row: sqlite3.Row) -> Dict[str, Any]:
        """Build a JSON-safe user view that cannot leak hashes or secrets."""
        try:
            permissions = json.loads(row["permissions"])
            if not isinstance(permissions, list):
                permissions = []
        except (ValueError, TypeError):
            permissions = []
        try:
            workloads = json.loads(row["allowed_workloads"])
            if not isinstance(workloads, list):
                workloads = []
        except (ValueError, TypeError, IndexError):
            workloads = []
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "display_name": (row["display_name"] or ""
                             if "display_name" in row.keys() else ""),
            "role": row["role"],
            "status": row["status"],
            "permissions": permissions,
            "allowed_workloads": workloads,
            "totp_enabled": bool(row["totp_confirmed"]),
            "created_at": row["created_at"],
            "last_login_at": row["last_login_at"],
        }

    # -- audit ---------------------------------------------------------------

    def _audit(
        self,
        conn: sqlite3.Connection,
        event: str,
        outcome: str,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
        ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
    ) -> None:
        # ``detail`` is caller-controlled but must never carry secrets; the API
        # layer only passes event metadata such as role or target user id.
        safe_detail = None
        if detail is not None:
            safe_detail = json.dumps(detail, sort_keys=True, default=str)[:2000]
        conn.execute(
            "INSERT INTO audit_log (ts, user_id, username, event, outcome, ip, "
            "user_agent, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (time.time(), user_id, username, event, outcome, ip, user_agent, safe_detail),
        )

    def audit(
        self,
        event: str,
        outcome: str,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
        ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self._connection(write=True) as conn:
            self._audit(conn, event, outcome, user_id, username, ip, user_agent, detail)

    def list_audit(self, limit: int = 200) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    # -- user lookup ---------------------------------------------------------

    def _user_row(self, conn: sqlite3.Connection, user_id: int) -> Optional[sqlite3.Row]:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def get_user(self, user_id: int) -> Optional[Dict[str, Any]]:
        with self._connection() as conn:
            row = self._user_row(conn, int(user_id))
            return self._public_user(row) if row else None

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
            ).fetchone()
            return self._public_user(row) if row else None

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)
            ).fetchone()
            return self._public_user(row) if row else None

    def list_users(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._connection() as conn:
            total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            rows = conn.execute(
                "SELECT * FROM users ORDER BY id ASC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
        return {"count": total, "users": [self._public_user(row) for row in rows]}

    # -- user creation -------------------------------------------------------

    def register_user(self, username: str, email: str, password: str) -> Dict[str, Any]:
        """Create a pending, unprivileged user.  Raises ``ValueError`` on error."""
        if not validate_username(username):
            raise ValueError("invalid_username")
        if not validate_email(email):
            raise ValueError("invalid_email")
        ok, code = validate_password(password, username)
        if not ok:
            raise ValueError(code)
        now = time.time()
        try:
            with self._connection(write=True) as conn:
                cursor = conn.execute(
                    "INSERT INTO users (username, email, password_hash, role, status, "
                    "permissions, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        username.strip(),
                        email.strip().lower(),
                        self._hash_password(password),
                        "user",
                        "pending",
                        "[]",
                        now,
                        now,
                    ),
                )
                user_id = int(cursor.lastrowid)
                self._audit(
                    conn,
                    "registration",
                    "success",
                    user_id=user_id,
                    username=username.strip(),
                    detail={"status": "pending", "role": "user"},
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("user_exists") from exc
        return self.get_user(user_id)

    def create_admin(
        self, username: str, email: str, password: str
    ) -> Tuple[Dict[str, Any], str]:
        """Create an approved admin plus an initial TOTP secret (bootstrap only).

        This is deliberately not exposed through the HTTP API.  Returns the
        public user view and the one-time TOTP secret, which the caller must
        show to the operator exactly once.
        """
        if not validate_username(username):
            raise ValueError("invalid_username")
        if not validate_email(email):
            raise ValueError("invalid_email")
        ok, code = validate_password(password, username)
        if not ok:
            raise ValueError(code)
        now = time.time()
        secret = _b32_secret()
        codes = generate_recovery_codes()
        try:
            with self._connection(write=True) as conn:
                cursor = conn.execute(
                    "INSERT INTO users (username, email, password_hash, role, status, "
                    "permissions, totp_secret, totp_confirmed, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        username.strip(),
                        email.strip().lower(),
                        self._hash_password(password),
                        "admin",
                        "active",
                        "[]",
                        self._encrypt(secret),
                        0,
                        now,
                        now,
                    ),
                )
                user_id = int(cursor.lastrowid)
                self._store_recovery_codes(conn, user_id, codes, now)
                self._audit(
                    conn,
                    "admin_bootstrap",
                    "success",
                    user_id=user_id,
                    username=username.strip(),
                    detail={"role": "admin", "status": "active"},
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("user_exists") from exc
        return self.get_user(user_id), secret

    @staticmethod
    def _hash_password(password: str) -> str:
        return _hasher.hash(password)

    def verify_password(self, user_id: int, password: str) -> bool:
        with self._connection() as conn:
            row = self._user_row(conn, int(user_id))
        if row is None:
            return False
        return self._check_password_hash(row["password_hash"], password)

    @staticmethod
    def _check_password_hash(stored: str, password: str) -> bool:
        try:
            return _hasher.verify(stored, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    # -- profile updates ------------------------------------------------------

    def update_profile(
        self,
        user_id: int,
        *,
        email: Optional[str] = None,
        display_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Update only ``email`` and/or ``display_name`` for a user.

        ``display_name=None`` means "leave unchanged"; pass ``""`` to clear it.
        Role, status and permissions are not accepted by this method, so it
        cannot be used to escalate privileges.  Every call is atomic and
        produces a ``profile_updated`` audit record.  Returns the public user
        view (never password hashes or secrets).
        """
        new_email: Optional[str] = None
        if email is not None:
            if not validate_email(email):
                raise ValueError("invalid_email")
            new_email = email.strip().lower()
        if display_name is not None:
            ok, code = validate_display_name(display_name)
            if not ok:
                raise ValueError(code)

        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                raise LookupError("user_not_found")
            now = time.time()
            if new_email is not None:
                try:
                    conn.execute(
                        "UPDATE users SET email = ?, updated_at = ? WHERE id = ?",
                        (new_email, now, int(user_id)),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ValueError("email_in_use") from exc
            if display_name is not None:
                conn.execute(
                    "UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?",
                    (display_name, now, int(user_id)),
                )
            if new_email is None and display_name is None:
                conn.execute(
                    "UPDATE users SET updated_at = ? WHERE id = ?", (now, int(user_id))
                )
            self._audit(
                conn,
                "profile_updated",
                "success",
                user_id=int(user_id),
                username=row["username"],
                detail={
                    "fields": sorted(
                        name
                        for name, value in (
                            ("email", new_email),
                            ("display_name", display_name),
                        )
                        if value is not None
                    )
                },
            )
        return self.get_user(user_id)

    # -- user lifecycle / RBAC ------------------------------------------------

    def approve_user(self, user_id: int) -> Dict[str, Any]:
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                raise LookupError("user_not_found")
            conn.execute(
                "UPDATE users SET status = 'active', updated_at = ? WHERE id = ?",
                (time.time(), int(user_id)),
            )
            self._audit(
                conn,
                "user_approved",
                "success",
                user_id=int(user_id),
                username=row["username"],
            )
        return self.get_user(user_id)

    def deactivate_user(self, user_id: int) -> Dict[str, Any]:
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                raise LookupError("user_not_found")
            now = time.time()
            conn.execute(
                "UPDATE users SET status = 'suspended', updated_at = ? WHERE id = ?",
                (now, int(user_id)),
            )
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (now, int(user_id)),
            )
            self._audit(
                conn,
                "user_deactivated",
                "success",
                user_id=int(user_id),
                username=row["username"],
            )
        return self.get_user(user_id)

    def activate_user(self, user_id: int) -> Dict[str, Any]:
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                raise LookupError("user_not_found")
            conn.execute(
                "UPDATE users SET status = 'active', updated_at = ? WHERE id = ?",
                (time.time(), int(user_id)),
            )
            self._audit(
                conn,
                "user_activated",
                "success",
                user_id=int(user_id),
                username=row["username"],
            )
        return self.get_user(user_id)

    def set_permissions(self, user_id: int, permissions: Iterable[str]) -> Dict[str, Any]:
        ok, cleaned = validate_permissions(list(permissions))
        if not ok:
            raise ValueError("invalid_permissions")
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                raise LookupError("user_not_found")
            conn.execute(
                "UPDATE users SET permissions = ?, updated_at = ? WHERE id = ?",
                (json.dumps(cleaned), time.time(), int(user_id)),
            )
            self._audit(
                conn,
                "permissions_updated",
                "success",
                user_id=int(user_id),
                username=row["username"],
                detail={"permissions": cleaned},
            )
        return self.get_user(user_id)

    def set_workloads(self, user_id: int, workloads: Iterable[str]) -> Dict[str, Any]:
        """Set the explicit workload scope for a non-admin user."""
        cleaned: List[str] = []
        for item in workloads or []:
            if (not isinstance(item, str) or len(item) > 120 or not item.strip()):
                raise ValueError("invalid_workloads")
            if item not in cleaned:
                cleaned.append(item)
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                raise LookupError("user_not_found")
            if row["role"] == "admin":
                raise ValueError("admin_scope_not_applicable")
            conn.execute(
                "UPDATE users SET allowed_workloads = ?, updated_at = ? WHERE id = ?",
                (json.dumps(cleaned), time.time(), int(user_id)),
            )
            self._audit(conn, "workloads_updated", "success",
                        user_id=int(user_id), username=row["username"],
                        detail={"count": len(cleaned)})
        return self.get_user(user_id)

    @staticmethod
    def has_permission(user: Dict[str, Any], permission: str) -> bool:
        """Admin role implies every permission; other roles use explicit grants."""
        if user.get("role") == "admin":
            return True
        return permission in (user.get("permissions") or [])

    # -- login throttling / lockout ------------------------------------------

    def is_rate_limited(self, ip: str, username: Optional[str] = None) -> bool:
        keys = ["ip:" + (ip or "unknown")]
        if username:
            keys.append("user:" + username.strip().lower())
        now = time.time()
        with self._connection() as conn:
            for key in keys:
                row = conn.execute(
                    "SELECT count, window_start FROM login_attempts WHERE key = ?", (key,)
                ).fetchone()
                if (
                    row
                    and row["count"] >= MAX_FAILED_ATTEMPTS
                    and row["window_start"] > now - LOGIN_WINDOW_SECONDS
                ):
                    return True
        return False

    def is_locked(self, username: str) -> bool:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT locked_until FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
        return bool(row and row["locked_until"] and row["locked_until"] > time.time())

    def record_failed_login(self, username: str, ip: str) -> None:
        """Atomically bump IP/user windows and the account's consecutive failures."""
        now = time.time()
        threshold = now - LOGIN_WINDOW_SECONDS
        keys = ["ip:" + (ip or "unknown")]
        if username:
            keys.append("user:" + username.strip().lower())
        with self._connection(write=True) as conn:
            for key in keys:
                conn.execute(
                    "INSERT INTO login_attempts (key, window_start, count, updated_at) "
                    "VALUES (?, ?, 1, ?) "
                    "ON CONFLICT(key) DO UPDATE SET "
                    "count = CASE WHEN login_attempts.window_start <= ? THEN 1 "
                    "            ELSE login_attempts.count + 1 END, "
                    "window_start = CASE WHEN login_attempts.window_start <= ? "
                    "                    THEN excluded.window_start "
                    "                    ELSE login_attempts.window_start END, "
                    "updated_at = excluded.updated_at",
                    (key, now, now, threshold, threshold),
                )
            row = conn.execute(
                "SELECT id, failed_attempts FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if row is not None:
                attempts = int(row["failed_attempts"]) + 1
                locked_until = (
                    now + LOCKOUT_SECONDS if attempts >= MAX_FAILED_ATTEMPTS else None
                )
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, locked_until, row["id"]),
                )

    def clear_login_failures(self, username: str, ip: str) -> None:
        now = time.time()
        keys = ["ip:" + (ip or "unknown")]
        if username:
            keys.append("user:" + username.strip().lower())
        with self._connection(write=True) as conn:
            for key in keys:
                conn.execute("DELETE FROM login_attempts WHERE key = ?", (key,))
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, "
                "last_login_at = ?, updated_at = ? "
                "WHERE username = ? COLLATE NOCASE",
                (now, now, username),
            )

    # -- sessions -------------------------------------------------------------

    def create_session(
        self,
        user_id: int,
        csrf_token: str,
        ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        ttl_seconds: int = SESSION_TTL_SECONDS,
    ) -> Dict[str, Any]:
        token = secrets.token_urlsafe(32)
        now = time.time()
        expires_at = now + ttl_seconds
        with self._connection(write=True) as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, "
                "expires_at, revoked_at, last_seen_at, ip, user_agent) "
                "VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?)",
                (
                    hash_token(token),
                    int(user_id),
                    hash_token(csrf_token),
                    now,
                    expires_at,
                    now,
                    ip or "",
                    (user_agent or "")[:500],
                ),
            )
            conn.execute(
                "UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?",
                (now, now, int(user_id)),
            )
        return {"token": token, "csrf_token": csrf_token, "expires_at": expires_at}

    def get_session(self, token: Optional[str]) -> Optional[Dict[str, Any]]:
        if not token or not isinstance(token, str):
            return None
        with self._connection() as conn:
            row = conn.execute(
                "SELECT s.*, u.username, u.email, u.display_name, u.role, u.status, "
                "u.permissions, u.allowed_workloads, u.totp_confirmed, "
                "u.created_at AS user_created_at, "
                "u.last_login_at AS user_last_login_at "
                "FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?",
                (hash_token(token), time.time()),
            ).fetchone()
        if row is None:
            return None
        user = self._public_user(
            {
                "id": row["user_id"],
                "username": row["username"],
                "email": row["email"],
                "display_name": row["display_name"],
                "role": row["role"],
                "status": row["status"],
                "permissions": row["permissions"],
                "allowed_workloads": row["allowed_workloads"],
                "totp_confirmed": row["totp_confirmed"],
                "created_at": row["user_created_at"],
                "last_login_at": row["user_last_login_at"],
            }
        )
        return {
            "token_hash": row["token_hash"],
            "user": user,
            # SHA-256 digest of the CSRF token; the plaintext is only held in
            # the signed session cookie and in the JSON response.
            "csrf_token": row["csrf_token"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }

    def revoke_session(self, token: str) -> bool:
        with self._connection(write=True) as conn:
            cursor = conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? "
                "AND revoked_at IS NULL",
                (time.time(), hash_token(token)),
            )
            return cursor.rowcount > 0

    def revoke_session_hash(self, token_hash: str) -> bool:
        """Revoke a session when the caller already holds its stored digest."""
        with self._connection(write=True) as conn:
            cursor = conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? "
                "AND revoked_at IS NULL",
                (time.time(), token_hash),
            )
            return cursor.rowcount > 0

    def revoke_all_sessions(self, user_id: int, keep_token_hash: Optional[str] = None) -> int:
        now = time.time()
        with self._connection(write=True) as conn:
            if keep_token_hash:
                cursor = conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? "
                    "AND token_hash <> ? AND revoked_at IS NULL",
                    (now, int(user_id), keep_token_hash),
                )
            else:
                cursor = conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? "
                    "AND revoked_at IS NULL",
                    (now, int(user_id)),
                )
            return cursor.rowcount

    def rotate_session_csrf(self, token_hash: str, csrf_token: str) -> bool:
        with self._connection(write=True) as conn:
            cursor = conn.execute(
                "UPDATE sessions SET csrf_token = ? WHERE token_hash = ? "
                "AND revoked_at IS NULL",
                (hash_token(csrf_token), token_hash),
            )
            return cursor.rowcount > 0

    # -- password change / recovery ------------------------------------------

    def change_password(
        self,
        user_id: int,
        current_password: str,
        new_password: str,
        keep_token_hash: Optional[str] = None,
    ) -> Tuple[bool, str]:
        ok, code = validate_password(new_password)
        if not ok:
            return False, code
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                return False, "unauthorized"
            if not self._check_password_hash(row["password_hash"], current_password):
                self._audit(
                    conn,
                    "password_change",
                    "failure",
                    user_id=int(user_id),
                    username=row["username"],
                )
                return False, "invalid_password"
            now = time.time()
            conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, "
                "locked_until = NULL, updated_at = ? WHERE id = ?",
                (self._hash_password(new_password), now, int(user_id)),
            )
            self.revoke_all_sessions_in_conn(conn, int(user_id), keep_token_hash)
            self._audit(
                conn,
                "password_change",
                "success",
                user_id=int(user_id),
                username=row["username"],
            )
        return True, ""

    def revoke_all_sessions_in_conn(
        self, conn: sqlite3.Connection, user_id: int, keep_token_hash: Optional[str] = None
    ) -> None:
        now = time.time()
        if keep_token_hash:
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? "
                "AND token_hash <> ? AND revoked_at IS NULL",
                (now, int(user_id), keep_token_hash),
            )
        else:
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? "
                "AND revoked_at IS NULL",
                (now, int(user_id)),
            )

    def request_reset(self, email: str) -> Optional[str]:
        """Create a password-recovery token; returns the raw token to the caller.

        The HTTP endpoint deliberately discards the return value so a response
        can never disclose it.  Tests and out-of-band recovery tooling call this
        method directly.
        """
        with self._connection(write=True) as conn:
            row = conn.execute(
                "SELECT id, username FROM users WHERE email = ? COLLATE NOCASE", (email,)
            ).fetchone()
            now = time.time()
            if row is None:
                self._audit(conn, "password_reset_requested", "failure", ip=None)
                return None
            conn.execute(
                "DELETE FROM reset_tokens WHERE user_id = ?", (row["id"],)
            )
            token = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO reset_tokens (token_hash, user_id, created_at, expires_at, "
                "used_at) VALUES (?, ?, ?, ?, NULL)",
                (hash_token(token), row["id"], now, now + RESET_TOKEN_TTL_SECONDS),
            )
            self._audit(
                conn,
                "password_reset_requested",
                "success",
                user_id=row["id"],
                username=row["username"],
            )
        return token

    def revoke_reset_tokens(self, user_id: int) -> None:
        """Discard recovery tokens that could not be delivered out of band."""
        with self._connection(write=True) as conn:
            conn.execute(
                "DELETE FROM reset_tokens WHERE user_id = ?", (int(user_id),)
            )
            self._audit(
                conn, "password_reset_delivery_failed", "failure",
                user_id=int(user_id),
            )

    def reset_password(self, token: str, new_password: str) -> Tuple[bool, str]:
        ok, code = validate_password(new_password)
        if not ok:
            return False, code
        if not token or not isinstance(token, str):
            return False, "invalid_token"
        with self._connection(write=True) as conn:
            row = conn.execute(
                "SELECT r.user_id, u.username FROM reset_tokens r "
                "JOIN users u ON u.id = r.user_id "
                "WHERE r.token_hash = ? AND r.used_at IS NULL AND r.expires_at > ?",
                (hash_token(token), time.time()),
            ).fetchone()
            if row is None:
                self._audit(conn, "password_reset", "failure")
                return False, "invalid_token"
            now = time.time()
            conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, "
                "locked_until = NULL, updated_at = ? WHERE id = ?",
                (self._hash_password(new_password), now, row["user_id"]),
            )
            conn.execute(
                "UPDATE reset_tokens SET used_at = ? WHERE token_hash = ?",
                (now, hash_token(token)),
            )
            self.revoke_all_sessions_in_conn(conn, row["user_id"])
            self._audit(
                conn,
                "password_reset",
                "success",
                user_id=row["user_id"],
                username=row["username"],
            )
        return True, ""

    # -- MFA challenge, TOTP and recovery codes ------------------------------

    def create_mfa_challenge(self, user_id: int) -> str:
        token = secrets.token_urlsafe(24)
        now = time.time()
        with self._connection(write=True) as conn:
            conn.execute(
                "INSERT INTO mfa_challenges (token_hash, user_id, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (hash_token(token), int(user_id), now, now + MFA_CHALLENGE_TTL_SECONDS),
            )
        return token

    def get_mfa_challenge(self, token: str) -> Optional[int]:
        if not token or not isinstance(token, str):
            return None
        with self._connection() as conn:
            row = conn.execute(
                "SELECT user_id FROM mfa_challenges WHERE token_hash = ? "
                "AND expires_at > ?",
                (hash_token(token), time.time()),
            ).fetchone()
        return int(row["user_id"]) if row else None

    def consume_mfa_challenge(self, token: str) -> Optional[int]:
        user_id = self.get_mfa_challenge(token)
        if user_id is None:
            return None
        with self._connection(write=True) as conn:
            conn.execute(
                "DELETE FROM mfa_challenges WHERE token_hash = ?", (hash_token(token),)
            )
        return user_id

    def _store_recovery_codes(
        self, conn: sqlite3.Connection, user_id: int, codes: List[str], now: float
    ) -> None:
        conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
        for code in codes:
            # One-way digest only; the plaintext is returned exactly once to
            # the caller at creation/regeneration time.
            conn.execute(
                "INSERT INTO recovery_codes (user_id, code_enc, created_at, used_at) "
                "VALUES (?, ?, ?, NULL)",
                (user_id, hash_token(code.strip().upper().replace("-", "")), now),
            )

    def setup_totp(self, user_id: int) -> Tuple[str, List[str]]:
        """Generate a new TOTP secret and recovery codes; returns both once."""
        secret = _b32_secret()
        codes = generate_recovery_codes()
        with self._connection(write=True) as conn:
            conn.execute(
                "UPDATE users SET totp_secret = ?, totp_confirmed = 0, updated_at = ? "
                "WHERE id = ?",
                (self._encrypt(secret), time.time(), int(user_id)),
            )
            self._store_recovery_codes(conn, int(user_id), codes, time.time())
        return secret, codes

    def confirm_totp(self, user_id: int) -> None:
        with self._connection(write=True) as conn:
            conn.execute(
                "UPDATE users SET totp_confirmed = 1, updated_at = ? WHERE id = ?",
                (time.time(), int(user_id)),
            )

    def totp_enabled(self, user_id: int) -> bool:
        with self._connection() as conn:
            row = self._user_row(conn, int(user_id))
        return bool(row and row["totp_confirmed"] and row["totp_secret"])

    def _verify_totp_value(self, secret: str, code: str) -> bool:
        normalized = code.strip().replace(" ", "").replace("-", "")
        if not normalized.isdigit() or len(normalized) != TOTP_DIGITS:
            return False
        now = time.time()
        for offset in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
            expected = totp_code(secret, now + offset * TOTP_STEP_SECONDS)
            if hmac.compare_digest(expected, normalized):
                return True
        return False

    def _consume_recovery_code(self, conn: sqlite3.Connection, user_id: int, code: str) -> bool:
        normalized = code.strip().upper().replace("-", "")
        rows = conn.execute(
            "SELECT id, code_enc FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
            (user_id,),
        ).fetchall()
        digest = hash_token(normalized)
        for row in rows:
            stored = str(row["code_enc"] or "")
            if not hmac.compare_digest(digest, stored):
                continue
            # Atomic single-use consumption: only the row that is still
            # unused and matches wins.
            cursor = conn.execute(
                "UPDATE recovery_codes SET used_at = ? WHERE id = ? "
                "AND used_at IS NULL",
                (time.time(), row["id"]),
            )
            if cursor.rowcount == 1:
                return True
        return False

    def verify_totp(self, user_id: int, code: str) -> bool:
        """Verify a TOTP code or consume an unused recovery code."""
        if not isinstance(code, str) or not code.strip():
            return False
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None or not row["totp_secret"]:
                return False
            try:
                secret = self._decrypt(row["totp_secret"])
            except ValueError:
                return False
            if self._verify_totp_value(secret, code):
                return True
            return self._consume_recovery_code(conn, int(user_id), code)

    def regenerate_recovery_codes(self, user_id: int,
                                  require_confirmed: bool = True) -> List[str]:
        """Issue new one-time codes, invalidating all previous codes.

        Plaintext codes are returned only by this call; storage holds digests.
        """
        codes = generate_recovery_codes()
        with self._connection(write=True) as conn:
            row = self._user_row(conn, int(user_id))
            if row is None:
                raise LookupError("user_not_found")
            if require_confirmed and not row["totp_confirmed"]:
                raise ValueError("mfa_not_confirmed")
            self._store_recovery_codes(conn, int(user_id), codes, time.time())
            self._audit(conn, "recovery_codes_regenerated", "success",
                        user_id=int(user_id), username=row["username"],
                        detail={"count": len(codes)})
        return codes

    def recovery_code_count(self, user_id: int) -> int:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
                (int(user_id),),
            ).fetchone()
        return int(row[0])


__all__ = [
    "AuthStore",
    "ALL_PERMISSIONS",
    "ROLES",
    "STATUSES",
    "get_default_store",
    "get_session_secret",
    "hash_token",
    "totp_code",
    "generate_recovery_codes",
    "validate_username",
    "validate_email",
    "validate_display_name",
    "validate_password",
    "validate_permissions",
]
