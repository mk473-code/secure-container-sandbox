"""Phase 2 authentication, RBAC and audit package.

This package is intentionally self-contained: it does not import or modify any
of the existing application modules.  Integration is done by registering the
``phase2_auth_bp`` blueprint from :mod:`phase2.auth_api` on a Flask app.

Public surface
--------------
``phase2.auth.AuthStore``
    SQLite-backed authentication store (users, sessions, recovery, audit).
``phase2.auth_api.phase2_auth_bp``
    Flask blueprint mounted at ``/api/auth``.
``phase2.admin_bootstrap``
    ``python -m phase2.admin_bootstrap`` interactive admin provisioning CLI.

Runtime state (including the SQLite database and its local encryption key) is
written to ``monitoring/phase2`` by default.  Set ``SCS_PHASE2_STATE_DIR`` to
override that location, and ``SCS_PHASE2_SECRET_KEY`` to provide a stable
session-signing key in production.  No credentials are compiled into this
package.
"""

__version__ = "2.0.0"

__all__ = ["auth", "auth_api", "admin_bootstrap"]
