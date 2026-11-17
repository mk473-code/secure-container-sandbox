"""Role-based access control for the Phase 2 API (app/api_phase2.py).

Honest scope: the dashboard API is read-only today, so RBAC here is a
gate on reads, with role plumbing ready for any future mutating
endpoint. It is DISABLED BY DEFAULT - enabling it is an operator
decision that requires issuing tokens, which this repo never does for
you.

Config (JSON), path overridable for tests:

    {
      "enabled": true,
      "tokens": {
        "<sha256 hex of token>": "viewer",
        "<sha256 hex of another token>": "operator"
      }
    }

- enabled missing/false -> the API behaves exactly as before (open,
  documented in the dashboard banner as local-only).
- enabled true -> every /api/phase2/* request needs header
  X-API-Token whose sha256 appears in tokens: unknown/missing -> 401.
- Roles: "viewer" may call any current endpoint (all are reads);
  "operator" is reserved for mutating endpoints (none exist yet, so
  today operator == viewer). Unknown role values -> 403, fail closed.
- Tokens are NEVER stored in plaintext: only sha256 digests live in the
  config. A sample config ships as rbac-config.sample.json.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROLES = ("viewer", "operator")
TOKEN_HEADER = "X-API-Token"

DEFAULT_CONFIG = (Path(__file__).resolve().parent.parent
                  / "monitoring" / "rbac-config.json")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class RbacConfig:
    """Loaded RBAC configuration; fail closed on unreadable config."""

    def __init__(self, path=DEFAULT_CONFIG):
        self.path = Path(path)
        self.enabled = False
        self.tokens: dict[str, str] = {}
        self.error: str | None = None
        if not self.path.exists():
            return  # absent config = disabled, current behavior
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # An enabled-looking but unreadable config must not silently
            # open the API: treat as enabled with no valid tokens.
            self.enabled = True
            self.error = f"RBAC config unreadable: {exc}"
            return
        self.enabled = bool(data.get("enabled"))
        raw = data.get("tokens") or {}
        self.tokens = {str(k): str(v) for k, v in raw.items()}

    def role_for(self, token: str | None) -> str | None:
        if not token:
            return None
        return self.tokens.get(hash_token(token))


def check_request(config: RbacConfig, headers) -> tuple[int, dict] | None:
    """Return None when the request may proceed, else (status, body)."""
    if not config.enabled:
        return None
    if config.error:
        return 403, {"error": "rbac_misconfigured", "detail": config.error}
    role = config.role_for(headers.get(TOKEN_HEADER))
    if role is None:
        return 401, {"error": "unauthorized",
                     "detail": f"valid {TOKEN_HEADER} header required"}
    if role not in ROLES:
        return 403, {"error": "forbidden",
                     "detail": f"unknown role {role!r}"}
    return None
