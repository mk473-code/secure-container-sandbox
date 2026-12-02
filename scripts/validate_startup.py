#!/usr/bin/env python3
"""Fail-closed startup validation for sandbox and management execution modes.

Checks real package imports, Flask blueprint registration, required routes,
website assets and (in management mode) authentication store initialization.
It never prints credentials and uses a temporary auth state directory.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PHASE1_ROUTES = {
    "/health", "/api/health", "/api/modules", "/api/config",
    "/api/detections", "/api/incidents", "/api/security/scan",
    "/dashboard",
}
PHASE2_ROUTES = {
    "/login", "/admin/login", "/phase2", "/api/auth/login",
    "/api/auth/me", "/api/phase2/overview", "/api/phase2/risk",
    "/api/phase2/r2", "/api/phase2/settings",
}
WEBSITE_ASSETS = ("index.html", "style.css", "script.js")
PHASE2_ASSETS = ("index.html", "style.css", "script.js")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-phase2", action="store_true")
    parser.add_argument("--sandbox", action="store_true")
    args = parser.parse_args()

    mode = os.getenv("SCS_PHASE2_MODE", "").strip().lower()
    if args.sandbox:
        mode = "sandbox"
    if args.require_phase2:
        mode = "full"
    if mode not in ("full", "sandbox"):
        mode = "full"
    os.environ["SCS_PHASE2_MODE"] = mode

    tmp = tempfile.mkdtemp(prefix="scs-startup-check-")
    os.environ["SCS_PHASE2_STATE_DIR"] = tmp
    os.environ.setdefault("SCS_PHASE2_SECRET_KEY", "startup-validation-only")

    errors = []
    checks = {"mode": mode, "routes": {}, "assets": {}}

    try:
        from app.app import create_app
        app = create_app()
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": "app_import_failed",
                          "detail": type(exc).__name__}))
        return 1

    rules = {rule.rule for rule in app.url_map.iter_rules()}
    missing_phase1 = sorted(PHASE1_ROUTES - rules)
    checks["routes"]["phase1_missing"] = missing_phase1
    if missing_phase1:
        errors.append("phase1_routes_missing")

    website = Path("/website") if Path("/website").is_dir() else ROOT / "website"
    for name in WEBSITE_ASSETS:
        ok = (website / name).is_file()
        checks["assets"]["website/" + name] = ok
        if not ok:
            errors.append("missing_website/" + name)

    if mode == "full":
        missing_phase2 = sorted(PHASE2_ROUTES - rules)
        checks["routes"]["phase2_missing"] = missing_phase2
        if missing_phase2:
            errors.append("phase2_routes_missing")
        phase2_site = (Path("/website-phase2")
                       if Path("/website-phase2").is_dir()
                       else ROOT / "website-phase2")
        for name in PHASE2_ASSETS:
            ok = (phase2_site / name).is_file()
            checks["assets"]["website-phase2/" + name] = ok
            if not ok:
                errors.append("missing_website-phase2/" + name)
        try:
            from phase2.auth import AuthStore
            store = AuthStore(tmp)
            checks["auth_store"] = "initialized"
            del store
        except Exception as exc:  # noqa: BLE001
            checks["auth_store"] = "failed:" + type(exc).__name__
            errors.append("auth_store_failed")
    else:
        leaked = sorted(PHASE2_ROUTES & rules)
        checks["routes"]["phase2_leaked"] = leaked
        if leaked:
            errors.append("phase2_routes_in_sandbox")

    # Never leave generated auth state in an image layer.
    shutil.rmtree(tmp, ignore_errors=True)
    payload = {"ok": not errors, "errors": errors, "checks": checks}
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
