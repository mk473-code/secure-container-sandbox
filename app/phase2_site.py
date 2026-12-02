"""Static hosting for the separate Phase 2 SOC website.

The original Phase 1 `website/` is preserved untouched. This blueprint only
serves `website-phase2/` under `/phase2`, `/login`, and `/admin/login`.
"""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, send_from_directory

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PHASE2_DIR = Path("/website-phase2")
if not PHASE2_DIR.is_dir():
    PHASE2_DIR = PROJECT_ROOT / "website-phase2"

phase2_site_bp = Blueprint("phase2_site", __name__)


def _index():
    if not (PHASE2_DIR / "index.html").is_file():
        return ("Phase 2 website is not installed", 503)
    return send_from_directory(str(PHASE2_DIR), "index.html")


@phase2_site_bp.get("/phase2")
@phase2_site_bp.get("/login")
@phase2_site_bp.get("/admin/login")
def phase2_index():
    return _index()


@phase2_site_bp.get("/phase2/<path:filename>")
def phase2_asset(filename):
    return send_from_directory(str(PHASE2_DIR), filename)
