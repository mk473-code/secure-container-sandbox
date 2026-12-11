import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_phase2_health_data_includes_status_field():
    src = (ROOT / "phase2" / "api.py").read_text(encoding="utf-8")
    assert '"status": "healthy"' in src
    assert '"api": "healthy"' in src


def test_admin_overview_backend_uses_health_and_overview_fields():
    js = (ROOT / "website-phase2" / "script.js").read_text(encoding="utf-8")
    assert 'h.status === "healthy" || h.api === "healthy" || h.ok === true || o.backend?.status === "healthy"' in js


def test_vuln_evidence_requires_current_sandbox_image_match():
    src = (ROOT / "phase2" / "api.py").read_text(encoding="utf-8")
    js = (ROOT / "website-phase2" / "script.js").read_text(encoding="utf-8")
    assert "scan_image_id_mismatch" in src
    assert "missing_verified_image_identity" in src
    assert "current_for_deployed_image" in src
    assert "current_for_deployed_image===true" in js
    assert "No current sandbox image scan evidence" in js


def test_zero_pending_requests_is_not_badge_red():
    js = (ROOT / "website-phase2" / "script.js").read_text(encoding="utf-8")
    assert "statusPill(r.filter(x=>x.status==='pending').length===0,\"No pending requests\",\"Pending requests\")" in js
