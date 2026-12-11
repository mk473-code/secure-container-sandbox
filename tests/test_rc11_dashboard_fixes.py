import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_phase2_css_has_global_hidden_rule():
    css = (ROOT / "website-phase2" / "style.css").read_text(encoding="utf-8")
    compact = css.replace(" ", "").replace("\n", "")
    assert "[hidden]{display:none!important}" in compact


def test_legacy_dashboard_refresh_awaits_fetch_promises():
    js = (ROOT / "website" / "script.js").read_text(encoding="utf-8")
    assert "var promises = [" in js
    assert "Promise.allSettled(promises)" in js
    # old race pattern should not remain
    assert "Promise.allSettled([1, 2, 3, 4, 5, 6, 7, 8, 9, 10," not in js


def test_phase2_frontend_does_not_show_zero_when_vuln_not_current_image():
    js = (ROOT / "website-phase2" / "script.js").read_text(encoding="utf-8")
    # must gate vulnerability display on current image match
    assert "current_for_deployed_image===true" in js
    assert "No current image scan evidence" in js or "not current image evidence" in js



def test_overview_includes_backend_status():
    # Source contract: overview response must include backend status for UI.
    src = (ROOT / "phase2" / "api.py").read_text(encoding="utf-8")
    assert '"backend": {' in src
    assert '"status": "healthy"' in src
