"""Phase 2 dashboard API (Layer 8) - additive, read-only.

Separate blueprint from the Phase 1 api.py: nothing existing is changed.
Every endpoint computes its answer from the real data files at request
time and says so honestly:

- /api/phase2/audit          tamper-evidence status of the incident log
- /api/phase2/investigation  case files (timeline + MITRE) from the logs
- /api/phase2/posture        static Kubernetes posture of the manifests
- /api/phase2/supply-chain   latest supply-chain summary (honest absence)
- /api/phase2/live-status    is the alert feed live, stale or empty
- /api/phase2/analysis       AI advisory records + their chain integrity

No endpoint touches the cluster, Docker, AWS or any response action.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, jsonify

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from monitoring import audit, investigation  # noqa: E402
from security import k8s_posture  # noqa: E402

# Overridable locations (tests point these at temp directories).
INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"
ALERT_LOG = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
K8S_DIR = PROJECT_ROOT / "k8s"
SUPPLY_CHAIN_SUMMARY = (PROJECT_ROOT / "security" / "reports"
                        / "supply-chain-summary.json")
ANALYSIS_LOG = PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl"

# Must match monitoring/response.py's default freshness window; the live
# status reuses the detector's own parsing so both halves agree.
ALERT_FRESH_TTL_SECONDS = 300
MAX_CASES = 100

phase2_bp = Blueprint("phase2", __name__, url_prefix="/api/phase2")


def _freshness(alerts: list[dict]) -> dict:
    """Honest live-vs-historical reading of the alert feed."""
    if not alerts:
        return {"alert_feed": "empty", "fresh_alerts": 0,
                "stale_alerts": 0, "latest_alert_time": None,
                "detail": "no alerts recorded yet"}
    from monitoring.detector import _parse_event_time
    now = datetime.now(timezone.utc)
    fresh = 0
    stale = 0
    latest = None
    for alert in alerts:
        parsed = _parse_event_time(alert.get("time"))
        if parsed is None:
            stale += 1
            continue
        if latest is None or parsed > latest:
            latest = parsed
        if (now - parsed).total_seconds() <= ALERT_FRESH_TTL_SECONDS:
            fresh += 1
        else:
            stale += 1
    feed = "live" if fresh else "historical"
    return {
        "alert_feed": feed,
        "fresh_alerts": fresh,
        "stale_alerts": stale,
        "latest_alert_time": latest.isoformat() if latest else None,
        "fresh_ttl_seconds": ALERT_FRESH_TTL_SECONDS,
        "detail": (f"{fresh} alert(s) within the {ALERT_FRESH_TTL_SECONDS}s "
                   f"freshness window" if fresh else
                   "all recorded alerts are older than the freshness "
                   "window; the feed shows history, not live activity"),
    }


def _freshness_by_origin(alerts: list[dict]) -> dict:
    """Split the freshness reading by provenance.

    Test-generated alerts (attack lab) are real records of a real code
    path, but they are NOT a live Falco feed. Only untagged alerts -
    written from actual Falco output - can mark the feed live.
    """
    real = [a for a in alerts if not a.get("origin")]
    synthetic = [a for a in alerts if a.get("origin")]
    status = _freshness(real)
    syn = _freshness(synthetic)
    status["synthetic_alerts"] = len(synthetic)
    status["synthetic_fresh"] = syn["fresh_alerts"]
    status["real_alerts"] = len(real)
    if not real and synthetic:
        status["alert_feed"] = "test_data_only"
        status["detail"] = (
            "only test-generated (attack lab) alerts are present; no live "
            "Falco feed is connected")
    return status


@phase2_bp.get("/audit")
def audit_status():
    result = audit.verify_chain(INCIDENT_LOG)
    result["incident_log_present"] = INCIDENT_LOG.exists()
    return jsonify(result), 200


@phase2_bp.get("/investigation")
def investigation_report():
    incidents = investigation.load_jsonl(INCIDENT_LOG)
    alerts = investigation.load_jsonl(ALERT_LOG)
    report = investigation.build_report(incidents[-MAX_CASES:], alerts,
                                        INCIDENT_LOG)
    report["cases_capped_at"] = MAX_CASES
    return jsonify(report), 200


@phase2_bp.get("/posture")
def posture():
    report = k8s_posture.assess(K8S_DIR)
    return jsonify(report), 200 if report["passed"] else 200
    # Always 200: the dashboard must show a failing posture, not hide it.


@phase2_bp.get("/supply-chain")
def supply_chain():
    if not SUPPLY_CHAIN_SUMMARY.exists():
        return jsonify({
            "available": False,
            "reason": "supply-chain summary not generated yet; run "
                      "python -m supply_chain.run_all",
        }), 200
    import json
    try:
        data = json.loads(SUPPLY_CHAIN_SUMMARY.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return jsonify({"available": False,
                        "reason": "supply-chain summary is unreadable"}), 200
    data["available"] = True
    return jsonify(data), 200


@phase2_bp.get("/live-status")
def live_status():
    alerts = investigation.load_jsonl(ALERT_LOG)
    incidents = investigation.load_jsonl(INCIDENT_LOG)
    status = _freshness_by_origin(alerts)
    status["incident_count"] = len(incidents)
    chain = audit.verify_chain(INCIDENT_LOG)
    status["audit_chain_ok"] = chain["ok"]
    status["checked_at"] = datetime.now(timezone.utc).isoformat()
    return jsonify(status), 200


@phase2_bp.get("/analysis")
def analysis():
    if not ANALYSIS_LOG.exists():
        return jsonify({
            "available": False,
            "reason": "no AI analysis records yet; run "
                      "python -m ai.analysis to analyse current incidents",
        }), 200
    chain = audit.verify_chain(ANALYSIS_LOG)
    records = investigation.load_jsonl(ANALYSIS_LOG)
    return jsonify({
        "available": True,
        "chain_ok": chain["ok"],
        "chain_detail": chain["detail"],
        "records": len(records),
        "latest": records[-5:],
        "advisory_only": True,
    }), 200


def register_phase2_api(app):
    """Register the Phase 2 read-only blueprint on the given Flask app."""
    app.register_blueprint(phase2_bp)
    return app
