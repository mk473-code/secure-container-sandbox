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

from monitoring import audit, case_lifecycle, investigation, risk_score  # noqa: E402
from supply_chain import attestation  # noqa: E402
from app import rbac  # noqa: E402
from security import k8s_posture  # noqa: E402

# Overridable locations (tests point these at temp directories).
INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"
CASES_DIR = PROJECT_ROOT / "monitoring" / "cases"
ALERT_LOG = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
K8S_DIR = PROJECT_ROOT / "k8s"
SUPPLY_CHAIN_SUMMARY = (PROJECT_ROOT / "security" / "reports"
                        / "supply-chain-summary.json")
ATTESTATION_FILE = (PROJECT_ROOT / "security" / "reports"
                    / "attestation.json")
ANALYSIS_LOG = PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl"
THREAT_INTEL_MATCHES = (PROJECT_ROOT / "monitoring" / "threatintel"
                        / "matches.jsonl")
# RBAC config path (overridable in tests). Disabled by default.
RBAC_CONFIG = rbac.DEFAULT_CONFIG


# Must match monitoring/response.py's default freshness window; the live
# status reuses the detector's own parsing so both halves agree.
ALERT_FRESH_TTL_SECONDS = 300
MAX_CASES = 100
# The collector writes this while it is consuming a Falco stream. A FRESH
# heartbeat - never alert timestamps alone - is the evidence that the
# feed is live.
COLLECTOR_HEARTBEAT = (PROJECT_ROOT / "monitoring" / "alerts"
                       / "collector-heartbeat.json")

phase2_bp = Blueprint("phase2", __name__, url_prefix="/api/phase2")

@phase2_bp.before_request
def _enforce_rbac():
    from flask import request
    denied = rbac.check_request(rbac.RbacConfig(RBAC_CONFIG),
                                request.headers)
    if denied is not None:
        status, body = denied
        return jsonify(body), status
    return None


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


def _heartbeat_state() -> dict:
    """Read the collector heartbeat: the only feed-liveness evidence.

    Returns {state: fresh|stale|absent, ...}. Never infer liveness from
    alert timestamps: a replayed log full of fresh-looking timestamps is
    not a connected feed.
    """
    import json
    from monitoring.detector import _parse_event_time
    try:
        data = json.loads(COLLECTOR_HEARTBEAT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"state": "absent", "updated": None}
    updated = _parse_event_time(data.get("updated"))
    if updated is None:
        return {"state": "absent", "updated": None}
    age = (datetime.now(timezone.utc) - updated).total_seconds()
    return {
        "state": "fresh" if age <= ALERT_FRESH_TTL_SECONDS else "stale",
        "updated": updated.isoformat(),
        "age_seconds": int(age),
        "last_event_time": data.get("last_event_time"),
        "dry_run": bool(data.get("dry_run")),
        "source_state": data.get("source_state") or "unknown",
        "source_error": data.get("source_error"),
        "collection_configured": bool(data.get("collection_configured")),
    }


def _freshness_by_origin(alerts: list[dict]) -> dict:
    """Split the freshness reading by provenance, fail closed.

    Three buckets: origin="falco" (stamped by the running collector),
    origin="attack_lab_synthetic" (offline integration-test data), and
    unknown (untagged legacy/foreign records). Unknown is never promoted
    to real. Feed health comes ONLY from the collector heartbeat:

    - fresh heartbeat          -> live (a collector is consuming Falco now)
    - stale heartbeat          -> offline (collector stopped; counts are
                                  history, however recent they look)
    - no heartbeat + only synthetic alerts -> test_data_only
    - no heartbeat + any other alerts    -> unknown
    - no heartbeat + no alerts           -> empty
    """
    real = [a for a in alerts if a.get("origin") == "falco"]
    synthetic = [a for a in alerts
                 if a.get("origin") == "attack_lab_synthetic"]
    unknown = [a for a in alerts
               if a.get("origin") not in ("falco", "attack_lab_synthetic")]
    status = _freshness(real)
    syn = _freshness(synthetic)
    unk = _freshness(unknown)
    status["synthetic_alerts"] = len(synthetic)
    status["synthetic_fresh"] = syn["fresh_alerts"]
    status["unknown_alerts"] = len(unknown)
    status["unknown_fresh"] = unk["fresh_alerts"]
    status["real_alerts"] = len(real)
    heartbeat = _heartbeat_state()
    status["collector_heartbeat"] = heartbeat
    consuming = (heartbeat["state"] == "fresh"
                 and heartbeat["source_state"] == "consuming"
                 and heartbeat["collection_configured"])
    if consuming:
        status["alert_feed"] = "live"
        status["detail"] = (
            "collector heartbeat is fresh: a configured collector is "
            "consuming the Falco stream now" +
            (" (dry-run mode: responses are planned, not applied)"
             if heartbeat.get("dry_run") else ""))
    elif (heartbeat["state"] == "fresh"
          and heartbeat["source_state"] == "reconnecting"):
        status["alert_feed"] = "reconnecting"
        status["detail"] = (
            "collector is running but the Falco source is disconnected"
            + (f": {heartbeat['source_error']}"
               if heartbeat.get("source_error") else ""))
    elif (heartbeat["state"] == "fresh"
          and not heartbeat["collection_configured"]):
        status["alert_feed"] = "unknown"
        status["detail"] = (
            "a collector is running on an ad-hoc source (stdin), not an "
            "explicitly configured Falco collection path; feed not "
            "verified")
    elif heartbeat["state"] == "stale":
        status["alert_feed"] = "offline"
        status["detail"] = (
            "collector heartbeat is stale; no collector is currently "
            "consuming the Falco stream, so alert counts are history")
    elif not alerts:
        status["alert_feed"] = "empty"
        status["detail"] = "no alerts recorded yet"
    elif not real and not unknown and synthetic:
        status["alert_feed"] = "test_data_only"
        status["detail"] = (
            "only test-generated (attack lab) alerts are present; no live "
            "Falco feed is connected")
    else:
        status["alert_feed"] = "unknown"
        status["detail"] = (
            "alerts exist but no collector heartbeat proves a connected "
            "feed; provenance of untagged records is unknown")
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
    report = case_lifecycle.attach_lifecycle(report, CASES_DIR)
    report["cases_capped_at"] = MAX_CASES
    return jsonify(report), 200


@phase2_bp.get("/risk")
def risk():
    """Composite risk trend over recent alerts (stage 27).

    Provenance mapping is fail-closed: only collector-fed "falco" alerts
    count as real; attack-lab/synthetic origins are down-scaled; anything
    unlabeled stays "unknown" and is never promoted.
    """
    alerts = investigation.load_jsonl(ALERT_LOG)
    events = []
    for idx, a in enumerate(alerts[-MAX_CASES:]):
        origin = str(a.get("origin", "")).lower()
        if origin == "falco":
            provenance = "real"
        elif origin.startswith(("attack-lab", "synthetic")):
            provenance = "synthetic"
        else:
            provenance = "unknown"
        events.append({
            "id": a.get("id", idx),
            "severity": a.get("priority") or a.get("severity", ""),
            "ts": a.get("time") or a.get("ts") or a.get("timestamp"),
            "provenance": provenance,
            "threat_intel_hits": a.get("threat_intel_hits", 0),
        })
    scored, detailed = risk_score.score_events(events)
    summary = risk_score.trend(scored)
    top = sorted(detailed, key=lambda d: d["score"], reverse=True)[:10]
    return jsonify({
        "trend": summary,
        "top_events": top,
        "scored_events": len(detailed),
        "note": ("synthetic-origin alerts are down-scaled; "
                 "unknown provenance is never treated as real"),
    }), 200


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
    data["attestation"] = _attestation_status()
    return jsonify(data), 200


def _attestation_status():
    """Summarize the latest provenance attestation, honestly.

    Absent file -> present: False. Present but unsigned -> "unsigned"
    (never "verified"). Signed documents cannot be verified server-side
    without the owner's key, so they are reported as "signed_unverified".
    """
    path = ATTESTATION_FILE
    if not path.exists():
        return {"present": False,
                "reason": "no attestation generated yet; run python -m "
                          "supply_chain.attestation generate <artifact>"}
    import json as _json
    try:
        doc = _json.loads(path.read_text(encoding="utf-8"))
    except (_json.JSONDecodeError, OSError):
        return {"present": True, "state": "unreadable"}
    verdict = attestation.verify_statement(doc)
    state = {"unsigned": "unsigned"}.get(verdict["result"], verdict["result"])
    if doc.get("signature") and verdict["result"] == "unsigned":
        state = "signed_unverified"
    return {"present": True, "state": state,
            "subject": (doc.get("subject") or [{}])[0].get("name")}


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


@phase2_bp.get("/analytics")
def analytics_summary():
    from monitoring import analytics
    from monitoring.threat_intel import load_alerts
    summary = analytics.compute_summary(load_alerts(ALERT_LOG),
                                        load_alerts(INCIDENT_LOG))
    summary["source"] = "computed from the recorded alert/incident logs"
    return jsonify(summary), 200


@phase2_bp.get("/threat-intel")
def threat_intel_status():
    if not THREAT_INTEL_MATCHES.exists():
        return jsonify({
            "available": False,
            "reason": "no indicator matching run yet; run "
                      "python -m monitoring.threat_intel --indicators "
                      "<file> (indicators are operator-supplied only; "
                      "no feeds are bundled or fetched)",
        }), 200
    from monitoring import threat_intel as ti
    matches = ti.load_alerts(THREAT_INTEL_MATCHES)
    summary = ti.summarize(matches)
    summary["available"] = True
    summary["latest"] = matches[-10:]
    return jsonify(summary), 200


def register_phase2_api(app):
    """Register the Phase 2 read-only blueprint on the given Flask app."""
    app.register_blueprint(phase2_bp)
    return app
