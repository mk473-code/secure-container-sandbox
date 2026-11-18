"""Security Risk Scoring (Layer 6 - Feature J).

An explainable, deterministic risk scoring model. Every score includes the
contributing factors so the result is auditable.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

WEIGHTS = {
    "vulnerability_severity": 25,
    "runtime_alert_severity": 25,
    "detection_frequency": 15,
    "workload_importance": 15,
    "policy_violations": 10,
    "incident_response_status": 10,
}

SEVERITY_SCORES = {
    "CRITICAL": 100, "HIGH": 75, "MEDIUM": 50, "LOW": 25,
    "UNKNOWN": 0, "INFO": 10, "WARNING": 30, "NOTICE": 15, "DEBUG": 5,
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _severity_score(severity: str) -> int:
    return SEVERITY_SCORES.get(str(severity).upper(), 0)


def score_workload(
    workload_name: str,
    vuln_findings: list[dict[str, Any]] | None = None,
    runtime_alerts: list[dict[str, Any]] | None = None,
    detection_count: int = 0,
    is_critical_workload: bool = False,
    policy_violations: list[dict[str, Any]] | None = None,
    incident_status: str = "none",
) -> dict[str, Any]:
    vuln_findings = vuln_findings or []
    runtime_alerts = runtime_alerts or []
    policy_violations = policy_violations or []

    if vuln_findings:
        max_vuln_sev = max(
            (_severity_score(v.get("severity", "UNKNOWN")) for v in vuln_findings),
            default=0,
        )
    else:
        max_vuln_sev = 0
    vuln_factor = min(max_vuln_sev, 100)

    if runtime_alerts:
        max_alert_sev = max(
            (_severity_score(a.get("severity", "UNKNOWN")) for a in runtime_alerts),
            default=0,
        )
    else:
        max_alert_sev = 0
    alert_factor = min(max_alert_sev, 100)

    if detection_count == 0:
        freq_factor = 0
    elif detection_count <= 3:
        freq_factor = 33
    elif detection_count <= 10:
        freq_factor = 66
    else:
        freq_factor = 100

    # Workload importance factor only applies when the workload has actual
    # risk findings. A clean workload scores 0 regardless of criticality.
    if (not vuln_findings and not runtime_alerts and detection_count == 0
            and not policy_violations):
        importance_factor = 0
    else:
        importance_factor = 100 if is_critical_workload else 30

    critical_policy = sum(
        1 for v in policy_violations
        if str(v.get("severity", "")).upper() in ("CRITICAL", "HIGH")
    )
    policy_factor = min(critical_policy * 33, 100)

    status_scores = {
        "none": 0, "observed_only": 10, "skipped_out_of_scope": 20,
        "no_action_required": 10, "response_complete": 60,
        "response_failed": 100, "dry_run_planned": 30,
    }
    response_factor = status_scores.get(incident_status.lower(), 0)

    factors = {
        "vulnerability_severity": {
            "score": vuln_factor,
            "weight": WEIGHTS["vulnerability_severity"],
            "contribution": round(vuln_factor * WEIGHTS["vulnerability_severity"] / 100, 2),
        },
        "runtime_alert_severity": {
            "score": alert_factor,
            "weight": WEIGHTS["runtime_alert_severity"],
            "contribution": round(alert_factor * WEIGHTS["runtime_alert_severity"] / 100, 2),
        },
        "detection_frequency": {
            "score": freq_factor,
            "weight": WEIGHTS["detection_frequency"],
            "contribution": round(freq_factor * WEIGHTS["detection_frequency"] / 100, 2),
        },
        "workload_importance": {
            "score": importance_factor,
            "weight": WEIGHTS["workload_importance"],
            "contribution": round(importance_factor * WEIGHTS["workload_importance"] / 100, 2),
        },
        "policy_violations": {
            "score": policy_factor,
            "weight": WEIGHTS["policy_violations"],
            "contribution": round(policy_factor * WEIGHTS["policy_violations"] / 100, 2),
        },
        "incident_response_status": {
            "score": response_factor,
            "weight": WEIGHTS["incident_response_status"],
            "contribution": round(response_factor * WEIGHTS["incident_response_status"] / 100, 2),
        },
    }

    total_score = round(
        sum(f["contribution"] for f in factors.values()), 2
    )

    if total_score >= 75:
        risk_level = "CRITICAL"
    elif total_score >= 50:
        risk_level = "HIGH"
    elif total_score >= 25:
        risk_level = "MEDIUM"
    elif total_score > 0:
        risk_level = "LOW"
    else:
        risk_level = "NONE"

    return {
        "workload": workload_name,
        "score": total_score,
        "risk_level": risk_level,
        "computed_at": _utc_now(),
        "factors": factors,
        "note": "Score is an explainable risk indicator, not a guarantee of security.",
    }


def score_all_workloads(
    workloads: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    results = []
    for wl in workloads:
        result = score_workload(
            workload_name=wl.get("name", "unknown"),
            vuln_findings=wl.get("vulnerabilities"),
            runtime_alerts=wl.get("alerts"),
            detection_count=wl.get("detection_count", 0),
            is_critical_workload=wl.get("is_critical", False),
            policy_violations=wl.get("policy_violations"),
            incident_status=wl.get("incident_status", "none"),
        )
        results.append(result)
    results.sort(key=lambda r: r["score"], reverse=True)
    return results