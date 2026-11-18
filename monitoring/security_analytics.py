"""Security Analytics (Layer 6 - Feature K).

Computes detection trends, incident trends, severity distributions,
response success/failure rates, and other metrics from actual backend data
(alerts, incidents, analysis logs). Sample data is clearly identified.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERT_LOG = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"
ANALYSIS_LOG = PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.exists():
        return records
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
    except OSError:
        pass
    return records


def _parse_time(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, AttributeError):
        return None


def _bucket_by_day(records: list[dict[str, Any]], time_key: str = "time") -> dict[str, int]:
    buckets: dict[str, int] = {}
    for rec in records:
        dt = _parse_time(rec.get(time_key, ""))
        if dt is None:
            continue
        day = dt.strftime("%Y-%m-%d")
        buckets[day] = buckets.get(day, 0) + 1
    return dict(sorted(buckets.items()))


def detection_trends(days: int = 7) -> dict[str, Any]:
    alerts = _read_jsonl(ALERT_LOG)
    buckets = _bucket_by_day(alerts, "detection_time")
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    recent = [a for a in alerts if _parse_time(a.get("detection_time", "")) and _parse_time(a["detection_time"]) >= cutoff]
    return {
        "period_days": days,
        "total_detections": len(alerts),
        "recent_detections": len(recent),
        "by_day": buckets,
        "data_source": "monitoring/alerts/alert-log.jsonl",
    }


def severity_distribution() -> dict[str, Any]:
    alerts = _read_jsonl(ALERT_LOG)
    dist: dict[str, int] = {}
    for a in alerts:
        sev = str(a.get("severity", "UNKNOWN")).upper()
        dist[sev] = dist.get(sev, 0) + 1
    return {
        "distribution": dist,
        "total": len(alerts),
        "data_source": "monitoring/alerts/alert-log.jsonl",
    }


def incident_trends(days: int = 7) -> dict[str, Any]:
    incidents = _read_jsonl(INCIDENT_LOG)
    buckets = _bucket_by_day(incidents, "time")
    return {
        "period_days": days,
        "total_incidents": len(incidents),
        "by_day": buckets,
        "data_source": "monitoring/incidents/incident-log.jsonl",
    }


def response_success_rate() -> dict[str, Any]:
    incidents = _read_jsonl(INCIDENT_LOG)
    total = len(incidents)
    if total == 0:
        return {"total": 0, "success": 0, "failed": 0, "skipped": 0,
                "success_rate": 0.0, "data_source": "monitoring/incidents/incident-log.jsonl"}
    success = sum(1 for i in incidents if i.get("result") in ("response_complete", "observed_only", "no_action_required"))
    failed = sum(1 for i in incidents if i.get("result") == "response_failed")
    skipped = sum(1 for i in incidents if i.get("result") in ("skipped_out_of_scope",))
    return {
        "total": total,
        "success": success,
        "failed": failed,
        "skipped": skipped,
        "success_rate": round(success / total * 100, 2),
        "data_source": "monitoring/incidents/incident-log.jsonl",
    }


def mitre_coverage() -> dict[str, Any]:
    """Report which MITRE ATT&CK techniques are covered by detector rules."""
    from monitoring.detector import MITRE_ATTACK_MAP
    techniques = {}
    for rule, mapping in MITRE_ATTACK_MAP.items():
        tech = mapping.get("technique", "T0000 - Unknown")
        tactic = mapping.get("tactic", "Unknown")
        techniques[tech] = {"tactic": tactic, "rules": techniques.get(tech, {}).get("rules", []) + [rule]}
    total_rules = len(MITRE_ATTACK_MAP)
    covered_techniques = len(techniques)
    return {
        "total_mapped_rules": total_rules,
        "covered_techniques": covered_techniques,
        "techniques": techniques,
        "coverage_percent": round(covered_techniques / max(total_rules, 1) * 100, 2),
        "data_source": "monitoring/detector.py MITRE_ATTACK_MAP",
    }


def full_analytics() -> dict[str, Any]:
    return {
        "generated_at": _utc_now(),
        "detection_trends": detection_trends(),
        "severity_distribution": severity_distribution(),
        "incident_trends": incident_trends(),
        "response_success_rate": response_success_rate(),
        "mitre_coverage": mitre_coverage(),
    }