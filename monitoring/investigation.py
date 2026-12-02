"""Incident Investigation Centre (Layer 6 - Feature C).

Provides incident timelines, event correlation, evidence collection,
incident classification, lifecycle management, and JSON/CSV export.
All functions are read-only.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERT_LOG = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"
ANALYSIS_LOG = PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl"
AUDIT_LOG = PROJECT_ROOT / "monitoring" / "audit" / "audit-log.jsonl"
EXPORT_DIR = PROJECT_ROOT / "docs" / "reports"
CASE_DIR = PROJECT_ROOT / "monitoring" / "cases"
CASE_LOG = CASE_DIR / "incident-cases.jsonl"
CASE_JSON = CASE_DIR / "incident-cases.json"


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


def incident_timeline(incident_id: str | None = None) -> dict[str, Any]:
    alerts = _read_jsonl(ALERT_LOG)
    incidents = _read_jsonl(INCIDENT_LOG)
    analyses = _read_jsonl(ANALYSIS_LOG)
    audit = _read_jsonl(AUDIT_LOG)

    timeline: list[dict[str, Any]] = []

    for a in alerts:
        timeline.append({
            "time": a.get("detection_time") or a.get("time"),
            "type": "detection",
            "source": "falco",
            "rule": a.get("rule"),
            "severity": a.get("severity"),
            "workload": a.get("container") or a.get("pod"),
            "namespace": a.get("namespace"),
            "description": a.get("output"),
            "fingerprint": a.get("fingerprint"),
        })

    for inc in incidents:
        target_id = inc.get("event_rule") or inc.get("deployment") or "unknown"
        if incident_id and target_id != incident_id and inc.get("deployment") != incident_id:
            continue
        for step in inc.get("steps", []):
            timeline.append({
                "time": step.get("time"),
                "type": "response",
                "source": "automated-response",
                "rule": inc.get("event_rule"),
                "severity": inc.get("severity"),
                "workload": inc.get("deployment"),
                "namespace": inc.get("namespace"),
                "description": f"{step.get('step')}: {step.get('detail')}",
                "status": step.get("status"),
            })
        timeline.append({
            "time": inc.get("time"),
            "type": "incident",
            "source": "automated-response",
            "rule": inc.get("event_rule"),
            "severity": inc.get("severity"),
            "workload": inc.get("deployment"),
            "namespace": inc.get("namespace"),
            "description": f"Incident result: {inc.get('result')}",
            "status": inc.get("result"),
        })

    for an in analyses:
        timeline.append({
            "time": an.get("created"),
            "type": "analysis",
            "source": "ai-advisory",
            "rule": an.get("event_rule"),
            "severity": an.get("severity"),
            "workload": an.get("deployment") or an.get("namespace"),
            "namespace": an.get("namespace"),
            "description": an.get("summary"),
            "model": an.get("model"),
            "degraded": an.get("degraded"),
        })

    for au in audit:
        timeline.append({
            "time": au.get("timestamp"),
            "type": "audit",
            "source": "audit-log",
            "rule": None,
            "severity": None,
            "workload": au.get("affected_workload"),
            "namespace": None,
            "description": f"{au.get('event_type')}: {au.get('action')} -> {au.get('result')}",
            "actor": au.get("actor"),
        })

    timeline.sort(key=lambda t: _parse_time(t.get("time", "")) or datetime.min.replace(tzinfo=timezone.utc))

    return {
        "incident_id": incident_id,
        "event_count": len(timeline),
        "timeline": timeline,
        "generated_at": _utc_now(),
    }


def correlate_events(alert: dict[str, Any]) -> dict[str, Any]:
    alerts = _read_jsonl(ALERT_LOG)
    incidents = _read_jsonl(INCIDENT_LOG)

    related_alerts = []
    target_ns = alert.get("namespace")
    target_container = alert.get("container")
    target_fp = alert.get("fingerprint")

    for a in alerts:
        if a.get("fingerprint") == target_fp:
            continue
        if (target_ns and a.get("namespace") == target_ns) or \
           (target_container and a.get("container") == target_container):
            related_alerts.append(a)

    related_incidents = []
    for inc in incidents:
        if (target_ns and inc.get("namespace") == target_ns) or \
           (target_container and inc.get("deployment") == target_container):
            related_incidents.append(inc)

    return {
        "alert_rule": alert.get("rule"),
        "alert_namespace": target_ns,
        "alert_container": target_container,
        "related_alerts": related_alerts,
        "related_incidents": related_incidents,
        "correlation_count": len(related_alerts) + len(related_incidents),
    }


def classify_incident(incident: dict[str, Any]) -> dict[str, Any]:
    severity = str(incident.get("severity", "UNKNOWN")).upper()
    action = incident.get("response_action", "none")
    result = incident.get("result", "unknown")

    classification = {
        "severity": severity,
        "response_action": action,
        "outcome": result,
        "category": "unknown",
        "requires_attention": False,
    }

    if result == "response_failed":
        classification["category"] = "response_failure"
        classification["requires_attention"] = True
    elif result == "response_complete":
        classification["category"] = "contained"
    elif result == "observed_only":
        classification["category"] = "informational"
    elif result == "skipped_out_of_scope":
        classification["category"] = "out_of_scope"
    elif severity == "CRITICAL":
        classification["category"] = "critical_detection"
        classification["requires_attention"] = True

    return classification


def export_json(incidents: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump({"exported_at": _utc_now(), "count": len(incidents), "incidents": incidents}, fh, indent=2)


def export_csv(incidents: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["time", "event_rule", "severity", "namespace", "deployment",
              "pod", "response_action", "result", "dry_run"]
    with open(output_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for inc in incidents:
            writer.writerow(inc)


def persist_investigation_evidence(output_path: Path = CASE_LOG) -> dict[str, Any]:
    """Persist classified incident cases to the R2-allow-listed cases path.

    Uses atomic, bounded, deduplicated JSONL output. The source incident log
    is never modified.
    """
    from monitoring.evidence_store import append_jsonl, write_json

    incidents = _read_jsonl(INCIDENT_LOG)
    records: list[dict[str, Any]] = []
    for inc in incidents:
        record = dict(inc)
        record["classification"] = classify_incident(inc)
        record["investigated_at"] = _utc_now()
        records.append(record)
    key_fields = ("time", "event_rule", "severity", "namespace",
                  "deployment", "result", "response_action")
    detail = append_jsonl(output_path, records, key_fields=key_fields,
                          source="investigation-centre")
    primary_path = output_path.with_suffix(".json") if output_path.name.endswith(
        ".jsonl") else output_path
    result = write_json(primary_path, records, key_fields=key_fields,
                        source="investigation-centre")
    result["source_incidents"] = len(incidents)
    result["detail_log"] = detail
    return result


def main() -> int:
    try:
        print(json.dumps(persist_investigation_evidence(), indent=2,
                         sort_keys=True))
    except Exception as exc:  # noqa: BLE001 - never print a traceback
        print(json.dumps({"ok": False, "error": type(exc).__name__,
                          "detail": "investigation evidence persistence failed"}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())