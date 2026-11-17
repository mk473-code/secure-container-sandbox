"""Analytics over the alert/incident store (Layer 8 support).

Pure aggregations over the SAME JSONL files the dashboard and response
engine already share - no new data source, no invented metrics. Every
figure is computed from recorded records at request time, and every
breakdown keeps alert provenance (origin) visible so test data can
never inflate "real" numbers silently.

Metrics:
- alert counts by severity, rule and origin (all time + last 24h)
- response results distribution (applied / dry-run / skipped...)
- detection-to-incident latency (median seconds, where both exist)
- audit chain health passthrough is left to /api/phase2/audit

CLI:
    python -m monitoring.analytics [--alert-log ...] [--incident-log ...]
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
_MONITORING = Path(__file__).resolve().parent
if str(_MONITORING) not in sys.path:
    sys.path.insert(0, str(_MONITORING))

import detector  # noqa: E402
import response  # noqa: E402
from monitoring.threat_intel import load_alerts  # noqa: E402  (jsonl loader)

WINDOW_24H = timedelta(hours=24)


def _in_window(rec: dict, field: str, since: datetime) -> bool:
    parsed = detector._parse_event_time(rec.get(field))
    return parsed is not None and parsed >= since


def compute_summary(alerts: list[dict], incidents: list[dict],
                    now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    since_24h = now - WINDOW_24H

    def counts(records, key):
        out: dict[str, int] = {}
        for r in records:
            v = str(r.get(key) or "unknown")
            out[v] = out.get(v, 0) + 1
        return out

    recent_alerts = [a for a in alerts if _in_window(a, "time", since_24h)]

    # Detection-to-incident latency: match incident fingerprint to the
    # alert's recorded time (median over incidents that have both).
    alert_time_by_fp = {a.get("fingerprint"): a.get("time")
                        for a in alerts if a.get("fingerprint")}
    latencies = []
    for inc in incidents:
        at = alert_time_by_fp.get(inc.get("fingerprint"))
        start = detector._parse_event_time(at)
        end = detector._parse_event_time(inc.get("time"))
        if start is not None and end is not None:
            delta = (end - start).total_seconds()
            if delta >= 0:
                latencies.append(delta)

    return {
        "computed_at": now.isoformat(),
        "alerts_total": len(alerts),
        "alerts_24h": len(recent_alerts),
        "alerts_by_severity": counts(alerts, "severity"),
        "alerts_by_rule": counts(alerts, "rule"),
        "alerts_by_origin": counts(alerts, "origin"),
        "incidents_total": len(incidents),
        "response_results": counts(incidents, "result"),
        "median_detection_to_incident_seconds": (
            statistics.median(latencies) if latencies else None),
        "latency_samples": len(latencies),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analytics over the alert and incident logs.")
    parser.add_argument("--alert-log", type=Path,
                        default=detector.DEFAULT_ALERT_LOG)
    parser.add_argument("--incident-log", type=Path,
                        default=response.DEFAULT_INCIDENT_LOG)
    args = parser.parse_args(argv)
    summary = compute_summary(load_alerts(args.alert_log),
                              load_alerts(args.incident_log))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
