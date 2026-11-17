"""Continuous collector: Falco event stream -> detector -> response engine.

This is the running wiring of the runtime pipeline. One process reads
Falco JSON-lines events (stdin), the real detector classifies each event
and appends alerts to the alert log, and every fresh alert is handed to
the real response engine, which records hash-chained incident records.

Laptop wiring (Kind cluster, Falco installed via monitoring/falco-values.yaml):

    kubectl logs -n monitoring -l app.kubernetes.io/name=falco -f | \\
        python -m monitoring.collector

or from a Falco JSON output file / named pipe. ``--dry-run`` plans every
response without touching the cluster; incidents are still recorded, so
the whole flow can be rehearsed safely end to end.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
_MONITORING = Path(__file__).resolve().parent
if str(_MONITORING) not in sys.path:
    sys.path.insert(0, str(_MONITORING))

import detector  # noqa: E402
import response  # noqa: E402


def collect(stream, alert_log=detector.DEFAULT_ALERT_LOG,
            incident_log=response.DEFAULT_INCIDENT_LOG, *, dry_run=False,
            respond=True, on_incident=None) -> dict:
    """Consume a Falco event stream continuously.

    Every sandbox alert is logged; every FRESH alert also goes through
    the response engine (whose own freshness, scope, policy and duplicate
    gates still apply). Returns counters describing what the stream did.
    """
    alert_log = Path(alert_log)
    incident_log = Path(incident_log)
    seen = detector._load_recent_fingerprints(alert_log)
    stats = {"events": 0, "ignored_events": 0, "alerts": 0,
             "stale_alerts": 0, "duplicate_alerts": 0, "responses": 0,
             "incidents": 0}
    for line in stream:
        stats["events"] += 1
        event = detector.parse_falco_event(line)
        if event is None:
            stats["ignored_events"] += 1
            continue
        alert = detector.classify_event(event)
        if alert is None:
            stats["ignored_events"] += 1
            continue
        written = detector.write_alert(alert, alert_log, seen=seen)
        if not written:
            stats["duplicate_alerts"] += 1
        else:
            stats["alerts"] += 1
        if not alert.get("fresh"):
            stats["stale_alerts"] += 1
        if not respond or not alert.get("fresh"):
            continue
        _code, incident = response.execute_response(
            alert, dry_run=dry_run, incident_log=incident_log)
        stats["responses"] += 1
        stats["incidents"] += 1
        if on_incident is not None:
            on_incident(incident)
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Continuous Falco -> detector -> response collector. "
                    "Reads Falco JSON-lines events from stdin.")
    parser.add_argument("--alert-log", type=Path,
                        default=detector.DEFAULT_ALERT_LOG)
    parser.add_argument("--incident-log", type=Path,
                        default=response.DEFAULT_INCIDENT_LOG)
    parser.add_argument("--dry-run", action="store_true",
                        help="Plan responses without executing kubectl; "
                             "incidents are still recorded.")
    parser.add_argument("--no-respond", action="store_true",
                        help="Detect and log only; never invoke the "
                             "response engine.")
    args = parser.parse_args(argv)

    def note(incident):
        print(f"[collector] {incident['event_rule']} -> "
              f"{incident['result']}", file=sys.stderr)

    stats = collect(sys.stdin, args.alert_log, args.incident_log,
                    dry_run=args.dry_run, respond=not args.no_respond,
                    on_incident=note)
    print(f"[collector] stream ended: {stats['alerts']} alert(s), "
          f"{stats['responses']} response(s), "
          f"{stats['ignored_events']} ignored event(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
