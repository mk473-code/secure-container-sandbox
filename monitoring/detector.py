#!/usr/bin/env python3
"""Runtime alert detector for the Secure Container Sandbox (Module 4).

Reads Falco JSON events from stdin (typically via
``kubectl logs -f <falco-pod> -c falco | python monitoring/detector.py``),
filters for events matching our sandbox rules, classifies them, and
appends JSON-lines alerts to ``monitoring/alerts/alert-log.jsonl``.

Exit codes (deterministic, for later use by Module 5 automation):
    0 - ran successfully, no alerts observed (or --allow-alerts used)
    1 - one or more CRITICAL alerts were observed
    2 - only WARNING (or lower) alerts were observed
    3 - usage / configuration error

This component is detection-only: it never modifies the workload.
Enforcement remains deterministic and belongs to Module 5.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Falco rule names produced by monitoring/falco-rules/sandbox-rules.yaml.
SANDBOX_RULES = {
    "Sandbox Shell Spawned": "CRITICAL",
    "Sandbox Sensitive File Access": "CRITICAL",
    "Sandbox Package Manager Execution": "WARNING",
    "Sandbox Unexpected Binary Execution": "WARNING",
}

SEVERITY_RANK = {"CRITICAL": 3, "ERROR": 2, "WARNING": 1, "NOTICE": 0,
                 "INFORMATIONAL": 0, "DEBUG": 0}

DEFAULT_ALERT_LOG = Path(__file__).with_name("alerts") / "alert-log.jsonl"


def parse_falco_event(line: str) -> dict | None:
    """Parse one line of Falco output.

    Returns the parsed JSON object, or None if the line is not a JSON
    event (e.g. Falco startup banners).
    """
    line = line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    return event if isinstance(event, dict) else None


def classify_event(event: dict) -> dict | None:
    """Classify a Falco event.

    Returns an alert dict for sandbox-rule events we care about,
    or None for events outside the sandbox ruleset.
    """
    rule = event.get("rule", "")
    if rule not in SANDBOX_RULES:
        return None

    falco_priority = str(event.get("priority", "UNKNOWN")).upper()
    output = event.get("output", "")
    event_time = event.get("time") or datetime.now(timezone.utc).isoformat()

    fields = event.get("output_fields") or {}
    container = (event.get("container", {}) or {}).get("name") \
        or event.get("container_name") \
        or fields.get("container.name")
    image = (event.get("container", {}) or {}).get("image") \
        or fields.get("container.image.repository")
    # Workload identification for Module 5 response scoping (additive).
    namespace = fields.get("k8s.ns.name") or event.get("namespace_name")
    pod = fields.get("k8s.pod.name") or event.get("pod_name")

    return {
        "time": event_time,
        "rule": rule,
        "severity": falco_priority,
        "output": output,
        "container": container,
        "image": image,
        "namespace": namespace,
        "pod": pod,
        "tags": event.get("tags", []),
    }


def write_alert(alert: dict, log_path: Path = DEFAULT_ALERT_LOG) -> None:
    """Append one alert to the JSON-lines alert log."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(alert, separators=(",", ":")) + "\n")


def max_severity(alerts: list[dict]) -> str | None:
    """Return the highest observed severity among alerts."""
    severities = [a.get("severity", "").upper() for a in alerts
                  if a.get("severity")]
    if not severities:
        return None
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, -1))


def exit_code_for(alerts: list[dict]) -> int:
    """Deterministic exit code for observed alerts (Module 5 contract)."""
    if not alerts:
        return 0
    top = max_severity(alerts)
    if top in ("CRITICAL", "ERROR"):
        return 1
    return 2


def run(stream, log_path: Path = DEFAULT_ALERT_LOG) -> tuple[int, list[dict]]:
    """Consume a Falco output stream; returns (exit_code, alerts)."""
    alerts: list[dict] = []
    for line in stream:
        event = parse_falco_event(line)
        if event is None:
            continue
        alert = classify_event(event)
        if alert is not None:
            write_alert(alert, log_path)
            alerts.append(alert)
    return exit_code_for(alerts), alerts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect suspicious runtime activity from Falco output.")
    parser.add_argument(
        "--alert-log", type=Path, default=DEFAULT_ALERT_LOG,
        help="Path of the JSON-lines alert log (default: monitoring/alerts/alert-log.jsonl)")
    parser.add_argument(
        "--allow-alerts", action="store_true",
        help="Do not fail (exit non-zero) when alerts are observed; just log them.")
    args = parser.parse_args(argv)

    code, alerts = run(sys.stdin, args.alert_log)

    for alert in alerts:
        print(f"[ALERT] {alert['severity']:8s} {alert['rule']}: "
              f"{alert['output']}", file=sys.stderr)

    if args.allow_alerts:
        return 0
    return code


if __name__ == "__main__":
    sys.exit(main())
