#!/usr/bin/env python3
"""Runtime alert detector for the Secure Container Sandbox (Module 4).

Reads Falco JSON events from stdin (typically via
``kubectl logs -f <falco-pod> -c falco | python monitoring/detector.py``),
filters for events matching our sandbox rules, classifies them, and
appends JSON-lines alerts to ``monitoring/alerts/alert-log.jsonl``.

Phase 2 enhancements:
    - Event deduplication via alert fingerprint (rule + container + output hash)
    - Stale event rejection (TTL-based on event time)
    - Normalized event fields with MITRE ATT&CK mapping
    - Timestamp tracking with UTC normalization
    - Severity classification (CRITICAL / WARNING / INFO)
    - Fresh-event identification vs historical alert detection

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
import hashlib
import json
import os
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Falco rule names produced by monitoring/falco-rules/sandbox-rules.yaml.
SANDBOX_RULES = {
    "Sandbox Shell Spawned": "CRITICAL",
    "Sandbox Sensitive File Access": "CRITICAL",
    "Sandbox Package Manager Execution": "WARNING",
    "Sandbox Unexpected Binary Execution": "WARNING",
    "Sandbox Network Connection Attempt": "CRITICAL",
    "Sandbox Privilege Escalation Attempt": "CRITICAL",
    "Sandbox Binary from Writable Path": "WARNING",
    "Sandbox Encoded Command Execution": "WARNING",
}

SEVERITY_RANK = {"CRITICAL": 3, "ERROR": 2, "WARNING": 1, "NOTICE": 0,
                 "INFORMATIONAL": 0, "DEBUG": 0}

# MITRE ATT&CK mapping for sandbox rules (tactic -> technique).
MITRE_ATTACK_MAP = {
    "Sandbox Shell Spawned": {
        "tactic": "Execution",
        "technique": "T1059 - Command and Scripting Interpreter",
        "description": "Adversaries may abuse command and script interpreters to execute commands.",
    },
    "Sandbox Sensitive File Access": {
        "tactic": "Credential Access",
        "technique": "T1552 - Unsecured Credentials",
        "description": "Adversaries may search for unsecured credentials in files.",
    },
    "Sandbox Package Manager Execution": {
        "tactic": "Persistence",
        "technique": "T1505 - Server Software Component",
        "description": "Adversaries may abuse package managers to install malicious software.",
    },
    "Sandbox Unexpected Binary Execution": {
        "tactic": "Execution",
        "technique": "T1204 - User Execution",
        "description": "Adversaries may rely upon user execution to run malicious binaries.",
    },
    "Sandbox Network Connection Attempt": {
        "tactic": "Command and Control",
        "technique": "T1071 - Application Layer Protocol",
        "description": "Adversaries may communicate using application layer protocols.",
    },
    "Sandbox Privilege Escalation Attempt": {
        "tactic": "Privilege Escalation",
        "technique": "T1548 - Abuse Elevation Control Mechanism",
        "description": "Adversaries may attempt to elevate privileges.",
    },
    "Sandbox Binary from Writable Path": {
        "tactic": "Defense Evasion",
        "technique": "T1036 - Masquerading",
        "description": "Adversaries may execute from writable paths to evade detection.",
    },
    "Sandbox Encoded Command Execution": {
        "tactic": "Defense Evasion",
        "technique": "T1027 - Obfuscated Files or Information",
        "description": "Adversaries may encode commands to evade detection.",
    },
}

DEFAULT_ALERT_LOG = Path(__file__).with_name("alerts") / "alert-log.jsonl"

# Stale event TTL: events older than this many seconds are rejected as stale.
# Historical alerts must never trigger new responses accidentally.
STALE_EVENT_TTL_SECONDS = 86400  # 24 hours


def _fingerprint(alert):
    key = "|".join(str(alert.get(k, "")) for k in
                   ("rule", "container", "image", "namespace", "output"))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _is_stale(event_time_str, ttl_seconds=STALE_EVENT_TTL_SECONDS):
    try:
        event_time = datetime.fromisoformat(
            str(event_time_str).replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return False
    now = datetime.now(timezone.utc)
    if event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=timezone.utc)
    return (now - event_time).total_seconds() > ttl_seconds


def parse_falco_event(line):
    line = line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    return event if isinstance(event, dict) else None


def classify_event(event):
    rule = event.get("rule", "")
    if rule not in SANDBOX_RULES:
        return None
    event_time = event.get("time") or datetime.now(timezone.utc).isoformat()
    if _is_stale(event_time):
        return None
    falco_priority = str(event.get("priority", "UNKNOWN")).upper()
    output = event.get("output", "")
    fields = event.get("output_fields") or {}
    container = (event.get("container", {}) or {}).get("name") \
        or event.get("container_name") \
        or fields.get("container.name")
    image = (event.get("container", {}) or {}).get("image") \
        or fields.get("container.image.repository")
    namespace = fields.get("k8s.ns.name") or event.get("namespace_name")
    pod = fields.get("k8s.pod.name") or event.get("pod_name")
    mitre = MITRE_ATTACK_MAP.get(rule, {
        "tactic": "Unknown",
        "technique": "T0000 - Unknown",
        "description": "No MITRE ATT&CK mapping available.",
    })
    alert = {
        "time": event_time,
        "rule": rule,
        "severity": falco_priority,
        "output": output,
        "container": container,
        "image": image,
        "namespace": namespace,
        "pod": pod,
        "tags": event.get("tags", []),
        "fingerprint": _fingerprint({
            "rule": rule,
            "container": container or "",
            "image": image or "",
            "namespace": namespace or "",
            "output": output,
        }),
        "mitre_tactic": mitre["tactic"],
        "mitre_technique": mitre["technique"],
        "mitre_description": mitre["description"],
        "normalized": True,
        "detection_time": datetime.now(timezone.utc).isoformat(),
    }
    return alert


def _load_previous_fingerprints(log_path):
    fingerprints = set()
    if not log_path.exists():
        return fingerprints
    try:
        with open(log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict) and rec.get("fingerprint"):
                    fingerprints.add(rec["fingerprint"])
    except OSError:
        pass
    return fingerprints


def write_alert(alert, log_path=DEFAULT_ALERT_LOG, dedupe=True):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if dedupe:
        seen = _load_previous_fingerprints(log_path)
        if alert.get("fingerprint") in seen:
            return False
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(alert, separators=(",", ":")) + "\n")
    return True


def max_severity(alerts):
    severities = [a.get("severity", "").upper() for a in alerts
                  if a.get("severity")]
    if not severities:
        return None
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, -1))


def exit_code_for(alerts):
    if not alerts:
        return 0
    top = max_severity(alerts)
    if top in ("CRITICAL", "ERROR"):
        return 1
    return 2


def run(stream, log_path=DEFAULT_ALERT_LOG, dedupe=True, reject_stale=True):
    alerts = []
    for line in stream:
        event = parse_falco_event(line)
        if event is None:
            continue
        alert = classify_event(event)
        if alert is None:
            continue
        if write_alert(alert, log_path, dedupe=dedupe):
            alerts.append(alert)
    return exit_code_for(alerts), alerts


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detect suspicious runtime activity from Falco output.")
    parser.add_argument(
        "--alert-log", type=Path, default=DEFAULT_ALERT_LOG,
        help="Path of the JSON-lines alert log")
    parser.add_argument(
        "--allow-alerts", action="store_true",
        help="Do not fail when alerts are observed; just log them.")
    parser.add_argument(
        "--no-dedupe", action="store_true",
        help="Disable alert deduplication.")
    parser.add_argument(
        "--allow-stale", action="store_true",
        help="Do not reject stale (old) events.")
    args = parser.parse_args(argv)
    code, alerts = run(sys.stdin, args.alert_log,
                       dedupe=not args.no_dedupe,
                       reject_stale=not args.allow_stale)
    for alert in alerts:
        print(f"[ALERT] {alert['severity']:8s} {alert['rule']}: "
              f"{alert['output']}", file=sys.stderr)
    if args.allow_alerts:
        return 0
    return code


if __name__ == "__main__":
    sys.exit(main())
