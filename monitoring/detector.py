#!/usr/bin/env python3
"""Runtime alert detector for the Secure Container Sandbox (Module 4).

Reads Falco JSON events from stdin (typically via
``kubectl logs -f <falco-pod> -c falco | python monitoring/detector.py``),
filters for events matching our sandbox rules, classifies them, and
appends JSON-lines alerts to ``monitoring/alerts/alert-log.jsonl``.

Phase 2 behaviour:

- Event normalization with UTC timestamps, workload identity
  (namespace/pod/container) and MITRE ATT&CK mapping.
- Project severity classification from SANDBOX_RULES; the raw Falco
  priority is kept alongside as ``falco_priority``.
- Fresh-event identification: every alert carries ``fresh`` (bool).
  Only fresh events count toward exit codes, so historical alerts can
  never trigger a response. Stale events are still recorded as
  observational entries.
- Fail-closed timestamps: an event with an unparseable timestamp is
  treated as not fresh. An event with no timestamp is stamped with its
  ingestion time (it has just arrived, so it is fresh).
- Nanosecond timestamps: Falco emits 9-digit fractions that
  ``datetime.fromisoformat`` rejects on Python < 3.11, which previously
  disabled stale detection entirely on those versions. Parsing is
  normalized here so behaviour is identical everywhere.
- Time-windowed deduplication: an identical fingerprint within
  ``--dedupe-window`` seconds is suppressed; a repeat incident after the
  window is a new alert (permanent suppression would hide real repeats).
- ``--allow-stale`` actually works: it re-admits stale events for
  analysis replays, marking them with ``stale_override``.

Exit codes (deterministic, for use by Module 5 automation):
    0 - ran successfully, no fresh alerts observed (or --allow-alerts used)
    1 - one or more fresh CRITICAL alerts were observed
    2 - only fresh WARNING (or lower) alerts were observed
    3 - usage / configuration error

This component is detection-only: it never modifies the workload.
Enforcement remains deterministic and belongs to Module 5.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

# Falco rule names produced by monitoring/falco-rules/sandbox-rules.yaml,
# mapped to the project's own severity classification.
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

# Freshness window: events older than this are observational only and can
# never trigger exit codes (and therefore responses). Live piping from
# `kubectl logs -f` delivers events within seconds, so 5 minutes is generous.
DEFAULT_STALE_TTL_SECONDS = 300

# Deduplication window: identical fingerprints inside this window are
# suppressed; after it, a repeat is a new alert. 0 = dedupe forever.
DEFAULT_DEDUPE_WINDOW_SECONDS = 300

# ISO-8601 with optional fractional seconds and timezone (Z or +-HH:MM/HHMM).
_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?"
    r"(Z|[+-]\d{2}:?\d{2})?$")


def _parse_event_time(value):
    """Parse a Falco timestamp into an aware UTC datetime, or return None.

    Falco emits nanosecond fractions; normalize to microseconds so the
    result does not depend on the Python version in use.
    """
    if not value:
        return None
    match = _TS_RE.match(str(value).strip())
    if not match:
        return None
    head, frac, tz = match.groups()
    frac = (frac or "")[:6].ljust(6, "0")
    if tz in (None, "Z"):
        tz = "+00:00"
    elif re.fullmatch(r"[+-]\d{4}", tz):
        tz = tz[:3] + ":" + tz[3:]
    try:
        parsed = datetime.fromisoformat(f"{head}.{frac}{tz}")
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc)


def _freshness(event_time_str, ttl_seconds, now=None):
    """Return ``(fresh, event_time_iso)`` for an event timestamp.

    Fail closed: a present-but-unparseable timestamp is not fresh.
    A missing timestamp means the event has just arrived; stamp it with
    the ingestion time and treat it as fresh.
    """
    now = now or datetime.now(timezone.utc)
    if not event_time_str:
        return True, now.isoformat()
    parsed = _parse_event_time(event_time_str)
    if parsed is None:
        return False, str(event_time_str)
    age = (now - parsed).total_seconds()
    return age <= ttl_seconds, parsed.isoformat()


def _fingerprint(alert):
    key = "|".join(str(alert.get(k, "")) for k in
                   ("rule", "container", "image", "namespace", "output"))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def parse_falco_event(line):
    line = line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    return event if isinstance(event, dict) else None


def _text(value):
    """Return ``value`` when it is a string, else '' (never raises)."""
    return value if isinstance(value, str) else ""


def classify_event(event, ttl_seconds=DEFAULT_STALE_TTL_SECONDS,
                   config=None):
    """Normalize a Falco event into an alert, or return None to ignore it.

    Non-sandbox rules are ignored. Stale events are still returned, marked
    ``fresh: False`` so they are recorded but can never trigger responses.
    """
    rule = event.get("rule", "")
    if not isinstance(rule, str) or rule not in SANDBOX_RULES:
        return None
    fresh, event_time = _freshness(event.get("time"), ttl_seconds)
    falco_priority = str(event.get("priority", "UNKNOWN")).upper()
    output = _text(event.get("output", ""))
    fields = event.get("output_fields")
    if not isinstance(fields, dict):
        fields = {}
    container_obj = event.get("container")
    if not isinstance(container_obj, dict):
        container_obj = {}
    # Untrusted event content: every identity field must be a plain string
    # (or None) so a malformed event can never raise inside the pipeline.
    container = _text(container_obj.get("name")
                      or event.get("container_name")
                      or fields.get("container.name")) or None
    image = _text(container_obj.get("image")
                  or fields.get("container.image.repository")) or None
    namespace = _text(fields.get("k8s.ns.name")
                      or event.get("namespace_name")) or None
    pod = _text(fields.get("k8s.pod.name") or event.get("pod_name")) or None
    workload = "/".join(part for part in (namespace, pod) if part) or None
    tags = event.get("tags", [])
    if not isinstance(tags, list):
        tags = []
    tags = [t for t in tags if isinstance(t, str)]
    mitre = MITRE_ATTACK_MAP.get(rule, {
        "tactic": "Unknown",
        "technique": "T0000 - Unknown",
        "description": "No MITRE ATT&CK mapping available.",
    })
    severity = SANDBOX_RULES[rule]
    if config is not None:
        # Multi-workload config: per-namespace severity overrides win.
        from monitoring import workload_config
        spec = workload_config.policy_for(config, namespace or "")
        if spec:
            severity = spec["severity_overrides"].get(rule, severity)
    alert = {
        "time": event_time,
        "rule": rule,
        # Project classification governs; Falco priority is kept for context.
        "severity": severity,
        "falco_priority": falco_priority,
        "output": output,
        "container": container,
        "image": image,
        "namespace": namespace,
        "pod": pod,
        "workload": workload,
        "tags": tags,
        "fresh": fresh,
        "stale": not fresh,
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


def _load_recent_fingerprints(log_path):
    """Map fingerprint -> latest recorded detection_time in the log."""
    seen = {}
    if not log_path.exists():
        return seen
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
                    seen[rec["fingerprint"]] = rec.get("detection_time")
    except OSError:
        pass
    return seen


# Backwards-compatible alias for older callers (returns just the keys).
def _load_previous_fingerprints(log_path):
    return set(_load_recent_fingerprints(log_path))


def write_alert(alert, log_path=DEFAULT_ALERT_LOG, dedupe=True, seen=None,
                dedupe_window=DEFAULT_DEDUPE_WINDOW_SECONDS):
    """Append an alert unless an identical fingerprint is inside the window.

    ``seen`` may carry a preloaded fingerprint map so a run does not
    re-read the whole log per alert. A ``dedupe_window`` of 0 dedupes
    forever (previous behaviour).
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if dedupe:
        if seen is None:
            seen = _load_recent_fingerprints(log_path)
        fingerprint = alert.get("fingerprint")
        last_seen = seen.get(fingerprint)
        if last_seen is not None:
            duplicate = dedupe_window == 0
            if not duplicate:
                last_dt = _parse_event_time(last_seen)
                cur_dt = _parse_event_time(alert.get("detection_time"))
                if last_dt is None or cur_dt is None:
                    duplicate = True  # cannot compare: suppress, fail safe
                else:
                    duplicate = abs((cur_dt - last_dt).total_seconds()) \
                        <= dedupe_window
            if duplicate:
                return False
        seen[fingerprint] = alert.get("detection_time")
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


def run(stream, log_path=DEFAULT_ALERT_LOG, dedupe=True, reject_stale=True,
        ttl_seconds=DEFAULT_STALE_TTL_SECONDS,
        dedupe_window=DEFAULT_DEDUPE_WINDOW_SECONDS):
    """Process a Falco event stream.

    Returns ``(exit_code, alerts)``. The exit code reflects fresh alerts
    only; stale events are recorded as observational entries. With
    ``reject_stale=False`` stale events are re-admitted and marked with
    ``stale_override`` for honest analysis replays.
    """
    alerts = []
    seen = _load_recent_fingerprints(log_path) if dedupe else None
    for line in stream:
        event = parse_falco_event(line)
        if event is None:
            continue
        alert = classify_event(event, ttl_seconds=ttl_seconds)
        if alert is None:
            continue
        if not reject_stale and not alert["fresh"]:
            alert["fresh"] = True
            alert["stale"] = False
            alert["stale_override"] = True
        if write_alert(alert, log_path, dedupe=dedupe, seen=seen,
                       dedupe_window=dedupe_window):
            alerts.append(alert)
    triggering = [a for a in alerts if a.get("fresh")]
    return exit_code_for(triggering), alerts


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
        "--dedupe-window", type=int, default=DEFAULT_DEDUPE_WINDOW_SECONDS,
        help="Seconds during which identical alerts are suppressed "
             "(0 = suppress forever). Default: %(default)s.")
    parser.add_argument(
        "--stale-ttl", type=int, default=DEFAULT_STALE_TTL_SECONDS,
        help="Seconds after which an event is stale and cannot trigger "
             "exit codes. Default: %(default)s.")
    parser.add_argument(
        "--allow-stale", action="store_true",
        help="Re-admit stale events (analysis replays); they are marked "
             "with stale_override.")
    args = parser.parse_args(argv)
    code, alerts = run(sys.stdin, args.alert_log,
                       dedupe=not args.no_dedupe,
                       reject_stale=not args.allow_stale,
                       ttl_seconds=args.stale_ttl,
                       dedupe_window=args.dedupe_window)
    for alert in alerts:
        marker = "" if alert.get("fresh") else " (stale, observational)"
        print(f"[ALERT] {alert['severity']:8s} {alert['rule']}: "
              f"{alert['output']}{marker}", file=sys.stderr)
    if args.allow_alerts:
        return 0
    return code


if __name__ == "__main__":
    sys.exit(main())
