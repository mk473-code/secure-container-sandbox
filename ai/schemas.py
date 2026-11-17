"""Schemas for the AI analysis layer (ai/schemas).

Defines the input (incident) contract and the output (analysis record)
contract, plus validation and a deterministic rule-based analysis that
never requires a live model.
"""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# The analysis log is tamper-evident too: every appended analysis record
# joins the same hash chain scheme as the incident log (monitoring/audit.py).
_MONITORING_DIR = Path(__file__).resolve().parents[1] / "monitoring"
if str(_MONITORING_DIR) not in sys.path:
    sys.path.insert(0, str(_MONITORING_DIR))
from audit import append_chained  # noqa: E402

ANALYSIS_REQUIRED_FIELDS = (
    "analysis_id",
    "incident_time",
    "event_rule",
    "severity",
    "summary",
    "why_suspicious",
    "threat_classification",
    "likely_impact",
    "investigation_steps",
    "defensive_recommendations",
    "deterministic_response",
    "model",
    "degraded",
    "created",
)

# Deterministic, rule-based content (no model). These map the incident's
# own structured fields to bounded, factual analysis text.
_RULE_MEANING = {
    "Sandbox Shell Spawned": ("Unauthorized execution inside the sandbox",
                              "The hardened sandbox runs only the Flask "
                              "process; any shell implies execution outside "
                              "the web-serving path."),
    "Sandbox Sensitive File Access": ("Credential / sensitive-file access",
                                      "The sandbox app never reads host "
                                      "credential files; such access suggests "
                                      "an attacker enumerating secrets."),
    "Sandbox Package Manager Execution": ("Unexpected software installation",
                                          "Package managers should never run "
                                          "inside the read-only, immutable "
                                          "image."),
    "Sandbox Unexpected Binary Execution": ("Unexpected tooling execution",
                                            "Network / scanning tools should "
                                            "not be present or run inside the "
                                            "sandbox image."),
}


def _rule_based_fields(rule: str):
    cls, why = _RULE_MEANING.get(
        rule,
        ("Runtime anomaly",
         "The behavior does not match the expected sandbox workload."))
    return cls, why


_RESULT_PHRASES = {
    "response_complete": "automatic response was applied and verified",
    "dry_run_planned": ("response was planned in dry-run mode only; no "
                        "cluster action was taken"),
    "skipped_stale": "no response: the event was stale (historical)",
    "skipped_duplicate": "no response: a duplicate of an already-handled alert",
    "skipped_out_of_scope": "no response: outside the authorized workload scope",
    "observed_only": "observational event; no response action by policy",
    "no_action_required": "no response action required by policy",
    "response_failed": "the automatic response FAILED; see the incident steps",
}


def _impact_phrase(incident: dict) -> str:
    result = str(incident.get("result") or "")
    if result == "response_complete":
        return ("Potential compromise of the sandbox workload. The "
                "deterministic response isolated and replaced the affected "
                "pod, so blast radius was contained.")
    if result == "dry_run_planned":
        return ("Potential compromise of the sandbox workload. The response "
                "was only planned (dry-run); the workload is still running "
                "as-is until a live response or operator action occurs.")
    return ("Potential compromise of the sandbox workload. No containment "
            "action was applied to this workload (see the response outcome).")


def _result_phrase(incident: dict) -> str:
    return _RESULT_PHRASES.get(str(incident.get("result") or ""),
                               "response outcome unknown")


def rule_based_analysis(incident: dict) -> dict:
    """Produce a deterministic, rule-based analysis of an incident.

    Does NOT require any model or network. Always succeeds.
    """
    rule = incident.get("event_rule") or "Unknown Rule"
    severity = incident.get("severity") or "UNKNOWN"
    classification, why = _rule_based_fields(rule)

    response = incident.get("response_action") or "none"
    result = incident.get("result")
    replacement = incident.get("replacement_status")
    deterministic_response = (
        f"action={response}; result={result or 'n/a'}; "
        f"replacement={replacement or 'n/a'}; "
        f"verification={incident.get('verification') or 'n/a'}")

    now = datetime.now(timezone.utc).isoformat()
    return {
        "analysis_id": str(uuid.uuid4()),
        "incident_time": incident.get("time") or now,
        "event_rule": rule,
        "severity": severity,
        "summary": (f"{rule} ({severity}) in "
                    f"{incident.get('namespace')}/{incident.get('deployment')} "
                    f"- {_result_phrase(incident)}"),
        "why_suspicious": why,
        "threat_classification": classification,
        "likely_impact": _impact_phrase(incident),
        "investigation_steps": [
            "Review the Falco event timeline for the affected window.",
            "Check the replaced pod's image provenance against the gated "
            "baseline.",
            "Look for persistence or lateral-movement indicators in adjacent "
            "workloads.",
        ],
        "defensive_recommendations": [
            "Restrict kubectl exec via RBAC to reduce interactive access.",
            "Consider a stricter seccomp profile.",
            "Add image supply-chain pinning / provenance verification.",
        ],
        "deterministic_response": deterministic_response,
        "model": "rule-based",
        "degraded": True,
        "created": now,
    }


def validate_analysis_record(record: dict) -> list[str]:
    """Return a list of problems if *record* is missing/wrong fields."""
    problems = []
    for field in ANALYSIS_REQUIRED_FIELDS:
        if field not in record:
            problems.append(f"missing {field}")
        elif field in ("investigation_steps", "defensive_recommendations"):
            if not isinstance(record[field], list):
                problems.append(f"{field} must be a list")
        elif not isinstance(record[field], (str, bool, int)):
            if record[field] is None:
                problems.append(f"{field} is None")
    return problems


def load_incidents(path: Path) -> list[dict]:
    """Load JSON-lines incidents from *path*; ignore malformed lines.

    Returns only valid dict records, preserving order.
    """
    incidents = []
    if not path.exists():
        return incidents
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                incidents.append(obj)
    return incidents


def append_analysis(record: dict, path: Path) -> None:
    """Append one analysis record to *path* as a hash-chained entry.

    Uses monitoring/audit.append_chained so analysis output gets the
    same tamper-evidence as the incident log: editing or reordering
    past analysis is detectable with audit.verify_chain.
    """
    append_chained(record, path)


def _parse_iso(value: str):
    """Best-effort parse of an ISO-8601 timestamp to a naive datetime."""
    from datetime import datetime as _dt
    text = (value or "").replace("Z", "+00:00")
    try:
        return _dt.fromisoformat(text)
    except ValueError:
        return None


def filter_incidents(incidents: list[dict], *, since=None, rule=None,
                     severity=None) -> list[dict]:
    """Return incidents matching optional since/rule/severity filters.

    ``since`` is an ISO timestamp string; only incidents with a ``time``
    >= since are kept (best-effort; unparseable times are kept).
    """
    result = []
    for inc in incidents:
        if rule and inc.get("event_rule") != rule:
            continue
        if severity and str(inc.get("severity", "")).upper() != severity.upper():
            continue
        if since:
            inc_time = _parse_iso(str(inc.get("time", "")))
            since_time = _parse_iso(since)
            if inc_time is not None and since_time is not None \
                    and inc_time < since_time:
                continue
        result.append(inc)
    return result
