#!/usr/bin/env python3
"""Automated incident response for the Secure Container Sandbox (Module 5).

Consumes classified alerts produced by ``monitoring/detector.py``
(JSON lines on stdin, or a single alert file) and executes a
deterministic, narrowly-scoped response policy:

    CRITICAL alert  -> isolate (scale Deployment to 0),
                       replace (scale back to 1: fresh pods from the
                       same known-good, security-gated spec),
                       verify (Deployment Ready + /health + Module 3
                       security controls intact)
    WARNING alert   -> log/observe only (never destructive)
    unknown alert   -> no action
    out-of-scope
    workload        -> no action (incident recorded as skipped)
    stale alert     -> no action (incident recorded as skipped)

Safety properties (per the Phase 2 specification):

- Fail closed: unknown namespaces, unknown workloads, unknown rules,
  unknown severities and unvalidated timestamps all get no action.
- Freshness is validated by the responder itself from the event time -
  a ``fresh`` flag inside the alert is never trusted on its own, so
  historical alerts can never trigger a new response. Missing or
  unparseable timestamps are rejected.
- Duplicate prevention: a completed (or dry-run planned) response for
  the same alert fingerprint inside the duplicate window is not
  re-executed. Failed responses may be retried.
- Explicit workload allowlist: only ALLOWED_WORKLOADS inside
  ALLOWED_NAMESPACE is ever touched. Unrelated Kubernetes workloads can
  never be affected.
- Alert content is data, never commands: no alert-provided string is
  ever executed.
- Rollback: if isolation succeeded but a later step fails, the
  responder attempts to restore the workload (scale back to 1) and
  records the outcome.
- DRY-RUN mode (``--dry-run``) plans and records every step without
  executing any cluster command.

Incident records are appended to the tamper-evident hash-chained log
``monitoring/incidents/incident-log.jsonl`` (see monitoring/audit.py).

Exit codes:
    0 - nothing required a response (clean / warning-only / out-of-scope
        / stale / duplicate)
    1 - response executed and verified successfully (or dry-run planned)
    4 - response was attempted but failed
    5 - usage error
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Reuse the Module 4 classification contract (do not duplicate it).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from detector import (  # noqa: E402
    SANDBOX_RULES,
    SEVERITY_RANK,
    _fingerprint,
    _parse_event_time,
)
from audit import append_chained  # noqa: E402

# ---------------------------------------------------------------------------
# Response policy — deterministic, no AI.
# ---------------------------------------------------------------------------
# Namespaces/workloads the responder is allowed to touch. Anything else is
# refused by design.
ALLOWED_NAMESPACE = "secure-container-sandbox"
ALLOWED_WORKLOADS = {"secure-container-sandbox"}

SEVERITY_RESPONSE = {
    "CRITICAL": "isolate_and_replace",
    "ERROR": "isolate_and_replace",
    "WARNING": "observe",
}

DEFAULT_INCIDENT_LOG = Path(__file__).with_name("incidents") / "incident-log.jsonl"
HEALTH_URL = "http://localhost:5000/health"
ROLLOUT_TIMEOUT = "120s"

# Freshness window for alerts, validated independently of the detector.
STALE_TTL_SECONDS = 300

# Window during which a completed response for the same fingerprint is
# treated as a duplicate and not re-executed.
DUPLICATE_WINDOW_SECONDS = 600

# Module 3 security controls that must remain intact after replacement.
SECURITY_CHECKS = {
    "runAsNonRoot": ".spec.template.spec.securityContext.runAsNonRoot",
    "allowPrivilegeEscalation":
        ".spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation",
    "capabilitiesDropAll":
        ".spec.template.spec.containers[0].securityContext.capabilities.drop[0]",
    "readOnlyRootFilesystem":
        ".spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem",
    "seccompProfile":
        ".spec.template.spec.securityContext.seccompProfile.type",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def kubectl(args: list[str], timeout: int = 60) -> tuple[int, str]:
    """Run a kubectl command; returns (returncode, output).

    Honors SCS_KUBECTL_CONTEXT: when set, every call is pinned to that
    kube context so a response can never land on whatever cluster the
    user's default context happens to point at.
    """
    cmd = ["kubectl"]
    ctx = os.environ.get("SCS_KUBECTL_CONTEXT")
    if ctx:
        cmd += ["--context", ctx]
    cmd += args
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except FileNotFoundError:
        return 127, "kubectl not found"
    except subprocess.TimeoutExpired:
        return 124, f"kubectl timed out: {' '.join(cmd)}"


def workload_scope(alert: dict, config: dict | None = None) -> dict | None:
    """Extract and validate the affected workload from an alert.

    Returns {"namespace", "deployment", "pod"} when the alert belongs to
    an allow-listed workload, otherwise None. With a multi-workload
    config the scope also carries that namespace's policy ("respond" or
    "observe"); without one the historical single-workload scope applies.
    """
    namespace = alert.get("namespace") or ALLOWED_NAMESPACE
    deployment = alert.get("deployment") or "secure-container-sandbox"
    pod = alert.get("pod")

    if config is None:
        if namespace != ALLOWED_NAMESPACE:
            return None
        if deployment not in ALLOWED_WORKLOADS:
            return None
        return {"namespace": namespace, "deployment": deployment,
                "pod": pod, "policy": "respond"}
    from monitoring import workload_config
    spec = workload_config.policy_for(config, namespace)
    if spec is None:
        return None
    if spec["deployments"] and deployment not in spec["deployments"]:
        return None
    return {"namespace": namespace, "deployment": deployment,
            "pod": pod, "policy": spec["response"]}


def response_action_for(severity: str) -> str:
    """Map an alert severity to a response action name."""
    return SEVERITY_RESPONSE.get(str(severity).upper(), "none")


def alert_freshness(alert: dict, ttl_seconds: int = STALE_TTL_SECONDS,
                    now: datetime | None = None) -> bool:
    """Validate event freshness from the alert's own timestamp.

    Never trusts an embedded ``fresh`` flag: a historical or untimed
    alert cannot trigger a response. Missing or unparseable timestamps
    fail closed.
    """
    now = now or datetime.now(timezone.utc)
    parsed = _parse_event_time(alert.get("time"))
    if parsed is None:
        return False
    return (now - parsed).total_seconds() <= ttl_seconds


def alert_fingerprint(alert: dict) -> str:
    """Fingerprint an alert exactly as the detector does."""
    return alert.get("fingerprint") or _fingerprint({
        "rule": alert.get("rule", ""),
        "container": alert.get("container") or "",
        "image": alert.get("image") or "",
        "namespace": alert.get("namespace") or "",
        "output": alert.get("output", ""),
    })


def _load_recent_incidents(log_path: Path) -> list[dict]:
    """Read past incident records (best effort)."""
    records = []
    if not log_path.exists():
        return records
    try:
        with open(log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict):
                    records.append(rec)
    except OSError:
        pass
    return records


# Results after which re-executing the same alert would be a duplicate.
_DUPLICATE_RESULTS = {"response_complete", "dry_run_planned"}


def is_duplicate_response(fingerprint: str, log_path: Path,
                          window_seconds: int = DUPLICATE_WINDOW_SECONDS,
                          now: datetime | None = None) -> bool:
    """True when a completed response for this fingerprint is in-window."""
    now = now or datetime.now(timezone.utc)
    for rec in _load_recent_incidents(log_path):
        if rec.get("fingerprint") != fingerprint:
            continue
        if rec.get("result") not in _DUPLICATE_RESULTS:
            continue  # failed or skipped responses may be retried
        past = _parse_event_time(rec.get("time"))
        if past is None:
            continue  # cannot compare times; do not block on bad records
        if (now - past).total_seconds() <= window_seconds:
            return True
    return False


def base_incident(alert: dict, scope: dict | None, action: str,
                  dry_run: bool) -> dict:
    incident = {
        "time": utc_now(),
        "event_rule": alert.get("rule"),
        "event_output": (alert.get("output") or "")[:300],
        "event_time": alert.get("time"),
        "severity": alert.get("severity"),
        "fingerprint": alert_fingerprint(alert),
        "namespace": scope["namespace"] if scope else alert.get("namespace"),
        "deployment": scope["deployment"] if scope else None,
        "pod": scope["pod"] if scope else alert.get("pod"),
        "response_action": action,
        "dry_run": dry_run,
        "steps": [],
        "replacement_status": None,
        "verification": None,
        "rollback": None,
        "result": None,
    }
    if alert.get("origin"):
        # Provenance travels into the audited record: test-generated
        # incidents are distinguishable from live Falco-driven ones.
        incident["origin"] = alert["origin"]
    return incident


def record_step(incident: dict, step: str, status: str, detail: str = "") -> None:
    incident["steps"].append(
        {"step": step, "status": status, "detail": detail, "time": utc_now()})


def write_incident(incident: dict, log_path: Path = DEFAULT_INCIDENT_LOG) -> dict:
    """Append the incident to the tamper-evident hash-chained log.

    The incident dict gains prev_hash/record_hash in place and the
    chained record is returned, so in-memory consumers (investigation
    centre, dashboard) reference the exact audited record.
    """
    chained = append_chained(incident, log_path)
    incident.update(chained)
    return incident


# ---------------------------------------------------------------------------
# Response steps (all guarded by scope; all logged)
# ---------------------------------------------------------------------------
def isolate_workload(scope: dict, dry_run: bool) -> tuple[bool, str]:
    """Scale the affected Deployment to 0 — workload stops serving."""
    if dry_run:
        return True, "dry-run: would scale deployment to 0 replicas"
    rc, out = kubectl(["-n", scope["namespace"], "scale",
                       f"deployment/{scope['deployment']}", "--replicas=0"])
    return rc == 0, out


def deploy_replacement(scope: dict, dry_run: bool) -> tuple[bool, str]:
    """Scale the Deployment back to 1 — fresh pods from known-good spec."""
    if dry_run:
        return True, "dry-run: would scale deployment back to 1 replica"
    rc, out = kubectl(["-n", scope["namespace"], "scale",
                       f"deployment/{scope['deployment']}", "--replicas=1"])
    return rc == 0, out


def restore_workload(scope: dict, dry_run: bool) -> tuple[bool, str]:
    """Rollback: restore service after a failed response."""
    if dry_run:
        return True, "dry-run: no changes made; nothing to roll back"
    rc, out = kubectl(["-n", scope["namespace"], "scale",
                       f"deployment/{scope['deployment']}", "--replicas=1"])
    return rc == 0, out


def wait_for_replacement(scope: dict, dry_run: bool) -> tuple[bool, str]:
    """Wait until the replacement rollout completes and is Available."""
    if dry_run:
        return True, "dry-run: would wait for rollout completion"
    rc, out = kubectl(["-n", scope["namespace"], "rollout", "status",
                       f"deployment/{scope['deployment']}",
                       f"--timeout={ROLLOUT_TIMEOUT}"], timeout=150)
    return rc == 0, out


def check_health(dry_run: bool) -> tuple[bool, str]:
    """Verify the /health endpoint of the replacement."""
    if dry_run:
        return True, "dry-run: would check GET /health"
    try:
        proc = subprocess.run(["curl", "-sf", "--max-time", "5", HEALTH_URL],
                              capture_output=True, text=True, timeout=15)
        body = proc.stdout.strip()
        return proc.returncode == 0 and "healthy" in body, body or proc.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def check_security_controls(scope: dict, dry_run: bool) -> tuple[bool, str]:
    """Verify the Module 3 security controls are still enforced."""
    if dry_run:
        return True, "dry-run: would verify securityContext fields"
    expected = {
        "runAsNonRoot": "true",
        "allowPrivilegeEscalation": "false",
        "capabilitiesDropAll": "ALL",
        "readOnlyRootFilesystem": "true",
        "seccompProfile": "RuntimeDefault",
    }
    problems = []
    for name, jsonpath in SECURITY_CHECKS.items():
        rc, out = kubectl(["-n", scope["namespace"], "get",
                           f"deployment/{scope['deployment']}",
                           "-o", f"jsonpath={{{jsonpath}}}"])
        value = out.strip()
        if rc != 0 or value != expected[name]:
            problems.append(f"{name}={value!r} (expected {expected[name]!r})")
    if problems:
        return False, "; ".join(problems)
    return True, "all Module 3 security controls intact"


def execute_response(alert: dict, dry_run: bool,
                     incident_log: Path = DEFAULT_INCIDENT_LOG,
                     stale_ttl: int = STALE_TTL_SECONDS,
                     duplicate_window: int = DUPLICATE_WINDOW_SECONDS,
                     config: dict | None = None,
                     ) -> tuple[int, dict]:
    """Execute the response policy for one alert.

    Returns (exit_code, incident).
    """
    severity = str(alert.get("severity", "")).upper()
    action = response_action_for(severity)
    scope = workload_scope(alert, config=config)

    incident = base_incident(alert, scope, action, dry_run)

    # --- Freshness gate (validated here, never trusted from the alert) ---
    if not alert_freshness(alert, ttl_seconds=stale_ttl):
        record_step(incident, "freshness", "skipped",
                    "alert is stale or has no valid timestamp; historical "
                    "events can never trigger a response")
        incident["result"] = "skipped_stale"
        write_incident(incident, incident_log)
        return 0, incident

    # --- Policy decisions -------------------------------------------------
    if scope is None:
        record_step(incident, "scope", "skipped",
                    "alert is outside the sandbox scope; no action permitted")
        incident["result"] = "skipped_out_of_scope"
        write_incident(incident, incident_log)
        return 0, incident

    if alert.get("rule") not in SANDBOX_RULES:
        record_step(incident, "policy", "skipped",
                    "unclassified event: rule is not a known sandbox rule; "
                    "no destructive action permitted")
        incident["result"] = "no_action_required"
        write_incident(incident, incident_log)
        return 0, incident

    if action == "none":
        record_step(incident, "policy", "skipped",
                    "no response action defined for this severity")
        incident["result"] = "no_action_required"
        write_incident(incident, incident_log)
        return 0, incident

    if action == "observe" or scope.get("policy") == "observe":
        record_step(incident, "policy", "observed",
                    "WARNING-level or observe-only workload: logged, no "
                    "destructive action")
        incident["result"] = "observed_only"
        write_incident(incident, incident_log)
        return 0, incident

    # --- Duplicate gate (destructive actions only) ------------------------
    if is_duplicate_response(incident["fingerprint"], incident_log,
                             window_seconds=duplicate_window):
        record_step(incident, "duplicate", "skipped",
                    "a completed response for this alert fingerprint "
                    "already exists within the duplicate window")
        incident["result"] = "skipped_duplicate"
        write_incident(incident, incident_log)
        return 0, incident

    # --- CRITICAL: isolate -> replace -> verify ---------------------------
    isolated = False
    try:
        ok, detail = isolate_workload(scope, dry_run)
        record_step(incident, "isolate", "ok" if ok else "failed", detail)
        isolated = ok and not dry_run
        if not ok:
            raise RuntimeError(f"isolation failed: {detail}")

        ok, detail = deploy_replacement(scope, dry_run)
        record_step(incident, "replace", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"replacement failed: {detail}")

        ok, detail = wait_for_replacement(scope, dry_run)
        record_step(incident, "rollout", "ok" if ok else "failed", detail)
        incident["replacement_status"] = "ready" if ok else "not_ready"
        if not ok:
            raise RuntimeError(f"rollout failed: {detail}")

        ok, detail = check_health(dry_run)
        record_step(incident, "health_check", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"health check failed: {detail}")

        ok, detail = check_security_controls(scope, dry_run)
        record_step(incident, "security_controls", "ok" if ok else "failed",
                    detail)
        if not ok:
            raise RuntimeError(f"security verification failed: {detail}")

        incident["verification"] = detail
        incident["result"] = "dry_run_planned" if dry_run else "response_complete"
        write_incident(incident, incident_log)
        return 1, incident

    except RuntimeError as exc:
        if isolated:
            ok_rb, detail_rb = restore_workload(scope, dry_run)
            record_step(incident, "rollback", "ok" if ok_rb else "failed",
                        detail_rb)
            incident["rollback"] = "restored" if ok_rb else "rollback_failed"
        record_step(incident, "abort", "failed", str(exc))
        incident["result"] = "response_failed"
        write_incident(incident, incident_log)
        return 4, incident


def read_alerts(stream) -> list[dict]:
    """Read JSON-lines alerts from a stream (ignores non-JSON lines)."""
    alerts = []
    for line in stream:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            alerts.append(obj)
    return alerts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Automated incident response for the Secure Container "
                    "Sandbox (Module 5). Reads detector alerts as JSON lines.")
    parser.add_argument("--alert-file", type=Path, default=None,
                        help="File containing JSON-line alerts "
                             "(default: stdin)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Plan and log the response without executing "
                             "any cluster command")
    parser.add_argument("--incident-log", type=Path,
                        default=DEFAULT_INCIDENT_LOG,
                        help="Path of the JSON-lines incident log")
    parser.add_argument("--stale-ttl", type=int, default=STALE_TTL_SECONDS,
                        help="Seconds after which an alert is stale and "
                             "cannot trigger a response. Default: %(default)s.")
    parser.add_argument("--duplicate-window", type=int,
                        default=DUPLICATE_WINDOW_SECONDS,
                        help="Seconds during which a completed response for "
                             "the same alert fingerprint is not repeated. "
                             "Default: %(default)s.")
    args = parser.parse_args(argv)

    if args.alert_file is not None:
        with open(args.alert_file, encoding="utf-8") as fh:
            alerts = read_alerts(fh)
    else:
        alerts = read_alerts(sys.stdin)

    exit_codes = []
    for alert in alerts:
        code, incident = execute_response(alert, args.dry_run,
                                          args.incident_log,
                                          stale_ttl=args.stale_ttl,
                                          duplicate_window=args.duplicate_window)
        exit_codes.append(code)
        print(f"[RESPONSE] {incident['response_action']:20s} "
              f"{incident['result']:22s} {alert.get('rule', '?')}",
              file=sys.stderr)

    if not alerts:
        return 0
    # Worst outcome wins: any failure (4) dominates; success (1) follows.
    if 4 in exit_codes:
        return 4
    if 1 in exit_codes:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

