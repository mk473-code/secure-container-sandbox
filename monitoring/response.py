#!/usr/bin/env python3
"""Historical incident-response compatibility and dry-run API.

Live execution is retired. Use phase2.worker with explicit policy and genuine
fresh metadata for the guarded Phase 2 workflow. No override restores this path.

Automated incident response for the Secure Container Sandbox (Module 5).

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

Hard scoping guarantee: only the deployment named in
``ALLOWED_WORKLOADS`` inside ``ALLOWED_NAMESPACE`` is ever touched.
Unrelated Kubernetes workloads can never be affected.

DRY-RUN mode (``--dry-run``) plans and records every step without
executing any cluster command.

Incident records are appended to
``monitoring/incidents/incident-log.jsonl``.

Exit codes:
    0 - nothing required a response (clean / warning-only / out-of-scope)
    1 - response executed and verified successfully (or dry-run planned)
    4 - response was attempted but failed
    5 - usage error
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Reuse the Module 4 classification contract (do not duplicate it).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from detector import SANDBOX_RULES, SEVERITY_RANK  # noqa: E402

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
    """Retired live execution boundary. Kept as a compatibility symbol.

    Phase 1 lacks freshness, live UID and concurrency guarantees. It must not
    remain an alternate cluster-write route around the Phase 2 engine.
    """
    return 4, "Legacy live responder retired; use python -m phase2.worker (dry-run default)."


def workload_scope(alert: dict) -> dict | None:
    """Extract and validate the affected workload from an alert.

    Returns {"namespace", "deployment", "pod"} when the alert belongs to
    an allow-listed sandbox workload, otherwise None.
    """
    namespace = alert.get("namespace") or ALLOWED_NAMESPACE
    deployment = alert.get("deployment") or "secure-container-sandbox"
    pod = alert.get("pod")

    if namespace != ALLOWED_NAMESPACE:
        return None
    if deployment not in ALLOWED_WORKLOADS:
        return None
    return {"namespace": namespace, "deployment": deployment, "pod": pod}


def response_action_for(severity: str) -> str:
    """Map an alert severity to a response action name."""
    return SEVERITY_RESPONSE.get(str(severity).upper(), "none")


def base_incident(alert: dict, scope: dict | None, action: str,
                  dry_run: bool) -> dict:
    return {
        "time": utc_now(),
        "event_rule": alert.get("rule"),
        "event_output": (alert.get("output") or "")[:300],
        "severity": alert.get("severity"),
        "namespace": scope["namespace"] if scope else alert.get("namespace"),
        "deployment": scope["deployment"] if scope else None,
        "pod": scope["pod"] if scope else alert.get("pod"),
        "response_action": action,
        "dry_run": dry_run,
        "steps": [],
        "replacement_status": None,
        "verification": None,
        "result": None,
    }


def record_step(incident: dict, step: str, status: str, detail: str = "") -> None:
    incident["steps"].append(
        {"step": step, "status": status, "detail": detail, "time": utc_now()})


def write_incident(incident: dict, log_path: Path = DEFAULT_INCIDENT_LOG) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(incident, separators=(",", ":")) + "\n")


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
                     incident_log: Path = DEFAULT_INCIDENT_LOG) -> tuple[int, dict]:
    """Execute the response policy for one alert.

    Returns (exit_code, incident).
    """
    severity = str(alert.get("severity", "")).upper()
    action = response_action_for(severity)
    scope = workload_scope(alert)

    incident = base_incident(alert, scope, action, dry_run)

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

    if action == "observe":
        record_step(incident, "policy", "observed",
                    "WARNING-level event: logged, no destructive action")
        incident["result"] = "observed_only"
        write_incident(incident, incident_log)
        return 0, incident

    if not dry_run:
        record_step(incident, "migration", "blocked",
                    "Legacy live response is retired. Use phase2.worker with fresh "
                    "genuine metadata and explicit Phase 2 policy; no cluster command ran.")
        incident["result"] = "legacy_enforcement_disabled"
        write_incident(incident, incident_log)
        return 4, incident

    # --- Historical dry-run plan only ------------------------------------
    try:
        ok, detail = isolate_workload(scope, dry_run)
        record_step(incident, "isolate", "ok" if ok else "failed", detail)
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
    args = parser.parse_args(argv)

    if args.alert_file is not None:
        with open(args.alert_file, encoding="utf-8") as fh:
            alerts = read_alerts(fh)
    else:
        alerts = read_alerts(sys.stdin)

    exit_codes = []
    for alert in alerts:
        code, incident = execute_response(alert, args.dry_run,
                                          args.incident_log)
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
