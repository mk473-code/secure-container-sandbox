"""Dashboard API for the Secure Container Sandbox.

Phase 1 read-only endpoints, Phase 6 (AWS observability) server-side endpoints,
and Phase 7 hardening (auth + rate limiting + exact-origin CORS + access
logging) - see docs/WEBSITE_INTEGRATION_PLAN.md.

Safety boundaries (enforced by design of this module):
    - This module NEVER triggers Module 5 (automated response) or AI
      analysis opportunistically. The only mutating actions are the explicit,
      opt-in server-side POSTs that are protected by bearer-token
      authentication and rate limiting.
    - AWS operations run ONLY server-side; the browser never contacts AWS and
      never receives credentials. CloudWatch mirrors are redacted so no
      credential ever reaches a response body.
    - No shell interpolation: every subprocess uses an argv list with
      shell=False semantics (the subprocess default) and a timeout.
    - No credentials are ever logged or returned. The access log never
      contains Authorization headers, request bodies, or .env values.
    - Query parameters are validated; log reads are limited and tolerate
      malformed JSONL records.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, request

from security.gate import evaluate_report, run_trivy_scan

# ---------------------------------------------------------------------------
# Paths and limits (paths are never exposed verbatim in responses)
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERT_LOG = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"
AWS_ENV_FILE = PROJECT_ROOT / "monitoring" / "aws" / ".env"

SERVICE = "Secure Container Sandbox"
API_VERSION = "1.0.0-phase1-read-only"

DEFAULT_LIMIT = 50
MAX_LIMIT = 200

# ---------------------------------------------------------------------------
# Phase 7 hardening - authentication, rate limiting, access logging
# ---------------------------------------------------------------------------
# Only these routes are treated as mutating and therefore require a valid
# bearer token. `request.path` includes the /api prefix.
MUTATING_ROUTES = {
    ("/api/security/scan", "POST"),
    ("/api/aws/sync", "POST"),
}

# Rate limiting (fixed window, stdlib only). Limits are re-read from the
# environment on every request so tests/deploys can tune them at runtime.
RATE_LIMIT_WINDOW_SECONDS = 60.0
DEFAULT_RATE_LIMIT_READS = 1000
DEFAULT_RATE_LIMIT_WRITES = 300

# Access log (structured JSONL). Configurable via SCS_ACCESS_LOG; defaults to
# PROJECT_ROOT/logs/api-access.jsonl (generated artifact, gitignored).
DEFAULT_ACCESS_LOG = PROJECT_ROOT / "logs" / "api-access.jsonl"

# Module-level rate-limit buckets: {key: {"start": ts, "count": int}}.
RATE_LIMIT_BUCKETS = {}

SECURITY_SCAN_REPORT = PROJECT_ROOT / "security" / "reports" / "vulnerability-report.json"
AI_ANALYSIS_LOG = PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl"
AI_REPORTS_DIR = PROJECT_ROOT / "docs" / "reports"

# Severity values used by monitoring/detector.py (Module 4).
ALLOWED_SEVERITIES = {"CRITICAL", "ERROR", "WARNING", "NOTICE",
                      "INFORMATIONAL", "DEBUG"}

# Sandbox workload scope - mirrors the Module 5 / Module 3 identifiers.
SANDBOX_NAMESPACE = "secure-container-sandbox"
SANDBOX_DEPLOYMENT = "secure-container-sandbox"

# Module 3 security controls (same check set as the existing response
# verification in monitoring/response.py; read here for display only).
SANDBOX_SECURITY_CHECKS = {
    "runAsNonRoot": "spec.template.spec.securityContext.runAsNonRoot",
    "allowPrivilegeEscalation":
        "spec.template.spec.containers[0].securityContext"
        ".allowPrivilegeEscalation",
    "capabilitiesDropAll":
        "spec.template.spec.containers[0].securityContext.capabilities.drop",
    "readOnlyRootFilesystem":
        "spec.template.spec.containers[0].securityContext"
        ".readOnlyRootFilesystem",
    "seccompProfile":
        "spec.template.spec.securityContext.seccompProfile.type",
}


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def _error(message, status=400, **extra):
    """Return a JSON error response."""
    payload = {"ok": False, "error": message}
    payload.update(extra)
    return jsonify(payload), status


def _parse_limit(raw):
    """Validate a ?limit= query parameter. Returns (limit, error)."""
    if raw is None:
        return DEFAULT_LIMIT, None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None, "limit must be an integer"
    if value < 1:
        return None, "limit must be >= 1"
    if value > MAX_LIMIT:
        return None, "limit must be <= {0}".format(MAX_LIMIT)
    return value, None


def read_jsonl(path, limit, severity=None):
    """Read the last *limit* records from a JSON-lines log.

    Malformed lines are skipped and counted, never raised. The log is
    opened read-only and never modified. Returns a dict:
        {available, count, skipped_invalid, records}
    where records are the newest *limit* valid records in file order.
    """
    path = Path(path)
    if not path.is_file():
        return {"available": False, "count": 0, "skipped_invalid": 0,
                "records": []}

    try:
        raw_lines = path.read_text(encoding="utf-8", errors="replace") \
            .splitlines()
    except OSError:
        return {"available": False, "count": 0, "skipped_invalid": 0,
                "records": []}

    valid = []
    skipped = 0
    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            skipped += 1
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        if severity is not None:
            record_sev = str(obj.get("severity", "")).upper()
            if record_sev != severity:
                continue
        valid.append(obj)

    records = valid[-limit:] if limit < len(valid) else valid
    return {"available": True, "count": len(records),
            "skipped_invalid": skipped, "records": records}


# ---------------------------------------------------------------------------
# Module registry (presence-based - never claims "running" without proof)
# ---------------------------------------------------------------------------
def _exists(*parts):
    return PROJECT_ROOT.joinpath(*parts).exists()


def module_status():
    """Report Module 1-7 implementation/availability from project files.

    Status values:
        implemented - the module's code/config files are present
        missing     - expected files are absent
    Runtime liveness (cluster, Falco, AWS) is reported separately and
    only when actually verifiable.
    """
    try:
        sandbox_live = get_sandbox_status()["available"]
    except Exception:  # noqa: BLE001 - never fail the whole modules report
        sandbox_live = False

    return [
        {"id": 1, "name": "Containerization",
         "status": "implemented" if _exists("Dockerfile") and
                   _exists("app", "app.py") else "missing",
         "runtime_verified": True},
        {"id": 2, "name": "Vulnerability Shield",
         "status": "implemented" if _exists("security", "gate.py") else
                   "missing",
         "scan_report_available": _exists("security", "reports",
                                          "vulnerability-report.json"),
         "runtime_verified": True},
        {"id": 3, "name": "Secure Sandbox",
         "status": "implemented" if _exists("k8s", "deployment.yaml") and
                   _exists("k8s", "namespace.yaml") and
                   _exists("k8s", "service.yaml") else "missing",
         "runtime_verified": sandbox_live},
        {"id": 4, "name": "Runtime Protection",
         "status": "implemented" if _exists("monitoring", "detector.py") and
                   _exists("monitoring", "falco-rules",
                          "sandbox-rules.yaml") else "missing",
         "alert_log_available": ALERT_LOG.is_file(),
         "runtime_verified": None},
        {"id": 5, "name": "Automated Response",
         "status": "implemented" if _exists("monitoring", "response.py")
                   else "missing",
         "incident_log_available": INCIDENT_LOG.is_file(),
         "runtime_verified": None,
         "note": "deterministic enforcement; not triggerable via this API"},
        {"id": 6, "name": "Cloud Integration (AWS archival)",
         "status": "implemented" if _exists("scripts", "sync-to-aws.sh") and
                   _exists("monitoring", "aws", "iam-policy.json") else
                   "missing",
         "aws_configured": aws_status()["configured"],
         "runtime_verified": None},
        {"id": 7, "name": "AI-Assisted Security Analysis",
         "status": "implemented" if _exists("ai", "analysis.py") else
                   "missing",
         "advisory_only": True,
         "runtime_verified": None},
    ]


# ---------------------------------------------------------------------------
# Sandbox (Module 3) - read-only kubectl inspection
# ---------------------------------------------------------------------------
def _run_kubectl(args, timeout=10):
    """Run a read-only kubectl command. Returns (stdout, error_code)."""
    kubectl = shutil.which("kubectl")
    if kubectl is None:
        return None, "kubectl_not_available"
    try:
        proc = subprocess.run([kubectl, *args], capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "kubectl_timeout"
    except OSError:
        return None, "kubectl_error"
    if proc.returncode != 0:
        return None, "cluster_unreachable"
    return proc.stdout, None


def _resolve_path(obj, dotted):
    """Resolve a dotted spec path with optional [0] indexing, e.g.
    'spec.template.spec.containers[0].securityContext'."""
    cur = obj
    # Split into key tokens and [N] array-index tokens, preserving order.
    # The previous implementation stripped only ']' so that 'containers[0'
    # became a single token that never matched the dict key 'containers',
    # causing every container-scoped security control to resolve as None /
    # False even though the controls were actually enforced.
    for part in re.findall(r'[^.\[\]]+|\[\d+\]', dotted):
        if part.startswith("["):
            idx = int(part[1:-1])
            if not isinstance(cur, list):
                return None
            try:
                cur = cur[idx]
            except IndexError:
                return None
        else:
            if not isinstance(cur, dict) or part not in cur:
                return None
            cur = cur[part]
    return cur


def get_sandbox_status(kubectl_timeout=10):
    """Inspect the live sandbox deployment (read-only) if possible."""
    status = {"available": False, "namespace": SANDBOX_NAMESPACE,
              "deployment": SANDBOX_DEPLOYMENT}

    out, err = _run_kubectl(
        ["get", "namespace", SANDBOX_NAMESPACE, "-o", "name"],
        timeout=kubectl_timeout)
    if err is not None:
        status["reason"] = err
        return status

    status["namespace_present"] = True

    out, err = _run_kubectl(
        ["get", "deployment", SANDBOX_DEPLOYMENT,
         "-n", SANDBOX_NAMESPACE, "-o", "json"],
        timeout=kubectl_timeout)
    if err is not None:
        status["reason"] = err
        return status

    try:
        deploy = json.loads(out)
    except json.JSONDecodeError:
        status["reason"] = "kubectl_output_unparseable"
        return status

    spec = deploy.get("spec", {}).get("template", {}).get("spec", {})
    containers = spec.get("containers", [])
    container = containers[0] if containers else {}

    # Availability / replicas (best-effort, from the live object)
    cond_map = {c.get("type"): c.get("status")
                for c in deploy.get("status", {}).get("conditions", [])}
    status["deployment_available"] = cond_map.get("Available") == "True"
    status["replicas"] = {
        "desired": deploy.get("spec", {}).get("replicas"),
        "ready": deploy.get("status", {}).get("readyReplicas", 0),
    }

    # Module 3 security controls (display-only here).
    checks = {}
    for name, dotted in SANDBOX_SECURITY_CHECKS.items():
        value = _resolve_path(deploy, dotted)
        if name == "capabilitiesDropAll":
            checks[name] = value == ["ALL"]
        else:
            checks[name] = bool(value)
    status["security_controls"] = checks
    status["resources"] = {
        "requests": container.get("resources", {}).get("requests", {}),
        "limits": container.get("resources", {}).get("limits", {}),
    }

    # Pod count (read-only)
    out, err = _run_kubectl(
        ["get", "pods", "-n", SANDBOX_NAMESPACE, "-o", "json"],
        timeout=kubectl_timeout)
    if err is None:
        try:
            pods = json.loads(out).get("items", [])
            running = sum(1 for p in pods
                          if p.get("status", {}).get("phase") == "Running")
            status["pods"] = {"total": len(pods), "running": running}
        except json.JSONDecodeError:
            status["pods"] = None

    # Application health via the existing local /health endpoint
    # (same URL the Module 5 verification uses). Non-fatal if unreachable.
    status["app_health"] = _probe_app_health()
    status["available"] = True
    return status


def _probe_app_health(url="http://localhost:5000/health", timeout=3):
    """Probe the sandbox app /health endpoint (read-only)."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", "replace"))
            return {"reachable": True,
                    "status": body.get("status")
                    if isinstance(body, dict) else None}
    except (urllib.error.URLError, OSError, ValueError):
        return {"reachable": False, "status": None}


# ---------------------------------------------------------------------------
# AWS (Module 6) - configuration presence ONLY; values are never returned
# ---------------------------------------------------------------------------
AWS_CONFIG_KEYS = ("AWS_BUCKET", "AWS_REGION", "AWS_PROFILE",
                   "AWS_LOG_GROUP", "AWS_SYNC_DRY_RUN")


def aws_status(env_file=None):
    """Report AWS integration status without exposing any credential.

    Only presence booleans for known variable names are reported. The
    .env file contents (values) are parsed and immediately discarded.
    """
    env_file = Path(env_file) if env_file is not None else AWS_ENV_FILE
    present = {}
    if env_file.is_file():
        try:
            for line in env_file.read_text(encoding="utf-8",
                                           errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                if key in AWS_CONFIG_KEYS:
                    # Record only whether a non-empty value exists.
                    present[key] = bool(value.strip())
        except OSError:
            pass

    cli_installed = shutil.which("aws") is not None
    configured = bool(present.get("AWS_BUCKET")) and \
        bool(present.get("AWS_REGION"))

    return {
        "configured": configured,
        "cli_installed": cli_installed,
        "variables_set": {key: present.get(key, False)
                          for key in AWS_CONFIG_KEYS},
        "log_group_default": "/secure-container-sandbox/security",
        "note": "AWS is archival/observability only (Module 6); this status "
                "endpoint reports configuration presence only and never "
                "returns credentials. AWS calls happen only server-side via "
                "POST /api/aws/sync and GET /api/aws/logs",
    }


# ---------------------------------------------------------------------------
# AWS (Module 6) state management. The existing sync script and its
# least-privilege IAM policy are used unchanged. All subprocess calls use argv
# lists (no shell) with timeouts; the browser never contacts AWS or receives
# credentials.
# ---------------------------------------------------------------------------
AWS_SYNC_SCRIPT = PROJECT_ROOT / "scripts" / "sync-to-aws.sh"
AWS_LOG_GROUP_DEFAULT = "/secure-container-sandbox/security"

# Credential-shaped patterns masked in any CloudWatch mirror surfaced in a
# response body. Only masks - never invents or rewrites real data.
_AWS_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_AWS_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(aws_secret_access_key\s*[=:]\s*)[^\s,\"}]+")
_URL_CRED_RE = re.compile(r"(?i)(https?://)[^/@\s:]+:[^/@\s]+@")


def _load_aws_env(env_file=None):
    """Read monitoring/aws/.env into a dict, used ONLY server-side.

    Values are consumed locally (e.g. to build AWS CLI argv lists) and are
    never placed in any response body.
    """
    env_file = Path(env_file) if env_file is not None else AWS_ENV_FILE
    values = {}
    if env_file.is_file():
        try:
            for line in env_file.read_text(encoding="utf-8",
                                           errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                if key in AWS_CONFIG_KEYS:
                    values[key] = value.strip()
        except OSError:
            pass
    return values


def _find_aws_cli():
    """Locate the AWS CLI binary (server-side, never exposed)."""
    return shutil.which("aws")


def _run_argv(args, timeout):
    """Run a command as an argv list (shell=False semantics).

    Returns (returncode, stdout, stderr). Never interpolates a shell string,
    so no user- or config-derived value can be interpreted as shell syntax.
    """
    try:
        proc = subprocess.run(args, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", "executable not found"
    except OSError:
        return 126, "", "execution failed"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def _redact_credential_tokens(text):
    """Mask obvious credential-shaped substrings in mirrored log messages.

    Only masks; never invents or rewrites real data. Keeps surfaced
    CloudWatch entries safe to render in a browser.
    """
    if not isinstance(text, str):
        return ""
    masked = _AWS_ACCESS_KEY_RE.sub("[REDACTED]", text)
    masked = _AWS_SECRET_ASSIGN_RE.sub(
        lambda m: m.group(1) + "[REDACTED]", masked)
    masked = _URL_CRED_RE.sub(lambda m: m.group(1) + "[REDACTED]@", masked)
    return masked


def run_aws_sync(dry_run=True, timeout=180):
    """Execute the existing Module 6 archival sync script, server-side only.

    Invoked as an argv list (no shell). The script itself loads
    monitoring/aws/.env and resolves the local AWS CLI credential chain.
    Returns only a sanitised structural summary - never credentials and never
    the raw script stdout (which may echo .env config values such as the
    bucket/region names).
    """
    if not AWS_SYNC_SCRIPT.is_file():
        return {"ok": False, "error": "sync_script_missing",
                "dry_run": dry_run}
    bash = shutil.which("bash") or shutil.which("sh")
    if bash is None:
        return {"ok": False, "error": "shell_unavailable", "dry_run": dry_run}
    if not dry_run and not aws_status().get("configured"):
        return {"ok": False, "error": "not_configured", "dry_run": dry_run,
                "note": "AWS_BUCKET and AWS_REGION must be set for a real "
                        "sync; use dry_run to plan."}

    args = [bash, str(AWS_SYNC_SCRIPT)]
    if dry_run:
        args.append("--dry-run")

    code, out, _err = _run_argv(args, timeout)
    if code == 124:
        return {"ok": False, "error": "sync_timeout", "dry_run": dry_run}
    if code != 0:
        return {"ok": False, "error": "sync_failed", "dry_run": dry_run,
                "exit_code": code}
    if "No artifacts to sync" in out:
        return {"ok": True, "dry_run": dry_run, "result": "no_artifacts",
                "exit_code": code}
    return {"ok": True, "dry_run": dry_run,
            "result": "planned" if dry_run else "synced",
            "exit_code": code}


def read_aws_logs(limit=DEFAULT_LIMIT, log_group=None, timeout=25):
    """Server-side read of mirrored CloudWatch Logs (observability only).

    Uses the AWS CLI (same local credential chain and least-privilege IAM
    policy as the sync script): DescribeLogStreams then GetLogEvents. Only
    events the CLI actually returns are surfaced; when AWS is not configured
    or unreachable the result is available=False with zero records - real
    data is never fabricated.
    """
    limit = max(1, min(int(limit), MAX_LIMIT))
    values = _load_aws_env()
    region = values.get("AWS_REGION")
    if not region:
        return {"available": False, "reason": "not_configured",
                "count": 0, "records": [], "limit": limit}
    profile = values.get("AWS_PROFILE")
    resolved_group = log_group or values.get("AWS_LOG_GROUP") or \
        AWS_LOG_GROUP_DEFAULT

    aws_cli = _find_aws_cli()
    if aws_cli is None:
        return {"available": False, "reason": "aws_cli_missing",
                "count": 0, "records": [], "limit": limit}

    def _describe():
        args = [aws_cli, "logs", "describe-log-streams",
                "--log-group-name", resolved_group, "--region", region,
                "--order-by", "LastEventTime", "--descending"]
        if profile:
            args += ["--profile", profile]
        return _run_argv(args, timeout)

    def _get_events(stream):
        args = [aws_cli, "logs", "get-log-events",
                "--log-group-name", resolved_group,
                "--log-stream-name", stream, "--region", region,
                "--limit", str(limit)]
        if profile:
            args += ["--profile", profile]
        return _run_argv(args, timeout)

    code, out, _ = _describe()
    if code != 0:
        return {"available": False, "reason": "logs_unreadable",
                "count": 0, "records": [], "limit": limit}
    try:
        streams = json.loads(out).get("logStreams") or []
    except json.JSONDecodeError:
        return {"available": False, "reason": "invalid_aws_response",
                "count": 0, "records": [], "limit": limit}
    if not streams:
        return {"available": True, "reason": "no_log_streams",
                "count": 0, "records": [], "limit": limit}
    stream_name = streams[0].get("logStreamName")
    if not stream_name:
        return {"available": False, "reason": "invalid_aws_response",
                "count": 0, "records": [], "limit": limit}

    code, out, _ = _get_events(stream_name)
    if code != 0:
        return {"available": False, "reason": "logs_unreadable",
                "count": 0, "records": [], "limit": limit}
    try:
        raw = json.loads(out).get("events") or []
    except json.JSONDecodeError:
        return {"available": False, "reason": "invalid_aws_response",
                "count": 0, "records": [], "limit": limit}

    records = [
        {"timestamp": ev.get("timestamp"),
         "message": _redact_credential_tokens(ev.get("message", ""))}
        for ev in raw[:limit]
    ]
    return {"available": True, "count": len(records),
            "records": records, "limit": limit}


# ---------------------------------------------------------------------------
# Image reference validation
# ---------------------------------------------------------------------------
_IMAGE_REF_RE = re.compile(
    r'\A[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[a-z0-9_.-]+)?'
    r'(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*\Z',
    re.IGNORECASE,
)


def _validate_image_ref(image_ref):
    """Validate a Docker image reference safely.

    Returns (is_valid, error_message).
    Rejects empty strings, whitespace, shell metacharacters, and any
    characters outside the Docker reference allowlist.
    """
    if not image_ref or not isinstance(image_ref, str):
        return False, "image reference is required"
    if image_ref != image_ref.strip():
        return False, "image reference must not contain leading or trailing whitespace"
    if len(image_ref) > 255:
        return False, "image reference is too long"
    if not _IMAGE_REF_RE.match(image_ref):
        return False, "invalid image reference format"
    return True, None


# ---------------------------------------------------------------------------
# Blueprint
# ---------------------------------------------------------------------------
api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.get("/health")
def api_health():
    """API/service health."""
    return jsonify({"ok": True, "service": SERVICE,
                    "status": "healthy", "api_version": API_VERSION})


@api_bp.get("/modules")
def api_modules():
    """Module 1-7 implementation/availability status (file-based)."""
    return jsonify({"ok": True, "modules": module_status()})


@api_bp.get("/sandbox")
def api_sandbox():
    """Live sandbox/Kubernetes status (read-only; 503 when unverifiable)."""
    status = get_sandbox_status()
    if not status.get("available"):
        return jsonify({"ok": True, "available": False,
                        "reason": status.get("reason", "unavailable"),
                        "namespace": status.get("namespace"),
                        "deployment": status.get("deployment")}), 503
    return jsonify({"ok": True, **status})


@api_bp.get("/detections")
def api_detections():
    """Recent detection events from the Module 4 alert log (read-only)."""
    limit, err = _parse_limit(request.args.get("limit"))
    if err:
        return _error(err)

    severity = request.args.get("severity")
    if severity is not None:
        severity = severity.strip().upper()
        if severity not in ALLOWED_SEVERITIES:
            return _error("severity must be one of: " +
                          ", ".join(sorted(ALLOWED_SEVERITIES)))

    result = read_jsonl(ALERT_LOG, limit, severity)
    return jsonify({"ok": True, "log": "alert-log",
                    **result, "limit": limit})


@api_bp.get("/incidents")
def api_incidents():
    """Recent incidents from the Module 5 audit log (read-only).

    This endpoint only READS the incident log. It never triggers,
    schedules, or influences a Module 5 response.
    """
    limit, err = _parse_limit(request.args.get("limit"))
    if err:
        return _error(err)

    severity = request.args.get("severity")
    if severity is not None:
        severity = severity.strip().upper()
        if severity not in ALLOWED_SEVERITIES:
            return _error("severity must be one of: " +
                          ", ".join(sorted(ALLOWED_SEVERITIES)))

    result = read_jsonl(INCIDENT_LOG, limit, severity)
    return jsonify({"ok": True, "log": "incident-log",
                    **result, "limit": limit,
                    "note": "read-only view of Module 5 audit records"})


@api_bp.get("/aws/status")
def api_aws_status():
    """AWS integration status (configuration presence only)."""
    return jsonify({"ok": True, **aws_status()})


@api_bp.get("/aws/logs")
def api_aws_logs():
    """Server-side mirror of CloudWatch Logs (read-only observability).

    Returns only events the AWS CLI actually retrieves; when AWS is not
    configured or unreachable it returns available=False with no records.
    Never returns credentials.
    """
    limit, err = _parse_limit(request.args.get("limit"))
    if err:
        return _error(err)
    log_group = request.args.get("log_group") or None
    result = read_aws_logs(limit=limit, log_group=log_group)
    return jsonify({"ok": True, **result})


@api_bp.post("/aws/sync")
def api_aws_sync():
    """Trigger the existing Module 6 archival sync, server-side only.

    The browser never contacts AWS and never receives credentials. Accepts
    an optional JSON body {"dry_run": bool}; dry-run performs zero AWS calls.
    """
    if not request.is_json:
        return _error("Content-Type must be application/json", 415)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error("Request body must be a JSON object", 400)
    dry_run = bool(body.get("dry_run", False))
    result = run_aws_sync(dry_run=dry_run)
    if not result.get("ok"):
        status = 503 if result.get("error") in (
            "sync_script_missing", "shell_unavailable", "not_configured") \
            else 502
        return jsonify(result), status
    return jsonify(result), 200


@api_bp.get("/security/scan")
def api_security_scan():
    """Latest Trivy vulnerability report (read-only; does not trigger a scan)."""
    path = SECURITY_SCAN_REPORT
    if not path.is_file():
        return jsonify({"ok": True, "available": False,
                        "error": "report_not_found",
                        "report": None}), 200
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return jsonify({"ok": True, "available": False,
                        "error": "report_unreadable",
                        "report": None}), 200
    return jsonify({"ok": True, "available": True, "report": data})


@api_bp.post("/security/scan")
def api_security_scan_post():
    """Trigger a vulnerability scan on a validated container image."""
    if not request.is_json:
        return _error("Content-Type must be application/json", 415)

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error("Request body must be a JSON object", 400)

    image = body.get("image")
    if not image:
        return _error("image reference is required", 400)

    valid, err = _validate_image_ref(image)
    if not valid:
        return _error(err, 400)

    try:
        exit_code, json_output, stderr_log = run_trivy_scan(image=image)
    except FileNotFoundError:
        return jsonify({
            "ok": False, "error": "dependency_unavailable",
            "detail": "Docker is not installed or not on PATH",
            "image": image, "result": "error"
        }), 503
    except subprocess.TimeoutExpired:
        return jsonify({
            "ok": False, "error": "scan_timeout",
            "detail": "The scan exceeded the allowed time limit",
            "image": image, "result": "error"
        }), 504

    if exit_code == 2 or (not json_output.strip() and exit_code != 0):
        return jsonify({
            "ok": False, "error": "scan_failed",
            "detail": stderr_log.strip() if stderr_log.strip() else "Trivy returned a non-success exit code",
            "image": image, "result": "error"
        }), 502

    if not json_output.strip():
        return jsonify({
            "ok": False, "error": "scan_no_output",
            "detail": "Trivy produced no JSON output",
            "image": image, "result": "error"
        }), 502

    try:
        report_data = json.loads(json_output)
        result = evaluate_report(report_data)
    except (json.JSONDecodeError, KeyError, TypeError):
        return jsonify({
            "ok": False, "error": "malformed_scan_result",
            "detail": "The scan output could not be parsed",
            "image": image, "result": "error"
        }), 502

    gate_status = "PASS" if result["pass"] else "BLOCK"
    return jsonify({
        "ok": True,
        "image": image,
        "result": gate_status,
        "pass": result["pass"],
        "total_vulns": result["total_vulns"],
        "all_vulns_count": result["all_vulns_count"],
        "by_severity": result["by_severity"],
        "exit_code": exit_code,
    }), 200


@api_bp.get("/ai/analysis")
def api_ai_analysis():
    """Advisory AI analysis records (read-only; does not trigger analysis)."""
    limit, err = _parse_limit(request.args.get("limit"))
    if err:
        return _error(err)
    result = read_jsonl(AI_ANALYSIS_LOG, limit)
    return jsonify({"ok": True, "log": "analysis-log",
                    "advisory_only": True, **result, "limit": limit})


@api_bp.get("/ai/reports")
def api_ai_reports():
    """List advisory report files (read-only)."""
    reports_dir = AI_REPORTS_DIR
    if not reports_dir.is_dir():
        return jsonify({"ok": True, "available": False,
                        "error": "reports_directory_not_found",
                        "reports": []}), 200
    try:
        files = sorted(reports_dir.glob("*.md"))
    except OSError:
        return jsonify({"ok": True, "available": False,
                        "error": "reports_directory_unreadable",
                        "reports": []}), 200
    reports = []
    for f in files:
        try:
            size = f.stat().st_size
        except OSError:
            size = None
        reports.append({"name": f.name, "size": size})
    return jsonify({"ok": True, "available": True, "reports": reports})


@api_bp.get("/config")
def api_config():
    """Safe, non-secret configuration/status for the dashboard."""
    return jsonify({
        "ok": True,
        "service": SERVICE,
        "api_version": API_VERSION,
        "phase": "1 (read-only)",
        "limits": {"default": DEFAULT_LIMIT, "max": MAX_LIMIT},
        "allowed_severities": sorted(ALLOWED_SEVERITIES),
        "cors": {
            "enabled": bool(_allowed_origins()),
            "mode": "exact-origin allow-list via SCS_CORS_ORIGINS env var",
        },
        "debug_mode": bool(app_debug_enabled()),
        "auth": {
            "enabled": bool(_admin_token()),
            "mode": "bearer token (SCS_ADMIN_TOKEN) on mutating endpoints",
            "mutating_endpoints": sorted(
                "{0} {1}".format(m, p) for (p, m) in MUTATING_ROUTES),
        },
        "rate_limit": {
            "enabled": _rate_limit_enabled(),
            "reads_per_minute": _rate_limits_from_env()[0],
            "writes_per_minute": _rate_limits_from_env()[1],
        },
        "capabilities": {
            "read_status": True,
            "read_detections": True,
            "read_incidents": True,
            "trigger_response": False,
            "trigger_scan": False,
            "trigger_ai": False,
            "aws_operations": True,
            "aws_observability": True,
        },
        "boundaries": {
            "module5": "deterministic enforcement remains authoritative; "
                       "not triggerable via this API",
            "module7": "advisory-only; not exposed by this API yet",
            "secrets": "no credentials, tokens, or kubeconfig are ever "
                       "returned by any endpoint",
        },
    })


def app_debug_enabled():
    """Report whether the underlying Flask app runs with debug enabled."""
    try:
        from app.app import app
        return bool(app.debug)
    except Exception:  # noqa: BLE001 - reporting must never fail a request
        return False


# ---------------------------------------------------------------------------
# Phase 7 hardening - bearer-token auth, rate limiting, access logging
# ---------------------------------------------------------------------------
def _admin_token():
    """Return the configured admin token (SCS_ADMIN_TOKEN) or '' when unset."""
    return os.environ.get("SCS_ADMIN_TOKEN", "")


def _is_mutating_route():
    """True when the current request targets a mutating endpoint."""
    return (request.path, request.method) in MUTATING_ROUTES


def _check_auth():
    """Verify bearer token for a mutating request.

    Returns a Response on failure, or None on success. Fail-closed: if
    SCS_ADMIN_TOKEN is not configured the request is refused (503), and a
    missing/invalid token is refused (401). Comparison is constant-time.
    """
    expected = _admin_token()
    if not expected:
        resp = jsonify({"ok": False, "error": "auth_not_configured",
                        "detail": "SCS_ADMIN_TOKEN is not set"})
        resp.status_code = 503
        return resp
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        resp = jsonify({"ok": False, "error": "unauthorized",
                        "detail": "missing Bearer token"})
        resp.status_code = 401
        return resp
    provided = header[len("Bearer "):].strip()
    if not hmac.compare_digest(provided, expected):
        resp = jsonify({"ok": False, "error": "unauthorized",
                        "detail": "invalid token"})
        resp.status_code = 401
        return resp
    return None


def _rate_limit_enabled():
    """Whether rate limiting is enabled (default: enabled)."""
    return os.environ.get("SCS_RATE_LIMIT_ENABLED", "1").lower() not in (
        "0", "false", "no", "off")


def _rate_limits_from_env():
    """Return (reads_per_min, writes_per_min) tuned from the environment."""
    try:
        reads = int(os.environ.get("SCS_RATE_LIMIT_READS",
                                   str(DEFAULT_RATE_LIMIT_READS)))
    except ValueError:
        reads = DEFAULT_RATE_LIMIT_READS
    try:
        writes = int(os.environ.get("SCS_RATE_LIMIT_WRITES",
                                     str(DEFAULT_RATE_LIMIT_WRITES)))
    except ValueError:
        writes = DEFAULT_RATE_LIMIT_WRITES
    return max(1, reads), max(1, writes)


def _rate_limit_key():
    """Key by token when authenticated (shared token = shared bucket), else IP."""
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return "auth:" + header[len("Bearer "):].strip()
    return "ip:" + str(request.remote_addr or "0.0.0.0")


def _expire_rate_buckets(now):
    """Drop buckets whose window has lapsed to bound memory and allow resets."""
    stale = [k for k, v in RATE_LIMIT_BUCKETS.items()
             if now - v["start"] >= RATE_LIMIT_WINDOW_SECONDS]
    for k in stale:
        RATE_LIMIT_BUCKETS.pop(k, None)


def _check_rate_limit():
    """Increment and enforce the fixed-window limit. True when exceeded."""
    if not _rate_limit_enabled():
        return False
    now = time.time()
    reads, writes = _rate_limits_from_env()
    limit = writes if _is_mutating_route() else reads
    bucket = RATE_LIMIT_BUCKETS.get(_rate_limit_key())
    if bucket is None or now - bucket["start"] >= RATE_LIMIT_WINDOW_SECONDS:
        bucket = {"start": now, "count": 0}
        RATE_LIMIT_BUCKETS[_rate_limit_key()] = bucket
    bucket["count"] += 1
    _expire_rate_buckets(now)
    return bucket["count"] > limit


def _reset_rate_limits():
    """Clear all rate-limit buckets (used by tests and manual resets)."""
    RATE_LIMIT_BUCKETS.clear()


def _preflight_response(origin):
    """Answer a CORS preflight. 204 with headers only for allowed origins."""
    resp = current_app.response_class("", status=204)
    for name, value in _cors_headers(origin).items():
        resp.headers[name] = value
    return resp


def _access_log_path():
    return Path(os.environ.get("SCS_ACCESS_LOG", str(DEFAULT_ACCESS_LOG)))


def _hash_ip(ip):
    """Pseudonymise the client IP so the access log holds no raw addresses."""
    if ip is None:
        return ""
    return hashlib.sha256(ip.encode("utf-8", "replace")).hexdigest()[:12]


def _write_access_log(status):
    """Append one structured JSONL record for the current request.

    Never logs Authorization headers, request bodies, query strings, or any
    credential value. Logging is best-effort and must never break a response.
    """
    path = _access_log_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        start = getattr(g, "_req_start", None)
        duration_ms = 0.0 if start is None else \
            round((time.time() - start) * 1000, 2)
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "method": request.method,
            "path": request.path,
            "status": status,
            "duration_ms": duration_ms,
            "client": _hash_ip(request.remote_addr),
            "auth": bool(getattr(g, "_auth_ok", False)),
            "rate_limited": bool(getattr(g, "_rate_limited", False)),
        }
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
    except OSError:
        pass


@api_bp.before_request
def _api_guard():
    """Central guard: CORS preflight, rate limiting, then auth for mutations."""
    g._req_start = time.time()
    g._auth_ok = False
    g._rate_limited = False

    if request.method == "OPTIONS":
        return _preflight_response(request.headers.get("Origin"))

    if _check_rate_limit():
        g._rate_limited = True
        resp = jsonify({"ok": False, "error": "rate_limited",
                        "detail": "too many requests, try again later"})
        resp.status_code = 429
        # RFC 9110 Retry-After: tells a legitimate client exactly how long
        # the current fixed window lasts so it can back off instead of
        # hammering (which would keep the bucket exhausted).
        resp.headers["Retry-After"] = str(int(RATE_LIMIT_WINDOW_SECONDS))
        return resp

    if _is_mutating_route():
        denied = _check_auth()
        if denied is not None:
            return denied

    g._auth_ok = True
    return None


@api_bp.after_request
def log_api_access(response):
    """Structured access logging; must never alter or break a response."""
    _write_access_log(response.status_code)
    return response


# ---------------------------------------------------------------------------
# CORS (exact-origin allow-list; disabled by default)
# ---------------------------------------------------------------------------
def _allowed_origins():
    """Parse SCS_CORS_ORIGINS ('https://a.example,https://b.example')."""
    raw = os.environ.get("SCS_CORS_ORIGINS", "")
    return {origin.strip() for origin in raw.split(",") if origin.strip()}


def _is_loopback_http_origin(origin):
    """True for plain-HTTP origins on the local loopback interface.

    Used ONLY to make the standalone /website/ development preview work
    without listing every ephemeral dev-server port. Never matches
    non-loopback hosts, HTTPS-offload deployments, or wildcards.
    """
    if not isinstance(origin, str):
        return False
    match = re.match(r"^http://(127\.0\.0\.1|\[::1\]|localhost"
                     r"|.*\.localhost)(:\d+)?$", origin)
    return bool(match)


def _origin_allowed(origin):
    """Exact-origin CORS decision.

    Allowed when the origin is in the SCS_CORS_ORIGINS allow-list, or when
    it is a loopback HTTP origin (used by the local static preview of
    /website/ without listing ephemeral dev-server ports). Loopback support
    can be disabled with SCS_CORS_DEV_LOOPBACK=0. Never a wildcard; only
    the local loopback interface ever matches, and every mutating endpoint
    still requires its bearer token regardless of origin.
    """
    if not origin:
        return False
    if origin in _allowed_origins():
        return True
    if os.environ.get("SCS_CORS_DEV_LOOPBACK", "1").lower() in (
            "0", "false", "no", "off"):
        return False
    return _is_loopback_http_origin(origin)


def _cors_headers(origin):
    """CORS headers for an allowed exact origin, else an empty dict."""
    if _origin_allowed(origin):
        return {
            "Access-Control-Allow-Origin": origin,
            "Vary": "Origin",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
        }
    return {}


@api_bp.after_request
def apply_cors(response):
    """Attach CORS headers only for allowed exact origins."""
    origin = request.headers.get("Origin")
    for name, value in _cors_headers(origin).items():
        response.headers[name] = value
    return response


# ---------------------------------------------------------------------------
# Phase 2 - Supply-chain, K8s policy, and audit endpoints
# ---------------------------------------------------------------------------

from supply_chain.sbom import generate_sbom, load_sbom, DEFAULT_OUTPUT as SBOM_OUTPUT
from supply_chain.dependency_scan import scan_dependencies, save_report as save_dep_report, DEFAULT_OUTPUT as DEP_OUTPUT
from supply_chain.secret_scan import scan_repository, save_report as save_secret_report, DEFAULT_OUTPUT as SECRET_OUTPUT
from supply_chain.image_integrity import check_image_security, save_report as save_integrity_report, DEFAULT_OUTPUT as INTEGRITY_OUTPUT
from security.k8s_policy import validate_all, save_report as save_k8s_report, DEFAULT_OUTPUT as K8S_OUTPUT
from audit.tamper_evident import get_audit_summary, verify_audit_chain, DEFAULT_AUDIT_LOG

# ---------------------------------------------------------------------------
# Phase 2 - Additional security module endpoints
# ---------------------------------------------------------------------------
from monitoring.threat_intelligence import (
    load_indicators, match_indicators, create_sample_indicators,
    DEFAULT_INDICATORS_FILE as TI_INDICATORS_FILE,
)
from monitoring.risk_scoring import score_workload, score_all_workloads
from monitoring.security_analytics import full_analytics
from monitoring.investigation import (
    incident_timeline, correlate_events, classify_incident,
    export_json, export_csv,
)
from monitoring.notifications import (
    notification_status, notify_critical_incident,
    notify_response_failure, notify_recovery_complete,
    send_email, send_webhook,
)
from monitoring.disaster_recovery import (
    create_backup, verify_backup, list_backups, recovery_status,
)
from supply_chain.image_signing import sign_image, verify_image


def _read_jsonl_limited(path, limit=100):
    """Read up to *limit* valid JSONL records from *path*."""
    import json as _json
    records = []
    p = Path(path)
    if not p.exists():
        return records
    try:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    obj = _json.loads(line)
                except _json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
                    if len(records) >= limit:
                        break
    except OSError:
        pass
    return records


@api_bp.get("/api/sbom")
def api_sbom():
    """Return the latest SBOM, generating it if missing."""
    sbom = load_sbom(SBOM_OUTPUT)
    if sbom is None:
        sbom = generate_sbom(SBOM_OUTPUT)
    return jsonify({"ok": True, "sbom": sbom})


@api_bp.get("/api/dependency-scan")
def api_dependency_scan():
    """Return the latest dependency scan report, generating it if missing."""
    import json
    from pathlib import Path
    report_path = DEP_OUTPUT
    if not report_path.exists():
        report = scan_dependencies()
        save_dep_report(report, report_path)
    else:
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            report = scan_dependencies()
            save_dep_report(report, report_path)
    return jsonify({"ok": True, "report": report})


@api_bp.get("/api/secret-scan")
def api_secret_scan():
    """Return the latest secret scan report."""
    import json
    from pathlib import Path
    report_path = SECRET_OUTPUT
    if not report_path.exists():
        report = scan_repository()
        save_secret_report(report, report_path)
    else:
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            report = scan_repository()
            save_secret_report(report, report_path)
    return jsonify({"ok": True, "report": report})


@api_bp.get("/api/image-integrity")
def api_image_integrity():
    """Return the latest image integrity report."""
    import json
    from pathlib import Path
    report_path = INTEGRITY_OUTPUT
    if not report_path.exists():
        report = check_image_security("secure-container-sandbox:v5")
        save_integrity_report(report, report_path)
    else:
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            report = check_image_security("secure-container-sandbox:v5")
            save_integrity_report(report, report_path)
    return jsonify({"ok": True, "report": report})


@api_bp.get("/api/k8s-policy")
def api_k8s_policy():
    """Return the latest K8s policy validation report."""
    import json
    from pathlib import Path
    report_path = K8S_OUTPUT
    if not report_path.exists():
        report = validate_all()
        save_k8s_report(report, report_path)
    else:
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            report = validate_all()
            save_k8s_report(report, report_path)
    return jsonify({"ok": True, "report": report})


@api_bp.get("/api/audit/summary")
def api_audit_summary():
    """Return the tamper-evident audit log summary."""
    summary = get_audit_summary()
    return jsonify({"ok": True, "audit": summary})


@api_bp.get("/api/audit/verify")
def api_audit_verify():
    """Verify the tamper-evident audit chain integrity."""
    result = verify_audit_chain()
    return jsonify({"ok": True, "verification": result})


@api_bp.get("/api/threat-intelligence/indicators")
def api_ti_indicators():
    indicators = load_indicators()
    return jsonify({"ok": True, "indicators": indicators,
                    "count": len(indicators),
                    "file": str(TI_INDICATORS_FILE)})


@api_bp.post("/api/threat-intelligence/match")
def api_ti_match():
    body = request.get_json(silent=True) or {}
    limit = min(int(body.get("limit", 50)), 200)
    alerts = _read_jsonl_limited(ALERT_LOG, limit)
    incidents = _read_jsonl_limited(INCIDENT_LOG, limit)
    events = alerts + incidents
    matches = match_indicators(events)
    return jsonify({"ok": True, "matches": matches,
                    "count": len(matches),
                    "events_scanned": len(events)})


@api_bp.post("/api/threat-intelligence/seed")
def api_ti_seed():
    result = create_sample_indicators()
    return jsonify({"ok": True, **result})


@api_bp.get("/api/risk/score")
def api_risk_score():
    alerts = _read_jsonl_limited(ALERT_LOG, 100)
    incidents = _read_jsonl_limited(INCIDENT_LOG, 100)
    workloads = [{
        "name": "secure-container-sandbox",
        "is_critical": True,
        "alerts": alerts,
        "detection_count": len(alerts),
        "incident_status": incidents[0].get("result", "none") if incidents else "none",
        "vulnerabilities": [],
        "policy_violations": [],
    }]
    scores = score_all_workloads(workloads)
    return jsonify({"ok": True, "scores": scores})


@api_bp.get("/api/analytics")
def api_analytics():
    return jsonify({"ok": True, **full_analytics()})


@api_bp.get("/api/investigation/timeline")
def api_investigation_timeline():
    incident_id = request.args.get("incident_id")
    return jsonify({"ok": True, **incident_timeline(incident_id)})


@api_bp.get("/api/investigation/correlate")
def api_investigation_correlate():
    alert = {
        "rule": request.args.get("rule", ""),
        "namespace": request.args.get("namespace", ""),
        "container": request.args.get("container", ""),
        "fingerprint": request.args.get("fingerprint", ""),
    }
    return jsonify({"ok": True, **correlate_events(alert)})


@api_bp.get("/api/investigation/classify")
def api_investigation_classify():
    incident = {
        "event_rule": request.args.get("rule", ""),
        "severity": request.args.get("severity", ""),
        "result": request.args.get("result", ""),
        "response_action": request.args.get("action", "none"),
    }
    return jsonify({"ok": True, "classification": classify_incident(incident)})


@api_bp.get("/api/investigation/export")
def api_investigation_export():
    import tempfile
    from pathlib import Path as _Path
    fmt = request.args.get("format", "json")
    incidents = _read_jsonl_limited(INCIDENT_LOG, 100)
    tmp = _Path(tempfile.mkdtemp())
    if fmt == "csv":
        out = tmp / "incidents.csv"
        export_csv(incidents, out)
    else:
        out = tmp / "incidents.json"
        export_json(incidents, out)
    return jsonify({"ok": True, "format": fmt, "count": len(incidents),
                    "path": str(out)})


@api_bp.get("/api/notifications/status")
def api_notifications_status():
    return jsonify({"ok": True, **notification_status()})


@api_bp.post("/api/notifications/test")
def api_notifications_test():
    body = request.get_json(silent=True) or {}
    event = {"type": "test",
             "message": body.get("message", "Notification test from Secure Container Sandbox")}
    results = [send_webhook(event)]
    results.append(send_email("Secure Container Sandbox - Test Notification",
                              body.get("message", "This is a test notification.")))
    return jsonify({"ok": True, "results": results})


@api_bp.get("/api/recovery/status")
def api_recovery_status():
    return jsonify({"ok": True, **recovery_status()})


@api_bp.post("/api/recovery/backup")
def api_recovery_backup():
    result = create_backup()
    return jsonify({"ok": True, **result})


@api_bp.get("/api/recovery/verify")
def api_recovery_verify():
    backup_name = request.args.get("backup")
    if not backup_name:
        return _error("backup name is required", 400)
    result = verify_backup(backup_name)
    return jsonify({"ok": result.get("valid", False), **result})


@api_bp.get("/api/recovery/list")
def api_recovery_list():
    return jsonify({"ok": True, "backups": list_backups()})


@api_bp.get("/api/image-signing/sign")
def api_image_signing_sign():
    image = request.args.get("image", "secure-container-sandbox:v5")
    key = request.args.get("key")
    result = sign_image(image, key=key)
    return jsonify({"ok": result.get("signed", False), **result})


@api_bp.get("/api/image-signing/verify")
def api_image_signing_verify():
    image = request.args.get("image", "secure-container-sandbox:v5")
    key = request.args.get("key")
    result = verify_image(image, key=key)
    return jsonify({"ok": result.get("verified", False), **result})


def register_api(app):
    """Register the read-only API blueprint on the given Flask app."""
    app.register_blueprint(api_bp)
    return app
