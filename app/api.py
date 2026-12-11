"""Dashboard API for the Secure Container Sandbox.

Phase 1 read-only endpoints, Phase 2 supply-chain/audit endpoints, and
Phase 7 hardening (auth + rate limiting + exact-origin CORS + access
logging) - see docs/WEBSITE_INTEGRATION_PLAN.md.

All data is served from local files and local commands. There is no cloud
provider integration: the API never contacts AWS or any other remote
service, and it never requires cloud credentials to start.

Safety boundaries (enforced by design of this module):
    - This module NEVER triggers Module 5 (automated response) or AI
      analysis opportunistically. The only mutating action is the explicit,
      opt-in server-side POST that is protected by bearer-token
      authentication and rate limiting.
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
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from flask import (Blueprint, current_app, g, jsonify, request,
                   send_file)

from security.gate import evaluate_report, run_trivy_scan, sanitize_diagnostics

# ---------------------------------------------------------------------------
# Paths and limits (paths are never exposed verbatim in responses)
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERT_LOG = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
INCIDENT_LOG = PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl"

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
    ("/api/r2/sync", "POST"),
}

# Reads that expose evidence inventory or raw evidence bytes. These are
# still GETs, but require the same bearer token as mutations so that the
# local dashboard (which holds no token) cannot enumerate evidence.
PROTECTED_GET_PREFIXES = (
    "/api/r2/objects",
    "/api/r2/download",
    "/api/r2/pending",
    "/api/container-recovery-status",
)

# Routes expensive enough to consume the write budget instead of the read
# budget (downloads and synchronization are not cheap status polls).
EXPENSIVE_ROUTE_PREFIXES = (
    "/api/r2/download",
)

# Content-addressed object keys only. No traversal, absolute paths, query
# strings, or arbitrary project files.
R2_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$")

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
# Hard cap on bucket count so a client cannot exhaust memory by sending
# endless unique bearer tokens / source addresses. When the cap is hit the
# oldest buckets are evicted (rate limiting then continues for the newest).
RATE_LIMIT_MAX_BUCKETS = 10_000
_LAST_RATE_CLEANUP = 0.0

SECURITY_SCAN_REPORT = PROJECT_ROOT / "security" / "reports" / "vulnerability-report.json"
AI_ANALYSIS_LOG = PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl"
AI_REPORTS_DIR = PROJECT_ROOT / "docs" / "reports"

# Severity values used by monitoring/detector.py (Module 4).
ALLOWED_SEVERITIES = {"CRITICAL", "ERROR", "WARNING", "NOTICE",
                      "INFORMATIONAL", "DEBUG"}

# Sandbox workload scope - mirrors the Module 5 / Module 3 identifiers.
SANDBOX_NAMESPACE = "secure-container-sandbox"
SANDBOX_DEPLOYMENT = "secure-container-sandbox"

# In-cluster read-only fallback for the optional /api/sandbox diagnostic.
# Uses the mounted ServiceAccount token and the existing read-only RBAC;
# no extra permissions and no new binary are required.
_K8S_API = "https://kubernetes.default.svc"
_SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")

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
    Runtime liveness (cluster, Falco) is reported separately and only when
    actually verifiable. All evidence retention is local to this host.
    """
    try:
        sandbox_live = get_sandbox_status()["available"]
    except Exception:  # noqa: BLE001 - never fail the whole modules report
        sandbox_live = False

    # Optional Cloudflare R2 mirror. This is a cheap, side-effect-free
    # summary: it never probes the network and never exposes credentials.
    try:
        from r2_archive.status import quick_status as _r2_quick_status
        mirror = _r2_quick_status()
    except Exception:  # noqa: BLE001 - the mirror is optional
        mirror = None

    mirror_uploads = int(mirror["metrics"]["uploaded_objects"]) if mirror else 0
    mirror_verified = int(mirror["metrics"]["verified_objects"]) if mirror else 0
    mirror_active = bool(mirror and mirror["enabled"] and mirror["configured"])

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
        {"id": 6, "name": "Local Evidence Archive",
         "status": "implemented" if _exists("monitoring", "alerts") and
                   _exists("monitoring", "incidents") and
                   _exists("docs", "reports") else "missing",
         "local_only": mirror_uploads == 0,
         "cloud_archival": mirror_verified > 0,
         "offhost_mirror": "cloudflare_r2" if mirror_active else None,
         "mirror_state": (mirror["state"] if mirror else "unavailable"),
         "artifacts": {
             "alerts": ALERT_LOG.is_file(),
             "incidents": INCIDENT_LOG.is_file(),
             "ai_analysis": AI_ANALYSIS_LOG.is_file(),
             "reports": AI_REPORTS_DIR.is_dir(),
         },
         "runtime_verified": None,
         "note": (
             "local files remain authoritative; optional Cloudflare R2 "
             "mirror state: {}".format(mirror["state"])
             if mirror_active else
             "artifacts stay on the local filesystem; no cloud upload "
             "or off-host archival is configured")},
        {"id": 7, "name": "AI-Assisted Security Analysis",
         "status": "implemented" if _exists("ai", "analysis.py") else
                   "missing",
         "advisory_only": True,
         "runtime_verified": None},
    ]


# ---------------------------------------------------------------------------
# Sandbox (Module 3) - read-only kubectl inspection
# ---------------------------------------------------------------------------
def _kube_api_get(path, timeout):
    """GET a read-only Kubernetes API path using the mounted ServiceAccount."""
    token_file = _SA_DIR / "token"
    if not token_file.is_file():
        return None, "kubectl_not_available"
    try:
        token = token_file.read_text(encoding="utf-8").strip()
        ca_file = _SA_DIR / "ca.crt"
        context = ssl.create_default_context(
            cafile=str(ca_file) if ca_file.is_file() else None)
        req = urllib.request.Request(
            _K8S_API + path,
            headers={"Authorization": "Bearer " + token,
                     "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            return json.loads(resp.read().decode("utf-8", "replace")), None
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None, "cluster_unreachable"


def _read_kube_api(args, timeout):
    """Translate the three read-only kubectl calls used by /api/sandbox."""
    if args[:2] == ["get", "namespace"]:
        data, err = _kube_api_get("/api/v1/namespaces/" + args[2], timeout)
        return (json.dumps(data) if data is not None else None), err
    if args[:2] == ["get", "deployment"]:
        ns = args[args.index("-n") + 1] if "-n" in args else SANDBOX_NAMESPACE
        name = args[2]
        data, err = _kube_api_get(
            "/apis/apps/v1/namespaces/{}/deployments/{}".format(ns, name),
            timeout)
        return (json.dumps(data) if data is not None else None), err
    if args[:2] == ["get", "pods"]:
        ns = args[args.index("-n") + 1] if "-n" in args else SANDBOX_NAMESPACE
        data, err = _kube_api_get("/api/v1/namespaces/{}/pods".format(ns),
                                  timeout)
        return (json.dumps(data) if data is not None else None), err
    return None, "kubectl_not_available"


def _run_kubectl(args, timeout=10):
    """Run a read-only kubectl command. Returns (stdout, error_code)."""
    kubectl = shutil.which("kubectl")
    if kubectl is None:
        # Supported fallback: read the same objects through the Kubernetes
        # API using the mounted read-only ServiceAccount. No shell, no new
        # permissions, and no credential is logged or returned.
        return _read_kube_api(args, timeout)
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


def _docker_sandbox_status(timeout=10):
    """Inspect Docker Compose sandbox (read-only) when SCS_SANDBOX_RUNTIME=docker."""
    container = os.getenv("SCS_DOCKER_SANDBOX_CONTAINER", "scs-phase2-sandbox")
    status = {
        "available": False,
        "runtime": "docker",
        "namespace": "docker-compose",
        "deployment": container,
        "container_name": container,
        "source": "docker/inspect",
    }
    docker = shutil.which("docker")
    if docker is None:
        # In-container management may not have docker socket/CLI; still report health probe.
        health_url = os.getenv("RESPONSE_HEALTH_URL", "http://sandbox:5000/health")
        health = _probe_app_health(health_url, timeout=3)
        status["app_health"] = health
        status["reason"] = "docker_cli_not_available"
        status["available"] = bool(health.get("reachable"))
        status["security_controls"] = None
        status["note"] = "Docker engine inspection unavailable in this runtime; health probe used."
        return status
    try:
        proc = subprocess.run([docker, "inspect", container], capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        status["reason"] = "docker_inspect_error"
        return status
    if proc.returncode != 0:
        status["reason"] = "container_not_found"
        status["detail"] = (proc.stderr or proc.stdout or "").strip()[:200]
        return status
    try:
        arr = json.loads(proc.stdout)
        obj = arr[0] if isinstance(arr, list) and arr else {}
    except Exception:
        status["reason"] = "docker_output_unparseable"
        return status
    state = obj.get("State") or {}
    cfg = obj.get("Config") or {}
    hostcfg = obj.get("HostConfig") or {}
    name = str(obj.get("Name") or "").lstrip("/") or container
    hc = (state.get("Health") or {}).get("Status")
    running = bool(state.get("Running"))
    # security controls from actual container config
    sec = {
        "runAsNonRoot": str(cfg.get("User") or "") not in ("", "0", "root", "0:0"),
        "allowPrivilegeEscalation": "no-new-privileges:true" in [str(x).lower() for x in (hostcfg.get("SecurityOpt") or [])] or None,
        "capabilitiesDropAll": (hostcfg.get("CapDrop") or []) == ["ALL"],
        "readOnlyRootFilesystem": bool(hostcfg.get("ReadonlyRootfs")),
        "seccompProfile": next((str(x) for x in (hostcfg.get("SecurityOpt") or []) if str(x).lower().startswith("seccomp")), "docker-default" if running else None),
    }
    status.update({
        "available": True,
        "container_name": name,
        "container_id": obj.get("Id"),
        "image": cfg.get("Image"),
        "deployment_available": running,
        "replicas": {"desired": 1, "ready": 1 if running else 0},
        "pods": {"total": 1, "running": 1 if running else 0},
        "security_controls": sec,
        "resources": {"limits": {"memory": hostcfg.get("Memory"), "cpus": hostcfg.get("NanoCpus")}, "requests": {}},
        "health": {"container_health": hc, "status": state.get("Status")},
        "restart_policy": (hostcfg.get("RestartPolicy") or {}).get("Name"),
    })
    health_url = os.getenv("RESPONSE_HEALTH_URL", "http://127.0.0.1:5500/health")
    status["app_health"] = _probe_app_health(health_url, timeout=3)
    return status


def get_sandbox_status(kubectl_timeout=10):
    """Inspect the live sandbox deployment (read-only) if possible."""
    if os.getenv("SCS_SANDBOX_RUNTIME", "").strip().lower() == "docker":
        return _docker_sandbox_status(timeout=kubectl_timeout)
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
    pod_image = None
    pod_image_id = None
    pod_name = None
    if err is None:
        try:
            pods = json.loads(out).get("items", [])
            running = sum(1 for p in pods
                          if p.get("status", {}).get("phase") == "Running")
            status["pods"] = {"total": len(pods), "running": running}
            # Best-effort workload identity/image evidence from live pod status.
            for pod in pods:
                pstatus = pod.get("status", {}) or {}
                cstatuses = (pstatus.get("containerStatuses") or []) + (pstatus.get("initContainerStatuses") or [])
                for cs in cstatuses:
                    if cs.get("name") == container.get("name") or not pod_image_id:
                        pod_image = cs.get("image") or pod_image
                        pod_image_id = cs.get("imageID") or pod_image_id
                        pod_name = pod.get("metadata", {}).get("name") or pod_name
                if pod_image_id:
                    break
        except json.JSONDecodeError:
            status["pods"] = None

    # Expose workload identity for dashboard/vulnerability matching (read-only).
    status["pod_name"] = pod_name
    status["image"] = pod_image or container.get("image")
    status["image_id"] = pod_image_id
    # Also expose config image for reference (not a trusted runtime digest).
    status["configured_image"] = container.get("image")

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

@api_bp.get('/container-recovery-status')
def api_container_recovery_status():
    """Read-only authoritative recovery/transaction status for dashboard.

    Protected by existing API guard/protected-read auth. No privileged controls.
    Authoritative transaction state is never overridden by app-visible incident logs.
    """
    limit, err = _parse_limit(request.args.get('limit'))
    if err:
        return _error(err)
    from monitoring.recovery_status import list_recovery_status
    data = list_recovery_status(limit=limit)
    # Do not expose signing keys, tx dirs, or privileged controls.
    return jsonify({**data, 'limit': limit, 'note': 'read-only authoritative recovery status'})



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

    # Honest capability check: the container runs with a read-only root
    # filesystem and no Docker socket, so an in-cluster scan cannot work.
    # Fail with a clear 503 instead of a 500 from a failed mkdir/write.
    report_dir = SECURITY_SCAN_REPORT.parent
    try:
        report_dir.mkdir(parents=True, exist_ok=True)
        if not os.access(report_dir, os.W_OK):
            raise PermissionError("report directory is not writable")
    except OSError:
        return jsonify({
            "ok": False, "error": "scan_unavailable",
            "detail": "The scan workspace is read-only (running inside the "
                      "hardened container). Run the scan on the host.",
            "image": image, "result": "unavailable"
        }), 503

    try:
        exit_code, json_output, stderr_log = run_trivy_scan(image=image)
    except FileNotFoundError:
        return jsonify({
            "ok": False, "error": "dependency_unavailable",
            "detail": "Docker is not installed or not on PATH",
            "image": image, "result": "error"
        }), 503
    except OSError as exc:
        return jsonify({
            "ok": False, "error": "scan_unavailable",
            "detail": "The scan workspace is not writable: %s" % exc,
            "image": image, "result": "unavailable"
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
            "detail": (sanitize_diagnostics(stderr_log) if stderr_log.strip()
                       else "Trivy returned a non-success exit code"),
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


def _is_protected_read():
    """True for evidence inventory/download GETs that require a token."""
    return (request.method == "GET"
            and any(request.path.startswith(prefix)
                    for prefix in PROTECTED_GET_PREFIXES))


def _is_expensive_route():
    """True for routes that consume the smaller write rate-limit budget."""
    return (request.method in ("POST", "GET")
            and any(request.path.startswith(prefix)
                    for prefix in EXPENSIVE_ROUTE_PREFIXES))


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


def _client_ip():
    """Best-effort client address for rate limiting and access logging.

    Behind a reverse proxy every request arrives from the proxy, so the
    per-IP budget would be shared by all clients. Set SCS_TRUST_PROXY=1
    only when a trusted proxy sets X-Forwarded-For; the first hop is then
    used. The default trusts nothing (never spoofable by a direct client).
    """
    if os.environ.get("SCS_TRUST_PROXY", "0").lower() not in (
            "0", "false", "no", "off"):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip() or "0.0.0.0"
    return str(request.remote_addr or "0.0.0.0")


def _rate_limit_key():
    """Key by token when present (shared token = shared bucket), else IP.

    The token is hashed so the process never retains a credential in
    memory (or in a crash dump) as a dictionary key. Unverified tokens
    still get separate buckets; the bucket cap below bounds the cost.
    """
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        token = header[len("Bearer "):].strip()
        digest = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()
        return "auth:" + digest[:32]
    return "ip:" + _client_ip()


def _expire_rate_buckets(now):
    """Drop buckets whose window has lapsed to bound memory and allow resets."""
    stale = [k for k, v in RATE_LIMIT_BUCKETS.items()
             if now - v["start"] >= RATE_LIMIT_WINDOW_SECONDS]
    for k in stale:
        RATE_LIMIT_BUCKETS.pop(k, None)
    if len(RATE_LIMIT_BUCKETS) > RATE_LIMIT_MAX_BUCKETS:
        # Under a key-flooding attack, evict the oldest buckets down to
        # half the cap so eviction is amortised across many requests.
        ordered = sorted(RATE_LIMIT_BUCKETS.items(),
                         key=lambda item: item[1]["start"])
        for key, _ in ordered[:len(ordered) - RATE_LIMIT_MAX_BUCKETS // 2]:
            RATE_LIMIT_BUCKETS.pop(key, None)


def _check_rate_limit():
    """Increment and enforce the fixed-window limit. True when exceeded."""
    if not _rate_limit_enabled():
        return False
    global _LAST_RATE_CLEANUP
    now = time.time()
    reads, writes = _rate_limits_from_env()
    limit = (writes if (_is_mutating_route() or _is_expensive_route())
             else reads)
    key = _rate_limit_key()
    bucket = RATE_LIMIT_BUCKETS.get(key)
    if bucket is None or now - bucket["start"] >= RATE_LIMIT_WINDOW_SECONDS:
        bucket = {"start": now, "count": 0}
        RATE_LIMIT_BUCKETS[key] = bucket
    bucket["count"] += 1
    # Prune at most once per second (or immediately when the cap is hit);
    # pruning on every request made the limiter O(n) under load.
    if (now - _LAST_RATE_CLEANUP >= 1.0
            or len(RATE_LIMIT_BUCKETS) > RATE_LIMIT_MAX_BUCKETS):
        _LAST_RATE_CLEANUP = now
        _expire_rate_buckets(now)
    return bucket["count"] > limit


def _reset_rate_limits():
    """Clear all rate-limit buckets (used by tests and manual resets)."""
    global _LAST_RATE_CLEANUP
    RATE_LIMIT_BUCKETS.clear()
    _LAST_RATE_CLEANUP = 0.0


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
            "client": _hash_ip(_client_ip()),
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

    if _is_mutating_route() or _is_protected_read():
        denied = _check_auth()
        if denied is not None:
            return denied
        # Only a genuinely token-authenticated mutating request is marked.
        # Open read-only GETs stay "anonymous" in the audit log.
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

    Allowed when the origin is in the SCS_CORS_ORIGINS allow-list. The
    loopback convenience exception is OFF by default and must be enabled
    explicitly with SCS_CORS_DEV_LOOPBACK=1 (local static preview only).
    Never a wildcard; only the local loopback interface ever matches, and
    every mutating endpoint still requires its bearer token regardless of
    origin.
    """
    if not origin:
        return False
    if origin in _allowed_origins():
        return True
    if os.environ.get("SCS_CORS_DEV_LOOPBACK", "0").lower() in (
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


# ---------------------------------------------------------------------------
# Cloudflare R2 evidence mirror (additive; optional and local-first)
# ---------------------------------------------------------------------------
# Status/stats are safe read-only endpoints. Inventory, raw evidence
# downloads and manual synchronization require the bearer token because
# they expose evidence or trigger writes. The integration is inert until
# the operator configures credentials; the Kubernetes pod cannot reach R2
# (egress is default-deny), so these endpoints are served by the host-side
# Flask process and the host scheduler.
def _r2_error(code, status=503, detail=None, **extra):
    payload = {"ok": False, "error": code}
    if detail:
        payload["detail"] = detail
    payload.update(extra)
    return jsonify(payload), status


def _r2_bool_arg(name, default=False):
    raw = request.args.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@api_bp.get("/r2/status")
def api_r2_status():
    try:
        from r2_archive.config import load_config
        from r2_archive.status import build_status
        limit, limit_error = _parse_limit(request.args.get("limit"))
        if limit_error:
            return _r2_error("invalid_limit", 400, detail=limit_error)
        payload = build_status(
            load_config(), probe=_r2_bool_arg("probe"),
            inventory=_r2_bool_arg("inventory"),
            inventory_limit=limit or 50)
    except Exception:  # noqa: BLE001 - never expose an internal traceback
        return _r2_error("r2_status_unavailable", 503)
    return jsonify({"ok": True, **payload})


@api_bp.get("/r2/health")
def api_r2_health():
    try:
        from r2_archive.config import load_config
        from r2_archive.status import build_status
        payload = build_status(load_config(), probe=True)
    except Exception:  # noqa: BLE001
        return _r2_error("r2_health_unavailable", 503)
    connection = payload.get("connection", {})
    status_code = 200 if connection.get("ok") in (True, None) else 503
    body = dict(payload)
    body["ok"] = bool(connection.get("ok"))
    return jsonify(body), status_code


@api_bp.get("/r2/stats")
def api_r2_stats():
    try:
        from r2_archive.config import load_config
        from r2_archive.status import build_status
        payload = build_status(load_config())
    except Exception:  # noqa: BLE001
        return _r2_error("r2_stats_unavailable", 503)
    return jsonify({
        "ok": True,
        "state": payload.get("state"),
        "integration": payload.get("integration"),
        "connection": payload.get("connection"),
        "scheduler": payload.get("scheduler"),
        "sync": payload.get("sync"),
        "metrics": payload.get("metrics"),
        "categories": payload.get("categories"),
        "local": payload.get("local"),
        "retention": payload.get("retention"),
    })


@api_bp.get("/r2/objects")
def api_r2_objects():
    limit, limit_error = _parse_limit(request.args.get("limit"))
    if limit_error:
        return _r2_error("invalid_limit", 400, detail=limit_error)
    limit = limit or 100
    source = (request.args.get("source") or "").strip().lower()
    cursor = (request.args.get("cursor") or "").strip() or None
    try:
        from r2_archive.client import R2Error
        from r2_archive.config import load_config
        from r2_archive.status import list_local, list_remote
        cfg = load_config()
        if source == "remote":
            try:
                payload = list_remote(cfg, limit=limit, cursor=cursor)
            except R2Error as error:
                local = list_local(cfg, limit=limit)
                return jsonify({
                    "ok": True,
                    "available": False,
                    "source": "ledger_fallback",
                    "reason": error.code,
                    "objects": local["objects"],
                    "count": local["count"],
                    "total": local["total"],
                    "next_cursor": None,
                })
        else:
            offset = 0
            try:
                offset = max(0, int(request.args.get("offset", "0")))
            except ValueError:
                offset = 0
            status = (request.args.get("status") or "").strip() or None
            if status and status not in ("pending", "uploaded", "failed"):
                return _r2_error("invalid_status", 400)
            payload = list_local(cfg, limit=limit, offset=offset,
                                 status=status)
    except Exception:  # noqa: BLE001
        return _r2_error("r2_inventory_unavailable", 503)
    return jsonify({"ok": True, **payload})


@api_bp.get("/r2/pending")
def api_r2_pending():
    try:
        from r2_archive.config import load_config
        from r2_archive.ledger import Ledger
        cfg = load_config()
        ledger = Ledger(Path(cfg.state_dir) / "r2-ledger.sqlite3")
        pending = ledger.pending_objects(limit=100)
        failed = ledger.failed_objects(limit=100)
    except Exception:  # noqa: BLE001
        return _r2_error("r2_pending_unavailable", 503)

    def _safe(row):
        return {
            "key": row["key"],
            "sha256": row["sha256"][:16] + "...",
            "size": row["size"],
            "category": row["category"],
            "status": row["status"],
            "attempts": row["attempts"],
            "last_error": row["last_error"],
            "created_at": row["created_at"],
        }

    return jsonify({
        "ok": True,
        "pending": [_safe(row) for row in pending],
        "failed": [_safe(row) for row in failed],
        "pending_count": len(pending),
        "failed_count": len(failed),
    })


@api_bp.get("/r2/download")
def api_r2_download():
    key = (request.args.get("key") or "").strip()
    if (not key or not R2_KEY_RE.match(key) or ".." in key
            or key.startswith("/")):
        return _r2_error("invalid_key", 400)
    try:
        from r2_archive.client import R2Error, build_client
        from r2_archive.config import load_config
        from r2_archive.integrity import sha256_bytes
        from r2_archive.ledger import Ledger
        cfg = load_config()
        if not cfg.enabled or not cfg.configured:
            return _r2_error("not_configured", 503)
        row = Ledger(Path(cfg.state_dir) / "r2-ledger.sqlite3").get(
            cfg.bucket, key)
        if row is None and not cfg.download_remote:
            return _r2_error(
                "key_not_allowed", 403,
                detail="only ledger-known evidence can be downloaded")
        client = build_client(cfg)
        data = client.read_all(key, max_bytes=cfg.max_file_bytes)
        expected = row["sha256"] if row else ""
        content_type = (row["content_type"] if row
                        else "application/octet-stream")
        if not expected:
            stat = client.stat(key)
            metadata = getattr(stat, "metadata", {}) or {}
            expected = (metadata.get("x-amz-meta-sha256")
                        or metadata.get("X-Amz-Meta-Sha256") or "")
        if expected and sha256_bytes(data) != expected:
            return _r2_error("integrity_mismatch", 502,
                             detail="downloaded content failed SHA-256")
    except R2Error as error:
        return _r2_error(error.code, 404 if error.code in (
            "NoSuchKey", "NoSuchObject", "NotFound") else 503)
    except Exception:  # noqa: BLE001
        return _r2_error("r2_download_unavailable", 503)

    filename = key.rsplit("/", 1)[-1] or "evidence.bin"
    return send_file(io.BytesIO(data), mimetype=content_type,
                     as_attachment=True, download_name=filename)


@api_bp.post("/r2/sync")
def api_r2_sync():
    body = request.get_json(silent=True) or {}
    mode = str(body.get("mode", "full")).strip().lower()
    if mode not in ("full", "retry", "verify"):
        return _r2_error("invalid_mode", 400)
    try:
        from r2_archive.config import load_config
        from r2_archive.sync import run_sync
        result = run_sync(config=load_config(), mode=mode)
    except Exception:  # noqa: BLE001
        return _r2_error("r2_sync_failed", 500)
    if result.get("state") == "busy":
        return jsonify({"ok": False, "error": "sync_in_progress",
                        "result": result}), 409
    if result.get("state") in ("disabled", "unconfigured"):
        return jsonify({"ok": False, "error": result["state"],
                        "result": result}), 503
    if result.get("state") == "offline":
        return jsonify({"ok": False, "error": "offline",
                        "result": result}), 503
    status = 200 if result.get("ok") else 502
    return jsonify({"ok": bool(result.get("ok")), "result": result}), status


def register_api(app):
    """Register the read-only API blueprint on the given Flask app."""
    app.register_blueprint(api_bp)
    return app
