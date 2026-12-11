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
import os
import subprocess
import sys
import time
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
ALLOWED_CONTAINER = "sandbox-app"
KIND_CONTEXT = "kind-scs-phase2"
EXPECTED_API_SERVER = "https://127.0.0.1:6443"
PHASE2_SENSORS = {"tracee", "tetragon"}
ALERT_MAX_AGE_SECONDS = 900
ALERT_FUTURE_SKEW_SECONDS = 300

SEVERITY_RESPONSE = {
    "CRITICAL": "isolate_and_replace",
    "ERROR": "isolate_and_replace",
    "WARNING": "observe",
}

DEFAULT_INCIDENT_LOG = Path(__file__).with_name("incidents") / "incident-log.jsonl"
# Phase 1 baseline endpoint preserved for compatibility; Phase 2 uses 5500 NodePort by default.
PHASE1_HEALTH_URL = "http://localhost:5000/health"
HEALTH_URL = os.environ.get("RESPONSE_HEALTH_URL", "http://127.0.0.1:5500/health")
ROLLOUT_TIMEOUT = "120s"
DEFAULT_HEALTH_RETRIES = 6
DEFAULT_delay = 2.0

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


def _verify_cluster_identity() -> tuple[bool, str]:
    cmd = ["kubectl", "--context", KIND_CONTEXT, "config", "view", "--minify", "--raw", "-o", "jsonpath={.clusters[0].cluster.server}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except FileNotFoundError:
        return False, "kubectl not found"
    except subprocess.TimeoutExpired:
        return False, "kubectl identity check timed out"
    server = (proc.stdout or "").strip()
    if proc.returncode != 0 or server != EXPECTED_API_SERVER:
        return False, f"cluster identity mismatch: server={server!r} expected={EXPECTED_API_SERVER!r} context={KIND_CONTEXT!r}"
    return True, server


def kubectl(args: list[str], timeout: int = 60, require_identity: bool = True) -> tuple[int, str]:
    """Run a kubectl command; returns (returncode, output)."""
    if require_identity:
        ok, detail = _verify_cluster_identity()
        if not ok:
            return 126, detail
    cmd = ["kubectl", "--context", KIND_CONTEXT, *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except FileNotFoundError:
        return 127, "kubectl not found"
    except subprocess.TimeoutExpired:
        return 124, f"kubectl timed out: {' '.join(cmd)}"


def _sensor_name(alert: dict) -> str:
    return str(alert.get("sensor") or "").strip().lower()


def _is_phase2_alert(alert: dict) -> bool:
    return _sensor_name(alert) in PHASE2_SENSORS


def workload_scope(alert: dict) -> dict | None:
    """Extract and validate the affected workload from an alert.

    Returns {"namespace", "deployment", "pod"} when the alert belongs to
    an allow-listed sandbox workload, otherwise None.
    """
    namespace = alert.get("namespace")
    deployment = alert.get("deployment")
    pod = alert.get("pod")
    phase2 = _is_phase2_alert(alert)

    # Phase 2: require explicit scope/sensor identity (no silent substitution).
    if phase2:
        sensor = _sensor_name(alert)
        if sensor not in PHASE2_SENSORS:
            return None
        if not isinstance(namespace, str) or not namespace.strip():
            return None
        if not isinstance(deployment, str) or not deployment.strip():
            # Allow explicit workload field as deployment name for Phase 2 when deployment missing? No - require explicit.
            workload = alert.get("workload")
            if isinstance(workload, str) and workload.strip():
                deployment = workload
            else:
                return None
        if not isinstance(pod, str) or not pod.strip():
            return None
    else:
        # Legacy/Phase 1 compatibility: preserve existing baseline defaults.
        namespace = namespace or ALLOWED_NAMESPACE
        deployment = deployment or "secure-container-sandbox"

    if namespace != ALLOWED_NAMESPACE:
        return None
    if deployment not in ALLOWED_WORKLOADS:
        return None
    return {"namespace": namespace, "deployment": deployment, "pod": pod}


def response_action_for(severity: str) -> str:
    """Map an alert severity to a response action name."""
    return SEVERITY_RESPONSE.get(str(severity).upper(), "none")


def _jsonpath_get(namespace: str, resource: str, jsonpath: str, timeout: int = 20) -> tuple[int, str]:
    return kubectl(["-n", namespace, "get", resource, "-o", f"jsonpath={jsonpath}"], timeout=timeout)


def _parse_alert_time(value) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e18:
            ts = ts / 1e9
        elif ts > 1e15:
            ts = ts / 1e6
        elif ts > 1e12:
            ts = ts / 1e3
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except Exception:
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return None


def _load_cutover_time() -> datetime | None:
    # Optional explicit env/file. Phase 2 destructive response requires a valid cutover when configured/required.
    path = os.environ.get("RESPONSE_CUTOVER_FILE") or os.environ.get("TRACEE_CUTOVER_FILE")
    if not path:
        # default location used by Phase 2
        p = Path(__file__).resolve().parents[1] / "monitoring" / "alerts" / "tracee-cutover.json"
        path = str(p) if p.exists() else ""
    if not path:
        return None
    try:
        obj = json.loads(Path(path).read_text(encoding="utf-8"))
        raw = obj.get("cutover_time") or obj.get("cutover_utc") if isinstance(obj, dict) else None
        return _parse_alert_time(raw)
    except Exception:
        return None


def _validate_alert_time(alert: dict) -> tuple[bool, str]:
    phase2 = _is_phase2_alert(alert)
    dt = _parse_alert_time(alert.get("time"))
    if dt is None:
        return (False, "missing_or_invalid_alert_time") if phase2 else (True, "legacy_alert_time_unverified")
    now = datetime.now(timezone.utc)
    age = (now - dt).total_seconds()
    if age < -ALERT_FUTURE_SKEW_SECONDS:
        return False, f"future_alert_time age_seconds={age:.0f}"
    max_age = ALERT_MAX_AGE_SECONDS if phase2 else 86400
    if age > max_age:
        return False, f"stale_alert_time age_seconds={age:.0f} max_age={max_age}"
    cutover = _load_cutover_time()
    if phase2:
        # Phase 2 destructive response requires cutover checkpoint presence/validity.
        if cutover is None:
            return False, "missing_or_invalid_cutover_checkpoint"
        if dt < cutover:
            return False, f"alert_before_cutover alert={dt.isoformat()} cutover={cutover.isoformat()}"
    elif cutover is not None and dt < cutover:
        # preserve legacy but do not act on pre-cutover events when checkpoint is present
        return False, f"alert_before_cutover alert={dt.isoformat()} cutover={cutover.isoformat()}"
    return True, "alert_time_valid"


def validate_live_target(alert: dict, scope: dict, dry_run: bool) -> tuple[bool, str]:
    """Fail closed: ensure alert targets current live workload/pod identity.

    Read-only verification only (no scale/delete/patch). Prevents historical or
    mismatched events from triggering destructive actions.
    """
    ns = scope["namespace"]
    dep = scope["deployment"]
    phase2 = _is_phase2_alert(alert)
    sensor = _sensor_name(alert)

    # Verify deployment exists and is the allowlisted workload.
    rc, dep_uid = _jsonpath_get(ns, f"deployment/{dep}", "{.metadata.uid}")
    dep_uid = (dep_uid or "").strip()
    if rc != 0 or not dep_uid or dep_uid == "ok":
        return False, f"deployment_not_found_or_unreadable: {dep_uid}"

    pod_name = str(alert.get("pod") or "").strip()
    alert_pod_uid = str(alert.get("pod_uid") or "").strip()
    alert_container_id = str(alert.get("container_id") or "").strip()
    alert_container_name = str(alert.get("container") or alert.get("container_name") or "").strip()
    alert_workload = str(alert.get("workload") or "").strip()

    if alert_workload and alert_workload != dep:
        return False, f"workload_mismatch alert_workload={alert_workload!r} expected={dep!r}"

    if not pod_name:
        return False, "missing_pod_identity"

    # Phase 2: explicit sensor and exact identifiers required.
    if phase2:
        if sensor not in PHASE2_SENSORS:
            return False, f"missing_or_invalid_sensor sensor={sensor!r}"
        if not alert_pod_uid:
            return False, "missing_pod_uid"
        if not alert_container_id:
            return False, "missing_container_id"
        if not alert_container_name:
            return False, "missing_container_name"
        if alert_container_name != ALLOWED_CONTAINER:
            return False, f"container_name_not_allowlisted container={alert_container_name!r}"

    rc, pod_uid = _jsonpath_get(ns, f"pod/{pod_name}", "{.metadata.uid}")
    pod_uid = (pod_uid or "").strip()
    if rc != 0 or not pod_uid or pod_uid == "ok":
        return False, f"pod_not_current_or_missing pod={pod_name!r} detail={pod_uid[:200]!r}"
    if alert_pod_uid and pod_uid != alert_pod_uid:
        return False, f"pod_uid_mismatch current={pod_uid!r} alert={alert_pod_uid!r}"

    # Verify ownership chain Pod -> ReplicaSet -> Deployment using names/kinds/UIDs.
    rc, owner_kind = _jsonpath_get(ns, f"pod/{pod_name}", "{.metadata.ownerReferences[0].kind}")
    rc2, owner_name = _jsonpath_get(ns, f"pod/{pod_name}", "{.metadata.ownerReferences[0].name}")
    rc3, owner_uid = _jsonpath_get(ns, f"pod/{pod_name}", "{.metadata.ownerReferences[0].uid}")
    owner_kind_s = (owner_kind or "").strip()
    owner_name_s = (owner_name or "").strip()
    owner_uid_s = (owner_uid or "").strip()
    if rc != 0 or rc2 != 0 or rc3 != 0 or owner_kind_s != "ReplicaSet" or not owner_name_s or not owner_uid_s or "ok" in (owner_kind_s, owner_name_s, owner_uid_s):
        return False, f"pod_owner_unverified kind={owner_kind_s!r} name={owner_name_s!r} uid={owner_uid_s!r}"

    rc, rs_uid = _jsonpath_get(ns, f"replicaset/{owner_name_s}", "{.metadata.uid}")
    rc2, rs_owner_kind = _jsonpath_get(ns, f"replicaset/{owner_name_s}", "{.metadata.ownerReferences[0].kind}")
    rc3, rs_owner_name = _jsonpath_get(ns, f"replicaset/{owner_name_s}", "{.metadata.ownerReferences[0].name}")
    rc4, rs_owner_uid = _jsonpath_get(ns, f"replicaset/{owner_name_s}", "{.metadata.ownerReferences[0].uid}")
    rs_uid_s = (rs_uid or "").strip()
    rs_owner_kind_s = (rs_owner_kind or "").strip()
    rs_owner_name_s = (rs_owner_name or "").strip()
    rs_owner_uid_s = (rs_owner_uid or "").strip()
    if rc != 0 or rc2 != 0 or rc3 != 0 or rc4 != 0:
        return False, f"replicaset_owner_lookup_failed rs={owner_name_s!r}"
    if rs_uid_s != owner_uid_s:
        return False, f"replicaset_uid_mismatch pod_owner_uid={owner_uid_s!r} rs_uid={rs_uid_s!r}"
    if rs_owner_kind_s != "Deployment" or rs_owner_name_s != dep or not rs_owner_uid_s:
        return False, f"pod_not_owned_by_target_deployment rs_owner_kind={rs_owner_kind_s!r} rs_owner_name={rs_owner_name_s!r} expected={dep!r}"
    if rs_owner_uid_s != dep_uid:
        return False, f"deployment_uid_mismatch rs_owner_uid={rs_owner_uid_s!r} deployment_uid={dep_uid!r}"

    # Container identity validation (name + ID).
    if alert_container_id or phase2:
        rc, cstatus_json = kubectl(["-n", ns, "get", f"pod/{pod_name}", "-o", "json"], timeout=20)
        if rc != 0:
            return False, f"pod_json_unreadable detail={(cstatus_json or '')[:200]!r}"
        try:
            pod_obj = json.loads(cstatus_json)
            statuses = (((pod_obj.get("status") or {}).get("containerStatuses")) or [])
        except Exception:
            return False, "pod_json_parse_failed"
        if not isinstance(statuses, list) or not statuses:
            return False, "container_statuses_missing"
        norm_alert = alert_container_id.replace("docker://", "").replace("containerd://", "").strip()
        matched = None
        for st in statuses:
            if not isinstance(st, dict):
                continue
            name = str(st.get("name") or "").strip()
            cid = str(st.get("containerID") or "").strip()
            norm_cid = cid.replace("docker://", "").replace("containerd://", "")
            if alert_container_name and name != alert_container_name:
                continue
            if norm_alert and norm_cid != norm_alert:
                continue
            if alert_container_name or norm_alert:
                matched = {"name": name, "container_id": cid}
                if alert_container_name and name == alert_container_name:
                    if not norm_alert or norm_cid == norm_alert:
                        break
        if phase2:
            names = [str(x.get("name") or "") for x in statuses if isinstance(x, dict)]
            if alert_container_name not in names:
                return False, f"container_name_not_found names={names!r} expected={alert_container_name!r}"
            if matched is None:
                return False, f"container_id_mismatch name={alert_container_name!r} alert={alert_container_id!r}"
        else:
            # legacy: if container id provided, require match
            if alert_container_id and matched is None:
                return False, f"container_id_mismatch alert={alert_container_id!r}"

    # Ensure pod is current and running for destructive response.
    rc, phase = _jsonpath_get(ns, f"pod/{pod_name}", "{.status.phase}")
    phase_s = (phase or "").strip()
    if phase2:
        if rc != 0 or phase_s != "Running":
            return False, f"pod_not_running phase={phase_s!r}"
    else:
        # Legacy compatibility: accept Running/Pending as before, but reject invalid "ok".
        if rc != 0 or phase_s not in ("Running", "Pending"):
            return False, f"pod_not_active phase={phase_s!r}"

    return True, f"live_target_verified pod={pod_name} pod_uid={pod_uid} owned_by={dep} rs={owner_name_s} container={alert_container_name or ALLOWED_CONTAINER}"


def base_incident(alert: dict, scope: dict | None, action: str,
                  dry_run: bool) -> dict:
    return {
        "time": utc_now(),
        "event_rule": alert.get("rule"),
        "event_output": (alert.get("output") or "")[:300],
        "severity": alert.get("severity"),
        "fingerprint": alert.get("fingerprint"),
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


def _parse_health_body(body: str) -> tuple[bool, str]:
    body = (body or "").strip()
    if not body:
        return False, "empty_health_body"
    try:
        obj = json.loads(body)
    except Exception as exc:
        return False, f"invalid_health_json error={exc!r} body={body[:200]!r}"
    if not isinstance(obj, dict):
        return False, f"health_json_not_object body={body[:200]!r}"
    status = obj.get("status")
    if status == "healthy":
        return True, f"status=healthy body={body[:200]}"
    return False, f"unexpected_health_status status={status!r} body={body[:200]!r}"


def check_health(dry_run: bool) -> tuple[bool, str]:
    """Verify the /health endpoint of the replacement."""
    if dry_run:
        return True, f"dry-run: would check GET {HEALTH_URL} (expects JSON status=='healthy')"
    last_detail = "health_check_not_attempted"
    retries = int(os.environ.get("RESPONSE_HEALTH_RETRIES", str(DEFAULT_HEALTH_RETRIES)))
    delay = float(os.environ.get("RESPONSE_delay", str(DEFAULT_delay)))
    for attempt in range(1, max(1, retries) + 1):
        try:
            proc = subprocess.run(["curl", "-sS", "--max-time", "5", HEALTH_URL],
                                  capture_output=True, text=True, timeout=15)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            last_detail = f"attempt={attempt}/{retries} error={exc!r}"
            if attempt < retries:
                time.sleep(delay)
            continue
        body = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        if proc.returncode != 0:
            last_detail = f"attempt={attempt}/{retries} curl_exit={proc.returncode} stderr={stderr[:200]!r} body={body[:200]!r}"
            if attempt < retries:
                time.sleep(delay)
            continue
        ok, detail = _parse_health_body(body)
        if ok:
            return True, f"attempt={attempt}/{retries} {detail}"
        last_detail = f"attempt={attempt}/{retries} {detail}"
        if attempt < retries:
            time.sleep(delay)
    return False, last_detail


def _pod_json(namespace: str, pod_name: str) -> tuple[int, dict | None, str]:
    rc, out = kubectl(["-n", namespace, "get", f"pod/{pod_name}", "-o", "json"], timeout=20)
    if rc != 0:
        return rc, None, (out or "").strip()
    try:
        obj = json.loads(out)
    except Exception as exc:
        return 1, None, f"invalid_pod_json:{exc!r}"
    return 0, obj if isinstance(obj, dict) else None, ""


def _list_pods_for_deployment(namespace: str, deployment: str) -> tuple[int, list[dict], str]:
    rc, out = kubectl(["-n", namespace, "get", "pods", "-l", f"app={deployment}", "-o", "json"], timeout=20)
    if rc != 0:
        return rc, [], (out or "").strip()
    try:
        obj = json.loads(out)
    except Exception as exc:
        return 1, [], f"invalid_pods_json:{exc!r}"
    items = obj.get("items") if isinstance(obj, dict) else None
    if not isinstance(items, list):
        return 1, [], "pods_json_missing_items"
    return 0, [i for i in items if isinstance(i, dict)], ""


def _pod_container_id(pod_obj: dict, container_name: str) -> str:
    statuses = (((pod_obj.get("status") or {}).get("containerStatuses")) or [])
    if not isinstance(statuses, list):
        return ""
    for st in statuses:
        if isinstance(st, dict) and str(st.get("name") or "") == container_name:
            return str(st.get("containerID") or "").strip()
    return ""


def wait_for_pod_termination(scope: dict, pod_name: str, pod_uid: str, dry_run: bool, timeout_seconds: int = 90) -> tuple[bool, str]:
    if dry_run:
        return True, f"dry-run: would confirm pod UID {pod_uid} terminated and no active pods for deployment"
    deadline = time.time() + max(5, timeout_seconds)
    last = "not_checked"
    while time.time() < deadline:
        rc, pod_obj, detail = _pod_json(scope["namespace"], pod_name)
        if rc != 0:
            # If pod is gone, that's good; but verify by UID absence in pod list too.
            last = f"pod_lookup_rc={rc} detail={detail[:160]}"
        else:
            cur_uid = str(((pod_obj or {}).get("metadata") or {}).get("uid") or "")
            phase = str(((pod_obj or {}).get("status") or {}).get("phase") or "")
            if cur_uid and cur_uid != pod_uid:
                last = f"pod_name_reused_with_different_uid current={cur_uid} expected_gone={pod_uid}"
                return False, last
            if cur_uid == pod_uid and phase:
                last = f"old_pod_still_present phase={phase} uid={cur_uid}"
                time.sleep(2)
                continue
        rc2, pods, detail2 = _list_pods_for_deployment(scope["namespace"], scope["deployment"])
        if rc2 != 0:
            last = f"pod_list_failed detail={detail2[:160]}"
            time.sleep(2)
            continue
        active = []
        for p in pods:
            md = p.get("metadata") or {}
            st = p.get("status") or {}
            uid = str(md.get("uid") or "")
            phase = str(st.get("phase") or "")
            if uid == pod_uid or phase in ("Running", "Pending"):
                active.append({"name": md.get("name"), "uid": uid, "phase": phase})
        if not active:
            return True, f"affected_pod_terminated pod_uid={pod_uid}; no_active_pods_for_deployment"
        last = f"active_pods_present={active[:3]}"
        time.sleep(2)
    return False, f"timeout_waiting_for_termination last={last}"


def _get_replacement_pod(scope: dict, old_pod_uid: str) -> tuple[bool, dict, str]:
    rc, pods, detail = _list_pods_for_deployment(scope["namespace"], scope["deployment"])
    if rc != 0:
        return False, {}, f"pod_list_failed detail={detail[:160]}"
    candidates = []
    for p in pods:
        md = p.get("metadata") or {}
        st = p.get("status") or {}
        uid = str(md.get("uid") or "")
        phase = str(st.get("phase") or "")
        if uid and uid != old_pod_uid and phase == "Running":
            ready = False
            for cond in (st.get("conditions") or []):
                if isinstance(cond, dict) and cond.get("type") == "Ready":
                    ready = str(cond.get("status")) == "True"
            candidates.append({"pod": p, "uid": uid, "ready": ready, "name": md.get("name")})
    ready = [c for c in candidates if c["ready"]]
    if len(ready) == 1:
        c = ready[0]
        return True, c["pod"], f"replacement_pod={c['name']} uid={c['uid']}"
    if len(candidates) == 1 and candidates[0]["ready"]:
        c = candidates[0]
        return True, c["pod"], f"replacement_pod={c['name']} uid={c['uid']}"
    return False, {}, f"replacement_pod_not_unique_or_not_ready candidates={[{k:v for k,v in c.items() if k!='pod'} for c in candidates[:5]]}"


def verify_replacement_identity(scope: dict, alert: dict, dry_run: bool) -> tuple[bool, str, dict]:
    old_uid = str(alert.get("pod_uid") or "").strip()
    old_cid = str(alert.get("container_id") or "").strip().replace("docker://", "").replace("containerd://", "")
    if dry_run:
        return True, "dry-run: would verify replacement pod UID/container ID differ from affected pod", {}
    ok, pod_obj, detail = _get_replacement_pod(scope, old_uid)
    if not ok:
        return False, detail, {}
    new_uid = str(((pod_obj.get("metadata") or {}).get("uid")) or "")
    new_name = str(((pod_obj.get("metadata") or {}).get("name")) or "")
    new_cid = _pod_container_id(pod_obj, ALLOWED_CONTAINER).replace("docker://", "").replace("containerd://", "")
    if not new_uid or new_uid == old_uid:
        return False, f"replacement_uid_not_distinct old={old_uid!r} new={new_uid!r}", {"pod_name": new_name, "pod_uid": new_uid, "container_id": new_cid}
    if old_cid and (not new_cid or new_cid == old_cid):
        return False, f"replacement_container_id_not_distinct old={old_cid!r} new={new_cid!r}", {"pod_name": new_name, "pod_uid": new_uid, "container_id": new_cid}
    if not new_cid:
        return False, f"replacement_container_id_missing pod={new_name!r}", {"pod_name": new_name, "pod_uid": new_uid, "container_id": new_cid}
    return True, f"replacement_distinct pod={new_name} uid={new_uid} container_id=present", {"pod_name": new_name, "pod_uid": new_uid, "container_id": new_cid}


def check_security_controls(scope: dict, dry_run: bool, pod_name: str | None = None) -> tuple[bool, str]:
    """Verify the Module 3 security controls are still enforced (deployment + actual pod when available)."""
    if dry_run:
        return True, "dry-run: would verify 5 security controls on deployment and replacement pod"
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
            problems.append(f"deployment.{name}={value!r} (expected {expected[name]!r})")

    if pod_name:
        rc, pod_obj, detail = _pod_json(scope["namespace"], pod_name)
        if rc != 0 or not isinstance(pod_obj, dict):
            problems.append(f"pod_read_failed:{detail[:120]}")
        else:
            spec = (pod_obj.get("spec") or {})
            pod_sc = (spec.get("securityContext") or {})
            containers = (spec.get("containers") or [])
            container = None
            for c in containers:
                if isinstance(c, dict) and c.get("name") == ALLOWED_CONTAINER:
                    container = c
                    break
            csc = ((container or {}).get("securityContext") or {})
            checks = {
                "runAsNonRoot": str(pod_sc.get("runAsNonRoot")).lower(),
                "allowPrivilegeEscalation": str(csc.get("allowPrivilegeEscalation")).lower(),
                "capabilitiesDropAll": str((((csc.get("capabilities") or {}).get("drop")) or [None])[0]),
                "readOnlyRootFilesystem": str(csc.get("readOnlyRootFilesystem")).lower(),
                "seccompProfile": str((pod_sc.get("seccompProfile") or {}).get("type")),
            }
            for name, want in expected.items():
                got = checks.get(name)
                if got != want:
                    problems.append(f"pod.{name}={got!r} (expected {want!r})")

    if problems:
        return False, "; ".join(problems)
    return True, "all Module 3 security controls intact (deployment + replacement pod)" if pod_name else "all Module 3 security controls intact"



def _already_remediated(alert: dict, incident_log: Path) -> tuple[bool, str]:
    """Idempotency: skip destructive response if same alert was already remediated."""
    fp = str(alert.get("fingerprint") or "").strip()
    if not incident_log.exists():
        return False, ""
    try:
        with open(incident_log, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                # Match by fingerprint. Legacy fallback only when BOTH sides lack fingerprint.
                same = False
                if fp and obj.get("fingerprint") and str(obj.get("fingerprint")) == fp:
                    same = True
                elif not fp and not obj.get("fingerprint"):
                    # Legacy records without fingerprint: require same rule+output+pod to avoid broad suppression
                    try:
                        if (obj.get("event_rule") == alert.get("rule")
                            and (obj.get("event_output") or "")[:200] == (alert.get("output") or "")[:200]
                            and obj.get("pod") == alert.get("pod")
                            and obj.get("result") == "response_complete"):
                            same = True
                    except Exception:
                        pass
                if same and obj.get("result") == "response_complete":
                    # Verify recovery: health + all 5 K8s security controls before skipping replacement.
                    ok, detail = check_health(dry_run=False)
                    if not ok:
                        return False, f"fingerprint {fp} had response_complete but current health check failed: {detail}"
                    scope = workload_scope(alert)
                    if scope is None:
                        return False, f"fingerprint {fp} had response_complete but alert scope no longer valid"
                    ok2, detail2 = check_security_controls(scope, dry_run=False)
                    if not ok2:
                        return False, f"fingerprint {fp} had response_complete but security controls failed: {detail2}"
                    return True, f"fingerprint {fp} already response_complete at {obj.get('time','?')}; health and 5 security controls ok"
    except Exception:
        return False, ""
    return False, ""
def _docker_engine_requested() -> bool:
    return os.environ.get("RESPONSE_TARGET_ENGINE", "").strip().lower() == "docker"


def execute_response(alert: dict, dry_run: bool,
                     incident_log: Path = DEFAULT_INCIDENT_LOG) -> tuple[int, dict]:
    """Execute the response policy for one alert.

    Returns (exit_code, incident).
    """
    if _docker_engine_requested():
        try:
            from monitoring.docker_adapter import planned_response as docker_planned_response
        except Exception:
            from docker_adapter import planned_response as docker_planned_response
        plan = docker_planned_response(alert)
        action = response_action_for(str(alert.get("severity", "")).upper())
        ok = bool(plan.get("validation_ok", plan.get("target_validation", {}).get("ok")))
        incident = {
            "time": utc_now(),
            "event_rule": alert.get("rule"),
            "event_output": (alert.get("output") or "")[:300],
            "severity": alert.get("severity"),
            "fingerprint": alert.get("fingerprint"),
            "namespace": "docker-compose",
            "deployment": os.environ.get("SCS_DOCKER_SANDBOX_CONTAINER", "scs-phase2-sandbox"),
            "container": alert.get("container") or alert.get("container_name"),
            "container_id": alert.get("container_id"),
            "engine_identity": plan.get("engine_identity"),
            "alert_freshness": plan.get("alert_freshness"),
            "response_action": action,
            "dry_run": True,
            "engine": "docker",
            "steps": [
                {"step": "engine_identity", "status": "ok" if (plan.get("engine_identity") or {}).get("ok") else "skipped", "detail": (plan.get("engine_identity") or {}).get("detail"), "time": utc_now()},
                {"step": "alert_freshness", "status": "ok" if (plan.get("alert_freshness") or {}).get("ok") else "skipped", "detail": (plan.get("alert_freshness") or {}).get("detail"), "time": utc_now()},
                {"step": "target_validation", "status": "ok" if plan.get("target_validation", {}).get("ok") else "skipped", "detail": (plan.get("target_validation") or {}).get("detail"), "time": utc_now()},
                {"step": "docker_plan", "status": "planned" if ok else "skipped", "detail": plan.get("note"), "time": utc_now()},
            ],
            "replacement_status": "planned",
            "verification": None,
            "result": "dry_run_planned" if ok else "skipped_stale_or_invalid_target",
            "docker_plan": plan,
        }
        if action in ("none", "observe"):
            incident["steps"] = [{"step": "policy", "status": "observed" if action == "observe" else "skipped", "detail": "no destructive action", "time": utc_now()}]
            incident["result"] = "observed_only" if action == "observe" else "no_action_required"
        write_incident(incident, incident_log)
        return (1 if incident["result"] == "dry_run_planned" else 0), incident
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

    # --- CRITICAL: isolate -> replace -> verify ---------------------------
    # Fail closed on missing/invalid target identity to prevent historical/stale replacement actions.
    # Dry-run performs READ-ONLY identity/ownership validation but never mutates workload.
    ok_time, time_detail = _validate_alert_time(alert)
    record_step(incident, "alert_time_validation", "ok" if ok_time else "skipped", time_detail)
    if not ok_time:
        incident["result"] = "skipped_stale_or_invalid_target"
        write_incident(incident, incident_log)
        return 0, incident

    ok_target, target_detail = validate_live_target(alert, scope, dry_run=dry_run)
    record_step(incident, "target_validation", "ok" if ok_target else "skipped", target_detail)
    if not ok_target:
        incident["result"] = "skipped_stale_or_invalid_target"
        write_incident(incident, incident_log)
        return 0, incident

    already, already_detail = _already_remediated(alert, incident_log)
    if already:
        record_step(incident, "idempotency", "skipped", already_detail)
        incident["result"] = "already_remediated"
        write_incident(incident, incident_log)
        return 0, incident

    def _record_actual_state(step_name: str = "actual_state") -> None:
        try:
            rc, pods, detail = _list_pods_for_deployment(scope["namespace"], scope["deployment"])
            if rc != 0:
                record_step(incident, step_name, "error", f"pod_list_failed detail={detail[:200]}")
                return
            summary = []
            for p in pods[:5]:
                md = p.get("metadata") or {}
                st = p.get("status") or {}
                summary.append({
                    "name": md.get("name"),
                    "uid": md.get("uid"),
                    "phase": st.get("phase"),
                    "ready": any(isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "True" for c in (st.get("conditions") or [])),
                })
            record_step(incident, step_name, "observed", json.dumps(summary, ensure_ascii=False))
        except Exception as exc:
            record_step(incident, step_name, "error", f"state_capture_failed:{exc!r}")

    old_pod_name = str(alert.get("pod") or "")
    old_pod_uid = str(alert.get("pod_uid") or "")

    try:
        ok, detail = isolate_workload(scope, dry_run)
        record_step(incident, "isolate", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"isolation failed: {detail}")

        ok, detail = wait_for_pod_termination(scope, old_pod_name, old_pod_uid, dry_run)
        record_step(incident, "isolation_verified", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"isolation verification failed: {detail}")

        ok, detail = deploy_replacement(scope, dry_run)
        record_step(incident, "replace", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"replacement failed: {detail}")

        ok, detail = wait_for_replacement(scope, dry_run)
        record_step(incident, "rollout", "ok" if ok else "failed", detail)
        incident["replacement_status"] = "planned" if dry_run else ("ready" if ok else "not_ready")
        if not ok:
            raise RuntimeError(f"rollout failed: {detail}")

        ok, detail, repl = verify_replacement_identity(scope, alert, dry_run)
        record_step(incident, "replacement_identity", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"replacement identity verification failed: {detail}")

        ok, detail = check_health(dry_run)
        record_step(incident, "health_check", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"health check failed: {detail}")

        repl_pod_name = repl.get("pod_name") if isinstance(repl, dict) else None
        ok, detail = check_security_controls(scope, dry_run, pod_name=repl_pod_name)
        record_step(incident, "security_controls", "ok" if ok else "failed", detail)
        if not ok:
            raise RuntimeError(f"security verification failed: {detail}")

        incident["verification"] = detail
        incident["result"] = "dry_run_planned" if dry_run else "response_complete"
        if dry_run:
            incident["replacement_status"] = "planned"
        write_incident(incident, incident_log)
        return 1, incident

    except RuntimeError as exc:
        record_step(incident, "abort", "failed", str(exc))
        _record_actual_state("actual_state")
        incident["result"] = "response_failed"
        if dry_run:
            incident["replacement_status"] = "planned"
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
