"""Phase 2 SOC API with server-side authentication and RBAC.

Every endpoint requires the shared Phase 2 session created by
`phase2.auth_api`. Role and permission checks are enforced here; the frontend
is never trusted. Actions that can change data are admin-only unless they are
the user's own concern submission or profile update.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import re
import tempfile
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import Blueprint, current_app, g, jsonify, request, session

from .auth import AuthStore
from .auth_api import _store, require_admin, require_auth
from . import enhancements

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PHASE2_STATE = Path(os.getenv("SCS_PHASE2_STATE_DIR", "") or
                    str(PROJECT_ROOT / "monitoring" / "phase2"))
if not PHASE2_STATE.is_absolute():
    PHASE2_STATE = PROJECT_ROOT / PHASE2_STATE
CONCERN_LOG = PHASE2_STATE / "user-concerns.jsonl"
RECOVERY_DIR = PHASE2_STATE / "recovered"
REPORT_DIR = PHASE2_STATE / "reports"
RECOVERY_LOG = PHASE2_STATE / "recovery-history.jsonl"

phase2_bp = Blueprint("phase2_bp", __name__, url_prefix="/api/phase2")
_STARTED_AT = time.time()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(data: Any = None, message: str | None = None,
          status: int = 200, error: str | None = None):
    payload: dict[str, Any] = {
        "ok": error is None,
        "error": error,
        "data": {} if data is None else data,
        "csrf_token": session.get("csrf"),
        "generated_at": _utc_now(),
    }
    if message:
        payload["message"] = message
    return jsonify(payload), status


def _fail(error: str, message: str, status: int = 400):
    return _json(error=error, message=message, status=status)


def _body() -> dict[str, Any]:
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


def _scoped_records(sess: dict[str, Any], records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Restrict non-admin users to their explicitly assigned workloads."""
    user = sess["user"]
    if user["role"] == "admin":
        return records
    allowed = set(str(item) for item in (user.get("allowed_workloads") or []))
    if not allowed:
        return []
    scoped = []
    for record in records:
        values = {str(record.get(key, "")) for key in
                  ("workload", "deployment", "container", "namespace", "resource")}
        if values & allowed:
            scoped.append(record)
    return scoped


def _audit(sess: dict[str, Any], event: str, outcome: str = "success",
           detail: dict[str, Any] | None = None) -> None:
    store: AuthStore = current_app.config["PHASE2_AUTH_STORE"]
    store.audit(event, outcome, user_id=sess["user"]["id"],
                username=sess["user"]["username"],
                ip=request.remote_addr or "unknown",
                user_agent=(request.headers.get("User-Agent") or "")[:500],
                detail=detail or {"path": request.path})


def needs(permission: str) -> Callable:
    """Server-side permission check on top of session authentication."""

    def decorate(view: Callable) -> Callable:
        @wraps(view)
        def wrapper(sess: dict[str, Any], *args: Any, **kwargs: Any):
            user = sess["user"]
            if not AuthStore.has_permission(user, permission):
                _audit(sess, "permission_denied", "failure",
                       {"permission": permission, "path": request.path})
                return _fail("forbidden", "Permission denied: " + permission,
                             403)
            return view(sess, *args, **kwargs)
        return wrapper
    return decorate


def _read_jsonl(path: Path, limit: int = 200) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.exists():
        return records
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
                if len(records) >= limit:
                    break
    except OSError:
        pass
    return records


def _safe_call(func: Callable, *args: Any, **kwargs: Any):
    try:
        return func(*args, **kwargs), None
    except Exception as exc:  # noqa: BLE001 - never leak tracebacks
        return None, _fail("internal_error",
                           "Operation failed: " + type(exc).__name__, 500)


# ---------------------------------------------------------------------------
# Read-only dashboards
# ---------------------------------------------------------------------------



def _vuln_scan_time(summary: dict[str, Any]) -> float:
    # Prefer scan timestamp; fall back to source file mtime when available.
    raw = summary.get("scanned_at")
    if isinstance(raw, str) and raw.strip():
        try:
            ts = raw.strip()
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            # Python fromisoformat accepts up to 6 fractional digits; Trivy may emit nanoseconds.
            if "." in ts:
                head, tail = ts.split(".", 1)
                # keep fractional digits then timezone suffix
                tz = ""
                for i, ch in enumerate(tail):
                    if ch in "+-":
                        tz = tail[i:]
                        tail = tail[:i]
                        break
                if tz == "" and "+" in tail:
                    # already handled
                    pass
                digits = "".join(ch for ch in tail if ch.isdigit())[:6].ljust(6, "0")
                ts = f"{head}.{digits}{tz}"
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except Exception:
            pass
    mt = summary.get("_source_mtime")
    return float(mt) if isinstance(mt, (int, float)) else 0.0

def _collect_image_identity_digests(image_ref: str | None, image_id: str | None) -> set[str]:
    """Collect equivalent immutable digests for a local image (read-only).
    Handles OCI index wrapping (kind/containerd import can wrap an index, producing a
    different outer digest while inner manifest/config/layers are identical)."""
    digests: set[str] = set()
    for v in (image_id, image_ref):
        if isinstance(v, str) and "sha256:" in v:
            digests.add("sha256:" + v.split("sha256:", 1)[1].strip().lower())
    refs = [r for r in [image_ref, image_id] if isinstance(r, str) and r.strip()]
    # Try local docker image inspect first.
    for ref in refs:
        try:
            cp = subprocess.run(["docker", "image", "inspect", ref, "--format", "{{json .}}"],
                                capture_output=True, text=True, timeout=10)
            if cp.returncode == 0 and cp.stdout.strip():
                obj = json.loads(cp.stdout.strip())
                for k in ("Id", "ID"):
                    v = obj.get(k)
                    if isinstance(v, str) and "sha256:" in v:
                        digests.add("sha256:" + v.split("sha256:", 1)[1].strip().lower())
                for rd in (obj.get("RepoDigests") or []):
                    if isinstance(rd, str) and "sha256:" in rd:
                        digests.add("sha256:" + rd.split("sha256:", 1)[1].strip().lower())
        except Exception:
            pass
        # Try kind/containerd ctr inspect (for images only present inside kind node).
        try:
            cp = subprocess.run(
                ["docker", "exec", "scs-phase2-control-plane", "ctr", "-n", "k8s.io", "images", "inspect", ref],
                capture_output=True, text=True, timeout=10)
            if cp.returncode == 0 and cp.stdout:
                import re as _re
                # Collect only index/manifest identity digests, not config/layer digests.
                # For manifest digests, reject foreign-platform manifests in multi-platform indexes.
                lines = cp.stdout.lower().splitlines()
                for i, line in enumerate(lines):
                    if "index" in line:
                        for m in _re.findall(r"sha256:[0-9a-f]{64}", line):
                            digests.add(m)
                    elif "manifest" in line:
                        # Look ahead for platform annotation (ctr inspect tree shows Platform nearby).
                        window = " ".join(lines[i:i+4])
                        if "platform:" in window:
                            # Only accept the deployed platform manifest.
                            if "linux/amd64" in window and "unknown/unknown" not in window:
                                for m in _re.findall(r"sha256:[0-9a-f]{64}", line):
                                    digests.add(m)
                            # else foreign/attestation platform manifest: skip
                        else:
                            # Single-platform manifest (no platform annotation) - accept.
                            for m in _re.findall(r"sha256:[0-9a-f]{64}", line):
                                digests.add(m)
        except Exception:
            pass
    # Also resolve by docker exec ctr images ls for matching image IDs
    for ref in refs:
        if "sha256:" not in ref:
            continue
        digest = "sha256:" + ref.split("sha256:", 1)[1].strip().lower()
        try:
            cp = subprocess.run(
                ["docker", "exec", "scs-phase2-control-plane", "ctr", "-n", "k8s.io", "images", "ls"],
                capture_output=True, text=True, timeout=10)
            if cp.returncode == 0 and digest in cp.stdout.lower():
                # find the ref name on the same line
                for line in cp.stdout.splitlines():
                    if digest in line.lower():
                        name = line.split()[0].strip()
                        if name:
                            try:
                                cp2 = subprocess.run(
                                    ["docker", "exec", "scs-phase2-control-plane", "ctr", "-n", "k8s.io", "images", "inspect", name],
                                    capture_output=True, text=True, timeout=10)
                                if cp2.returncode == 0:
                                    import re as _re
                                    lines2 = cp2.stdout.lower().splitlines()
                                    for i, line in enumerate(lines2):
                                        if "index" in line:
                                            for m in _re.findall(r"sha256:[0-9a-f]{64}", line):
                                                digests.add(m)
                                        elif "manifest" in line:
                                            window = " ".join(lines2[i:i+4])
                                            if "platform:" in window:
                                                if "linux/amd64" in window and "unknown/unknown" not in window:
                                                    for m in _re.findall(r"sha256:[0-9a-f]{64}", line):
                                                        digests.add(m)
                                            else:
                                                for m in _re.findall(r"sha256:[0-9a-f]{64}", line):
                                                    digests.add(m)
                            except Exception:
                                pass
        except Exception:
            pass
    return digests


def _image_identity_matches(report_image_id: str | None, deployed_image: str | None, deployed_image_id: str | None) -> tuple[bool, str]:
    """Return (match, reason). Accepts exact match or verified same-content nested digest match."""
    rid = ("sha256:" + report_image_id.split("sha256:", 1)[1].strip().lower()) if isinstance(report_image_id, str) and "sha256:" in report_image_id else None
    did = ("sha256:" + deployed_image_id.split("sha256:", 1)[1].strip().lower()) if isinstance(deployed_image_id, str) and "sha256:" in deployed_image_id else None
    if rid and did and rid == did:
        return True, "exact_image_id_match"
    if rid and did:
        # Check if report digest is an equivalent nested digest of the deployed image.
        deployed_digests = _collect_image_identity_digests(deployed_image, deployed_image_id)
        if rid in deployed_digests:
            return True, "nested_manifest_digest_match"
        # Also check reverse: deployed digest nested in report's image (less common)
        report_digests = _collect_image_identity_digests(None, report_image_id)
        if did in report_digests:
            return True, "nested_manifest_digest_match"
        if deployed_digests and report_digests and (deployed_digests & report_digests):
            return True, "shared_content_digest_match"
        return False, "scan_image_id_mismatch"
    return False, "missing_verified_image_identity"


def _vuln_report_summary(path: Path, source: str) -> dict[str, Any]:
    # Safely parse native Trivy JSON report. Reject symlinks/invalid/malformed reports.
    try:
        if path.is_symlink() or (not path.is_file()):
            return {"available": False, "status": "unavailable", "reason": "report_not_regular_file", "source": source}
        report = json.loads(path.read_text(encoding="utf-8", errors="strict"))
    except Exception:
        return {"available": False, "status": "unavailable", "reason": "report_unreadable", "source": source}
    if not isinstance(report, dict):
        return {"available": False, "status": "unavailable", "reason": "report_malformed", "source": source}
    results = report.get("Results")
    if results is None:
        results = []
    if not isinstance(results, list):
        return {"available": False, "status": "unavailable", "reason": "report_malformed_results", "source": source}
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    total = 0
    for result in results:
        if not isinstance(result, dict):
            continue
        vulns = result.get("Vulnerabilities") or []
        if vulns is None:
            vulns = []
        if not isinstance(vulns, list):
            return {"available": False, "status": "unavailable", "reason": "report_malformed_vulnerabilities", "source": source}
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            sev = str(vuln.get("Severity") or "UNKNOWN").upper()
            if sev not in counts:
                sev = "UNKNOWN"
            counts[sev] += 1
            total += 1
    meta = report.get("Metadata") or {}
    if not isinstance(meta, dict):
        meta = {}
    artifact = report.get("ArtifactName")
    image_id = meta.get("ImageID") or report.get("ArtifactID")
    if artifact is not None and not isinstance(artifact, str):
        artifact = str(artifact)
    if image_id is not None and not isinstance(image_id, str):
        image_id = str(image_id)
    return {
        "available": True,
        "status": "ok",
        "source": source,
        "artifact": artifact,
        "artifact_type": report.get("ArtifactType"),
        "image_id": image_id,
        "repo_tags": meta.get("RepoTags") if isinstance(meta.get("RepoTags"), list) else [],
        "repo_digests": meta.get("RepoDigests") if isinstance(meta.get("RepoDigests"), list) else [],
        "scanned_at": report.get("CreatedAt"),
        "total": total,
        "counts": counts,
        "max_severity": next((s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") if counts.get(s)), "NONE"),
        "findings_state": "zero_findings" if total == 0 else "findings_present",
    }


def _classify_vuln_evidence(selected: dict[str, Any], deployed_image: str | None, deployed_image_id: str | None) -> dict[str, Any]:
    scan = dict(selected or {})
    report_image_id = str((selected or {}).get("image_id") or "").strip() or None
    identity = {
        "deployed_image": deployed_image,
        "deployed_image_id": deployed_image_id,
        "report_artifact": scan.get("artifact"),
        "report_image_id": report_image_id,
    }
    if not scan.get("available"):
        return {**scan, **identity, "current_for_deployed_image": False, "available_for_current_image": False, "evidence_status": "unavailable", "reason": scan.get("reason") or "vulnerability_report_unavailable"}
    if deployed_image_id and report_image_id:
        matched, match_reason = _image_identity_matches(report_image_id, deployed_image, deployed_image_id)
        if matched:
            return {**scan, **identity, "identity_match": match_reason, "current_for_deployed_image": True, "available_for_current_image": True, "evidence_status": "current", "reason": None}
        return {**scan, **identity, "identity_match": match_reason, "current_for_deployed_image": False, "available_for_current_image": False, "status": "historical_mismatch", "evidence_status": "historical_mismatch", "reason": "scan_image_id_mismatch"}
    if deployed_image and not deployed_image_id:
        report_artifact = str(scan.get("artifact") or "").strip()
        if report_artifact and report_artifact == deployed_image:
            return {**scan, **identity, "identity_match": "artifact_tag_match_unverified_digest", "current_for_deployed_image": False, "available_for_current_image": False, "evidence_status": "unverified_identity", "reason": "missing_verified_image_identity"}
    return {**scan, **identity, "current_for_deployed_image": False, "available_for_current_image": False, "status": "unverified_identity", "evidence_status": "unverified_identity", "reason": "missing_verified_image_identity"}


def _vuln_summary() -> dict[str, Any]:
    # Dynamic discovery in designated persistent security reports directory only.
    reports_dir = PROJECT_ROOT / "security" / "reports"
    related: list[dict[str, Any]] = []
    valid: list[dict[str, Any]] = []
    seen: set[str] = set()
    if reports_dir.exists() and reports_dir.is_dir() and not reports_dir.is_symlink():
        try:
            reports_dir_resolved = reports_dir.resolve()
        except Exception:
            reports_dir_resolved = reports_dir
        for path in sorted(reports_dir.glob("vulnerability-report*.json")):
            try:
                resolved = path.resolve()
                resolved_str = str(resolved)
            except Exception:
                resolved = path
                resolved_str = str(path)
            rel = str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
            label = path.stem
            # Enforce designated-directory boundary (defense in depth).
            try:
                if hasattr(os.path, "commonpath") and os.path.commonpath([str(reports_dir_resolved), str(resolved)]) != str(reports_dir_resolved):
                    related.append({"label": label, "source": rel, "available": False, "reason": "report_outside_designated_dir"})
                    continue
            except Exception:
                related.append({"label": label, "source": rel, "available": False, "reason": "report_path_invalid"})
                continue
            if resolved_str in seen:
                continue
            seen.add(resolved_str)
            rel = str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
            label = path.stem
            if path.is_symlink() or (not path.is_file()):
                related.append({"label": label, "source": rel, "available": False, "reason": "report_not_regular_file"})
                continue
            summary = _vuln_report_summary(path, rel)
            summary["label"] = label
            try:
                summary["_source_mtime"] = path.stat().st_mtime
            except Exception:
                summary["_source_mtime"] = 0.0
            related.append({
                "label": label,
                "source": rel,
                "available": summary.get("available"),
                "artifact": summary.get("artifact"),
                "image_id": summary.get("image_id"),
                "scanned_at": summary.get("scanned_at"),
                "total": summary.get("total"),
                "counts": summary.get("counts"),
                "reason": summary.get("reason"),
            })
            if summary.get("available"):
                valid.append(summary)
    # newest-first for stable selection
    valid.sort(key=_vuln_scan_time, reverse=True)
    related.sort(key=lambda r: (1 if r.get("available") else 0, str(r.get("scanned_at") or ""), str(r.get("source") or "")), reverse=True)

    if not valid:
        return {"available": False, "status": "unavailable", "reason": "report_not_found", "source": "security/reports/vulnerability-report*.json", "related_reports": related}
    selected = valid[0]
    selected = {k: v for k, v in selected.items() if not k.startswith("_")}
    selected["related_reports"] = [{k: v for k, v in r.items() if not k.startswith("_")} for r in related]
    selected["report_selection"] = "newest_valid_dynamic"
    selected["discovery_mode"] = "dynamic_vulnerability_report_glob"
    return selected


def _falco_alert_summary() -> dict[str, Any]:
    path = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
    if not path.exists():
        return {
            "available": False, "status": "unavailable", "live": False, "live_status": "unavailable",
            "evidence_present": False, "reason": "alert_log_not_found",
            "source": "monitoring/alerts/alert-log.jsonl",
        }
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    total = 0
    last_ts = None
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                total += 1
                sev = str(obj.get("severity") or obj.get("priority") or "INFO").upper()
                if sev == "INFORMATIONAL":
                    sev = "INFO"
                if sev in counts:
                    counts[sev] += 1
                ts = obj.get("time") or obj.get("timestamp") or obj.get("detection_time")
                if ts is not None:
                    last_ts = ts
    except Exception:
        return {
            "available": False, "status": "unavailable", "live": False, "live_status": "unknown",
            "evidence_present": False, "reason": "alert_log_unreadable",
            "source": "monitoring/alerts/alert-log.jsonl",
        }
    # Falco live sensor status is not inferred from historical alert logs.
    # Without a verified live sensor snapshot/process check, report as not observed.
    live = False
    live_status = "not_observed"
    return {
        "available": total > 0,
        "evidence_present": total > 0,
        "live": live,
        "live_status": live_status,
        "status": "historical_evidence_only" if total > 0 else "no_findings",
        "source": "monitoring/alerts/alert-log.jsonl",
        "total": total,
        "counts": counts,
        "last_alert_at": last_ts,
        "findings_state": "zero_findings" if total == 0 else "findings_present",
    }



def _tetragon_sensor_summary() -> dict[str, Any]:
    """Phase 2 sensor health summary (Tetragon). Additive; does not replace Falco records."""
    state_path = PROJECT_ROOT / "monitoring" / "alerts" / "tetragon-monitor-state.json"
    cutover_path = PROJECT_ROOT / "monitoring" / "alerts" / "tetragon-cutover.json"
    log_path = PROJECT_ROOT / "logs" / "tetragon-monitor.log"
    summary: dict[str, Any] = {
        "available": False,
        "status": "unavailable",
        "sensor": "tetragon",
        "source": "tetragon-monitor-state/log",
        "state_file": str(state_path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
    }
    if state_path.exists():
        try:
            st = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(st, dict):
                summary["available"] = True
                summary["status"] = "configured"
                summary["last_byte_offset"] = st.get("byte_offset")
                summary["last_inode"] = st.get("last_inode")
                summary["last_size"] = st.get("last_size")
        except Exception:
            summary["reason"] = "state_unreadable"
    if cutover_path.exists():
        try:
            ct = json.loads(cutover_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(ct, dict):
                summary["cutover_time"] = ct.get("cutover_time") or ct.get("cutover_utc")
        except Exception:
            pass
    if log_path.exists():
        try:
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]
            for line in reversed(lines):
                if "OUTCOME=" in line:
                    summary["last_outcome_line"] = line.strip()[-300:]
                    break
            summary["log_present"] = True
        except Exception:
            summary["log_present"] = True
    else:
        summary["log_present"] = False
    alert_path = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
    tet_total = 0
    last_ts = None
    if alert_path.exists():
        try:
            with alert_path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line.startswith('{'):
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    if isinstance(obj, dict) and obj.get("sensor") == "tetragon":
                        tet_total += 1
                        last_ts = obj.get("time") or obj.get("detection_time") or last_ts
        except Exception:
            pass
    summary["tetragon_alert_total"] = tet_total
    summary["last_tetragon_alert_at"] = last_ts
    if summary.get("available"):
        summary["status"] = "ok"
    elif summary.get("log_present"):
        summary["status"] = "log_only"
        summary["available"] = True
    return summary
def _k8s_sandbox_summary() -> dict[str, Any]:
    import concurrent.futures
    try:
        from app.api import get_sandbox_status
    except Exception as exc:
        return {"available": False, "status": "unavailable", "reason": "sandbox_status_import_failed",
                "error": str(exc)}
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        fut = ex.submit(get_sandbox_status, 8)
        status = fut.result(timeout=25)
    except concurrent.futures.TimeoutError:
        return {"available": False, "status": "unavailable", "reason": "kubernetes_timeout",
                "source": "kubectl/get_sandbox_status"}
    except Exception as exc:
        return {"available": False, "status": "unavailable", "reason": "kubernetes_error",
                "source": "kubectl/get_sandbox_status", "error": str(exc)}
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    if not isinstance(status, dict):
        return {"available": False, "status": "unavailable", "reason": "invalid_status"}
    status = dict(status)
    status.setdefault("source", "kubectl/get_sandbox_status")
    status["status"] = "ok" if status.get("available") else "unavailable"
    return status


@phase2_bp.get("/overview")
@require_auth
@needs("metrics:read")
def overview(sess: dict[str, Any]):
    risk, risk_error = _safe_call(enhancements.container_risk_score)
    notifications, notif_error = _safe_call(enhancements.notification_events)
    try:
        from r2_archive.config import load_config
        from r2_archive.status import build_status
        r2_status, r2_error = _safe_call(lambda: build_status(load_config()))
    except Exception as exc:
        r2_status, r2_error = {}, (str(exc), 503)

    # Trusted runtime status first (needed for immutable image identity matching below).
    # Prefer configured active runtime. Kubernetes mode must not accidentally select unrelated Docker containers.
    runtime_mode = (os.environ.get("SCS_SANDBOX_RUNTIME", "") or "").strip().lower()
    docker_runtime = {"available": False, "status": "unavailable", "reason": "docker_status_unavailable"}
    k8s_runtime = None

    def _load_docker_runtime():
        try:
            from monitoring.docker_adapter import inspect_container as _inspect
            return _inspect()
        except Exception:
            return {"available": False, "status": "unavailable", "reason": "docker_status_unavailable"}

    def _load_k8s_runtime():
        try:
            return _k8s_sandbox_summary()
        except Exception:
            return {"available": False, "status": "unavailable", "reason": "kubernetes_status_unavailable"}

    if runtime_mode == "docker":
        docker_runtime = _load_docker_runtime()
        if not (isinstance(docker_runtime, dict) and docker_runtime.get("available")):
            k8s_runtime = _load_k8s_runtime()
    else:
        # Default/Kubernetes mode: prefer configured Kubernetes sandbox.
        k8s_runtime = _load_k8s_runtime()
        if not (isinstance(k8s_runtime, dict) and k8s_runtime.get("available")):
            docker_runtime = _load_docker_runtime()

    # Select active runtime evidence provider.
    runtime_source = "docker/inspect"
    runtime_obj = docker_runtime if isinstance(docker_runtime, dict) and docker_runtime.get("available") else None
    if runtime_obj is None and isinstance(k8s_runtime, dict) and k8s_runtime.get("available"):
        # Kubernetes is the active runtime evidence provider (read-only kubectl/pod status).
        k8s_sec = k8s_runtime.get("security_controls") or {}
        k8s_image = str(k8s_runtime.get("image") or k8s_runtime.get("configured_image") or "").strip() or None
        k8s_image_id = str(k8s_runtime.get("image_id") or "").strip() or None
        pod_name = str(k8s_runtime.get("pod_name") or "").strip() or None
        running = bool(k8s_runtime.get("deployment_available")) or int(((k8s_runtime.get("pods") or {}).get("running")) or 0) > 0
        runtime_source = str(k8s_runtime.get("source") or "kubectl/get_sandbox_status")
        runtime_obj = {
            "available": True,
            "status": "running" if running else "unavailable",
            "name": pod_name or k8s_runtime.get("deployment"),
            "id_short": (pod_name[:12] if pod_name else None),
            "id": pod_name,
            "image": k8s_image,
            "image_id": k8s_image_id,
            "readonly_rootfs": k8s_sec.get("readOnlyRootFilesystem"),
            "cap_drop": ["ALL"] if k8s_sec.get("capabilitiesDropAll") else [],
            "security_opt": ["no-new-privileges:true"] if k8s_sec.get("allowPrivilegeEscalation") is False else [],
            "user": "non-root" if k8s_sec.get("runAsNonRoot") else "unknown",
            "source": runtime_source,
        }
        docker_runtime = {**(docker_runtime if isinstance(docker_runtime, dict) else {}), **runtime_obj}

    vuln = _vuln_summary()
    # Do not present mismatched/historical scan as current zero-vuln evidence for deployed image.
    # Current evidence requires verified immutable image identity (image_id digest) from trusted runtime snapshot.
    try:
        deployed_image = str((docker_runtime or {}).get("image") or "").strip() or None
        deployed_image_id = str((docker_runtime or {}).get("image_id") or "").strip() or None
        # K8s imageID may be docker-pullable://...@sha256:...; normalize to sha256:... for matching.
        if deployed_image_id and "sha256:" in deployed_image_id:
            deployed_image_id = "sha256:" + deployed_image_id.split("sha256:", 1)[1].strip()

        # Prefer a report whose immutable image_id matches the deployed sandbox image.
        # When multiple reports match same image ID, prefer newest valid scan.
        selected = vuln
        if deployed_image_id:
            matches = []
            for rel in (vuln.get("related_reports") or []):
                if not isinstance(rel, dict) or not rel.get("available"):
                    continue
                rel_source = str(rel.get("source") or "")
                rel_path = PROJECT_ROOT / rel_source if rel_source else None
                rel_summary = None
                if rel_path and rel_path.exists():
                    rel_summary = _vuln_report_summary(rel_path, rel_source)
                    if isinstance(rel_summary, dict):
                        rel_summary["label"] = rel.get("label")
                        rel_summary["_source_mtime"] = rel.get("_source_mtime")
                if rel_summary and rel_summary.get("available"):
                    matched, _reason = _image_identity_matches(str(rel_summary.get("image_id") or "").strip() or None, deployed_image, deployed_image_id)
                    if matched:
                        rel_summary["identity_match"] = _reason
                        matches.append(rel_summary)
            if matches:
                matches.sort(key=_vuln_scan_time, reverse=True)
                selected = matches[0]
                selected["related_reports"] = vuln.get("related_reports")
                selected["report_selection"] = "matched_deployed_image_id_newest"

        vuln = _classify_vuln_evidence(selected, deployed_image, deployed_image_id)
    except Exception:
        pass
    falco = _falco_alert_summary()
    tetragon = _tetragon_sensor_summary()
    k8s = _k8s_sandbox_summary()
    risk_data = risk if isinstance(risk, dict) and not risk_error else {}
    notif_data = notifications if isinstance(notifications, dict) and not notif_error else {}
    r2_data = r2_status if isinstance(r2_status, dict) and not r2_error else {}

    container = {
        "available": bool(k8s.get("available")),
        "status": k8s.get("status", "unavailable"),
        "source": k8s.get("source", "kubectl/get_sandbox_status"),
        "deployment": k8s.get("deployment"),
        "namespace": k8s.get("namespace"),
        "deployment_available": k8s.get("deployment_available"),
        "replicas": k8s.get("replicas"),
        "pods": k8s.get("pods"),
        "reason": k8s.get("reason"),
    }

    missing_sources = list(risk_data.get("missing_sources", [])) if isinstance(risk_data.get("missing_sources"), list) else []
    for src in (vuln, falco, k8s):
        if not src.get("available"):
            missing_sources.append({"source": src.get("source", "unknown"), "reason": src.get("reason") or src.get("status") or "unavailable"})

    severity_counts = vuln.get("counts") if vuln.get("available") else {}

    # Compatibility aliases for Phase 2 website (real data only; no fabrication)
    runtime = {
        "available": bool(docker_runtime.get("available")),
        "status": docker_runtime.get("status") or ("running" if docker_runtime.get("running") else "unavailable"),
        "reason": docker_runtime.get("reason"),
        "checked_at": _utc_now(),
        "source": docker_runtime.get("source") or "docker/inspect",
        "container": docker_runtime.get("name"),
        "id": docker_runtime.get("id_short") or docker_runtime.get("id"),
        "image": docker_runtime.get("image"),
        "image_id": docker_runtime.get("image_id"),
        "security": {
            "run_as_non_root": (str(docker_runtime.get("user") or "") not in ("", "0", "root", "0:0")) if docker_runtime.get("available") else None,
            "read_only_rootfs": docker_runtime.get("readonly_rootfs"),
            "cap_drop": docker_runtime.get("cap_drop"),
            "no_new_privileges": any("no-new-privileges" in str(x).lower() for x in (docker_runtime.get("security_opt") or [])) if docker_runtime.get("available") else None,
        },
    } if isinstance(docker_runtime, dict) else {"available": False, "status": "unavailable", "reason": "docker_status_unavailable"}
    # Tracee: distinguish live sensor health from historical alert evidence (no fabrication).
    tracee = {"available": False, "live": False, "live_status": "unknown", "evidence_present": False, "status": "unknown", "source": "host_status_snapshot+alert_log"}
    try:
        # Live sensor health from host-side runtime snapshot (trusted host script, no docker socket in mgmt).
        snap = None
        for sp in [os.environ.get('SCS_DOCKER_STATUS_FILE','').strip(), '/app/monitoring/runtime_status/runtime-status.json', '/app/monitoring/phase2/runtime-status.json', str(PROJECT_ROOT / 'monitoring' / 'runtime_status' / 'runtime-status.json'), str(PROJECT_ROOT / 'monitoring' / 'phase2' / 'runtime-status.json')]:
            if not sp: continue
            pth = Path(sp)
            if pth.exists():
                try:
                    snap = json.loads(pth.read_text(encoding='utf-8', errors='replace'))
                    break
                except Exception:
                    snap = None
        if isinstance(snap, dict):
            for item in (snap.get('containers') or []):
                if isinstance(item, dict) and str(item.get('name') or '') == 'scs-phase2-tracee':
                    running = bool(item.get('running'))
                    health = item.get('health') or item.get('status')
                    tracee['live_status'] = health or ('running' if running else 'not_running')
                    tracee['live'] = running and str(health).lower() in ('healthy','running','ok','true')
                    tracee['live_checked_at'] = snap.get('generated_at')
                    break
        # Historical alert evidence (separate current Docker evidence from historical Kubernetes evidence)
        tp = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
        last = None
        has_tracee = False
        docker_mode = (os.environ.get('SCS_SANDBOX_RUNTIME','').lower() == 'docker') or (os.environ.get('RESPONSE_TARGET_ENGINE','').lower() == 'docker')
        if tp.exists():
            with open(tp, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line=line.strip()
                    if not line.startswith('{'): continue
                    try: obj=json.loads(line)
                    except Exception: continue
                    if not isinstance(obj, dict): continue
                    is_tracee = (obj.get('engine')=='tracee' or obj.get('source')=='tracee' or 'tracee' in str(obj.get('rule','')).lower())
                    if not is_tracee:
                        continue
                    if docker_mode:
                        # In Docker mode, count only docker-sourced/current-container evidence, not historical K8s pod evidence.
                        is_k8s = bool(obj.get('namespace')) or bool(obj.get('pod')) or str(obj.get('runtime','')).lower() == 'kubernetes'
                        is_docker = str(obj.get('runtime','')).lower() == 'docker' or bool(obj.get('container_id')) or bool(obj.get('container_name'))
                        if is_k8s and not is_docker:
                            continue
                    has_tracee = True
                    last = obj.get('time') or obj.get('timestamp') or last
        tracee['evidence_present'] = has_tracee
        tracee['last_event_at'] = last
        # "available" means live sensor healthy; keep evidence separate
        tracee['available'] = bool(tracee['live'])
        tracee['status'] = 'live' if tracee['live'] else ('evidence_only' if has_tracee else 'unavailable')
        tracee['source'] = 'host_status_snapshot+alert_log'
    except Exception:
        pass
    r2 = {
        "available": bool((r2_data.get("connection") or {}).get("ok") or (r2_data.get("status") or {}).get("configured")),
        "configured": bool((r2_data.get("status") or {}).get("configured") or r2_data.get("scheduler") or r2_data.get("connection")),
        "status": r2_data.get("status") or {},
        "connection": r2_data.get("connection") or {},
    }
    # Real alert count from local alert log (no fabrication)
    alert_count = 0
    recent_alerts = []
    try:
        ap = PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
        if ap.exists():
            with open(ap, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line=line.strip()
                    if not line.startswith('{'):
                        continue
                    try:
                        obj=json.loads(line)
                    except Exception:
                        continue
                    if isinstance(obj, dict):
                        alert_count += 1
                        recent_alerts.append(obj)
            # Workload-level authorization for record data: non-admin sees only records tied to assigned workloads.
            if sess["user"].get("role") != "admin":
                allowed = set(str(x) for x in (sess["user"].get("allowed_workloads") or []))
                scoped = []
                for a in recent_alerts:
                    vals = {str(a.get(k, "")).strip() for k in ("workload","deployment","container","container_name","namespace","resource","pod")}
                    vals.discard("")
                    if allowed and (vals & allowed):
                        scoped.append(a)
                    # missing workload identity or no assignment => denied for regular user
                recent_alerts = scoped
                alert_count = len(recent_alerts)
            recent_alerts = list(reversed(recent_alerts[-20:]))
    except Exception:
        pass
    # Brevo/email status from actual backend delivery config (no secrets).
    email = {"configured": False, "channel": "unknown", "source": "delivery_status"}
    try:
        from .delivery import delivery_status
        ds = delivery_status()
        if isinstance(ds, dict):
            email = {"configured": bool(ds.get("configured")), "channel": ds.get("channel"), "missing": ds.get("missing", []), "source": "delivery_status"}
    except Exception:
        pass
    return _json({
        "generated_at": time.time(),
        "risk_score": risk_data.get("score"),
        "risk_level": risk_data.get("risk_level"),
        "missing_sources": missing_sources,
        "notification_count": notif_data.get("count", 0),
        "alert_count": alert_count,
        "alerts": recent_alerts,
        "scheduler": r2_data.get("scheduler", {}),
        "r2_connection": r2_data.get("connection", {}),
        "r2_metrics": r2_data.get("metrics", {}),
        "r2": r2,
        "email": email,
        "api_uptime_seconds": round(time.time() - _STARTED_AT, 1),
        "backend": {
            "status": "healthy",
            "service": "scs-phase2-management",
            "api_uptime_seconds": round(time.time() - _STARTED_AT, 1),
            "generated_at": _utc_now(),
        },
        "containers": container,
        "runtime": runtime,
        "vulnerabilities": vuln,
        "kubernetes": k8s,
        "falco": falco,
        "tracee": tracee,
        "tetragon": tetragon,
        "severity_counts": severity_counts,
        "severity_counts_source": vuln.get("source") if vuln.get("available") else None,
        "data_freshness": {
            "vulnerabilities_scanned_at": vuln.get("scanned_at"),
            "falco_last_alert_at": falco.get("last_alert_at"),
            "tetragon_last_alert_at": tetragon.get("last_tetragon_alert_at"),
            "overview_generated_at": time.time(),
        },
        "source_status": {
            "risk": "ok" if not risk_error else "unavailable",
            "notifications": "ok" if not notif_error else "unavailable",
            "r2": "ok" if not r2_error else "unavailable",
            "vulnerabilities": vuln.get("status"),
            "falco": falco.get("status"),
            "tetragon": tetragon.get("status"),
            "kubernetes": k8s.get("status"),
        },
    })


def _scope_workload_items(sess: dict[str, Any], items: list[dict[str, Any]], key: str = "workload") -> list[dict[str, Any]]:
    user = sess["user"]
    if user.get("role") == "admin":
        return items
    allowed = set(str(item) for item in (user.get("allowed_workloads") or []))
    if not allowed:
        return []
    return [item for item in items if str(item.get(key) or "") in allowed]


@phase2_bp.get("/risk")
@require_auth
@needs("metrics:read")
def risk(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.container_risk_score)
    if error:
        return error
    if isinstance(data, dict) and isinstance(data.get("breakdown"), list):
        data = dict(data)
        data["breakdown"] = _scope_workload_items(sess, data["breakdown"], "workload")
    return _json(data)


@phase2_bp.get("/correlation")
@require_auth
@needs("alerts:read")
def correlation(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.correlate_events)
    if error:
        return error
    if isinstance(data, dict) and isinstance(data.get("groups"), list):
        data = dict(data)
        data["groups"] = _scope_workload_items(sess, data["groups"], "workload")
        data["count"] = len(data["groups"])
    return _json(data)


@phase2_bp.get("/mitre")
@require_auth
@needs("alerts:read")
def mitre(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.mitre_mappings)
    return error or _json(data)


@phase2_bp.get("/supply-chain")
@require_auth
@needs("metrics:read")
def supply_chain(sess: dict[str, Any]):
    names = ("sbom.json", "dependency-scan.json", "secret-scan.json",
             "image-integrity.json", "image-signing.json",
             "k8s-policy-validation.json")
    reports = []
    for name in names:
        path = PROJECT_ROOT / "security" / "reports" / name
        if not path.exists():
            reports.append({"name": name, "state": "unavailable"})
            continue
        try:
            obj = json.loads(path.read_text(encoding="utf-8"))
            summary = {k: obj[k] for k in obj if k != "components"}
            # Redact sensitive findings from secret-scan to avoid exposure
            if name == "secret-scan.json":
                findings = summary.pop("findings", None)
                summary["findings_count"] = len(findings) if isinstance(findings, list) else 0
                summary["findings_note"] = "Findings redacted in dashboard; run secret scan tool locally for details."
            # Limit size of other large fields
            safe_summary = {}
            for k, v in list(summary.items())[:12]:
                if isinstance(v, (list, dict)) and k != "findings":
                    safe_summary[k] = v if k in ("total_findings", "critical_findings", "high_findings", "files_scanned", "passed", "findings_count") or not isinstance(v, list) else f"[{len(v)} items]"
                else:
                    safe_summary[k] = v
            reports.append({"name": name, "state": "available",
                            "summary": safe_summary})
        except (OSError, json.JSONDecodeError):
            reports.append({"name": name, "state": "unavailable"})
    return _json({"reports": reports, "available_count": sum(
        1 for item in reports if item["state"] == "available")})


@phase2_bp.route("/incidents", methods=["GET", "POST"])
@require_auth
def incidents(sess: dict[str, Any]):
    if request.method == "GET":
        if not AuthStore.has_permission(sess["user"], "incidents:read"):
            return _fail("forbidden", "Permission denied: incidents:read", 403)
        records = _read_jsonl(
            PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl")
        records = _scoped_records(sess, records)
        return _json({"incidents": records, "count": len(records)})

    data = _body()
    concern = str(data.get("concern", "")).strip()
    workload = str(data.get("workload", "")).strip()[:120]
    severity = str(data.get("severity", "INFO")).upper()[:20]
    if not concern or len(concern) > 2000:
        return _fail("invalid_request", "concern must be 1-2000 characters", 400)
    if severity not in ("INFO", "WARNING", "CRITICAL"):
        return _fail("invalid_request", "invalid severity", 400)
    from monitoring.evidence_store import append_jsonl
    record = {"time": _utc_now(), "submitted_by": sess["user"]["username"],
              "workload": workload, "severity": severity,
              "concern": concern}
    result = append_jsonl(CONCERN_LOG, [record],
                          key_fields=("time", "submitted_by", "concern"),
                          max_records=500, source="user-concern")
    if not result.get("ok"):
        return _fail(result.get("state", "write_failed"),
                     "Concern could not be stored", 503)
    _audit(sess, "concern_submitted", detail={"workload": workload,
                                               "severity": severity})
    return _json(result, message="Security concern recorded", status=201)


@phase2_bp.get("/timeline")
@require_auth
@needs("incidents:read")
def timeline(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.incident_timeline)
    if error:
        return error
    if isinstance(data, dict) and "timeline" in data:
        data["timeline"] = _scoped_records(sess, data["timeline"])
        data["event_count"] = len(data["timeline"])
    return _json(data)


@phase2_bp.route("/response", methods=["GET", "POST"])
@require_auth
@needs("incidents:read")
def response(sess: dict[str, Any]):
    if request.method == "GET":
        incidents = _read_jsonl(
            PROJECT_ROOT / "monitoring" / "incidents" / "incident-log.jsonl")
        incidents = _scoped_records(sess, incidents)
        return _json({"incidents": incidents,
                      "history": [item.get("response_action") for item in incidents],
                      "actions": ["plan", "dry-run"]})
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action == "plan":
        from monitoring.response import response_action_for
        severity = str(_body().get("severity", "WARNING")).upper()
        planned = response_action_for(severity)
        _audit(sess, "response_plan", detail={"severity": severity,
                                               "planned": planned})
        return _json({"severity": severity, "planned_action": planned,
                      "executed": False})
    if action == "dry-run":
        return _json({"executed": False, "state": "requires_operator",
                      "detail": "Use scripts/demo-automated-response.sh --dry-run"})
    return _fail("invalid_action", "Unknown response action", 400)


@phase2_bp.get("/compliance")
@require_auth
@needs("audit:read")
def compliance(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.cis_kubernetes_subset)
    return error or _json(data)


@phase2_bp.route("/ai", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def ai(sess: dict[str, Any]):
    if request.method == "GET":
        records = _read_jsonl(
            PROJECT_ROOT / "monitoring" / "analysis" / "analysis-log.jsonl")
        return _json({"analysis": records, "count": len(records)})
    question = str(_body().get("question", "")).strip()
    if not question or len(question) > 1000:
        return _fail("invalid_request", "question must be 1-1000 characters", 400)
    # Offline, deterministic explanation only. No external AI call, no command
    # execution, and no raw evidence beyond the bounded risk summary.
    risk, error = _safe_call(enhancements.container_risk_score)
    if error:
        return error
    answer = (
        "Advisory only. Current risk score is " + str(risk.get("score")) +
        " (" + str(risk.get("risk_level")) + "). " +
        "Interpretation: " + "; ".join(
            str(item.get("label", item.get("name", "factor")))
            for item in risk.get("factors", [])[:3]) + ". " +
        "No command was executed."
    )
    _audit(sess, "ai_question", detail={"length": len(question)})
    return _json({"answer": answer, "facts": {"risk_score": risk.get("score")},
                  "interpretation": True, "executed_commands": []})


def _scope_any_records(sess: dict[str, Any], data: Any) -> Any:
    # Enforce workload-level filtering for record lists. Records missing workload identity are denied for regular users.
    if sess.get('user', {}).get('role') == 'admin':
        return data
    if isinstance(data, list):
        return _scoped_records(sess, data)
    if isinstance(data, dict):
        out = dict(data)
        for key in ('items','records','evidence','incidents','alerts','timeline','events','inventory'):
            if isinstance(out.get(key), list):
                out[key] = _scoped_records(sess, out[key])
                if key == 'count':
                    pass
        # common nested inventory shape
        inv = out.get('inventory')
        if isinstance(inv, dict):
            out['inventory'] = _scope_any_records(sess, inv)
        for count_key, list_key in (('count','items'),('event_count','timeline'),('total','records')):
            if list_key in out and isinstance(out.get(list_key), list) and count_key in out:
                out[count_key] = len(out[list_key])
        return out
    return data


@phase2_bp.route("/evidence", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def evidence(sess: dict[str, Any]):
    from r2_archive.config import load_config
    from r2_archive.status import list_local
    if request.method == "GET":
        data, error = _safe_call(
            lambda: list_local(load_config(), limit=200))
        if error:
            return error
        return _json(_scope_any_records(sess, data))
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "recover":
        return _fail("invalid_action", "Unknown evidence action", 400)
    key = str(_body().get("key", "")).strip()
    if (not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$", key)
            or ".." in key or key.startswith("/")):
        return _fail("invalid_key", "Invalid evidence key", 400)
    from r2_archive.client import build_client
    from r2_archive.integrity import sha256_bytes
    from r2_archive.ledger import Ledger
    cfg = load_config()
    if not key.startswith(cfg.prefix + "/"):
        return _fail("invalid_key", "Key is outside the evidence prefix", 400)
    row = Ledger(Path(cfg.state_dir) / "r2-ledger.sqlite3").get(cfg.bucket, key)
    if row is None:
        return _fail("key_not_allowed", "Key is not in the local ledger", 403)
    client = build_client(cfg)
    data_bytes = client.read_all(key, max_bytes=cfg.max_file_bytes)
    digest = sha256_bytes(data_bytes)
    if digest != row["sha256"]:
        return _fail("integrity_mismatch", "Recovered SHA-256 mismatch", 502)
    RECOVERY_DIR.mkdir(parents=True, exist_ok=True)
    name = Path(key).name or "evidence.bin"
    target = RECOVERY_DIR / name
    if target.exists():
        return _fail("output_exists", "Refusing to overwrite recovered evidence", 409)
    fd, temp_name = tempfile.mkstemp(prefix=".recovery-", dir=str(RECOVERY_DIR))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    from monitoring.evidence_store import append_jsonl
    append_jsonl(RECOVERY_LOG, [{
        "time": _utc_now(), "key": key, "sha256": digest,
        "recovered_by": sess["user"]["username"],
        "destination_name": target.name,
    }], key_fields=("key", "sha256", "recovered_by"), max_records=500,
         source="evidence-recovery")
    _audit(sess, "evidence_recovered", detail={"key": key, "sha256": digest})
    return _json({"key": key, "destination_name": target.name,
                  "sha256": digest, "verified": True})


@phase2_bp.route("/r2", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def r2(sess: dict[str, Any]):
    from r2_archive.config import load_config
    from r2_archive.status import build_status, list_local
    if request.method == "GET":
        data, error = _safe_call(lambda: build_status(load_config()))
        if error:
            return error
        inventory, inv_error = _safe_call(lambda: list_local(load_config(), limit=100))
        data["inventory"] = {} if inv_error else inventory
        return _json(data)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action not in ("full", "retry", "verify"):
        return _fail("invalid_action", "Unknown R2 action", 400)
    from r2_archive.sync import run_sync
    result, error = _safe_call(lambda: run_sync(config=load_config(), mode=action))
    if error:
        return error
    _audit(sess, "r2_sync", detail={"mode": action,
                                    "state": result.get("state")})
    return _json(result, message="Synchronization completed")


@phase2_bp.route("/fim", methods=["GET", "POST"])
@require_auth
@needs("audit:read")
def fim(sess: dict[str, Any]):
    if request.method == "GET":
        data, error = _safe_call(enhancements.file_integrity_check)
        return error or _json(data)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action == "baseline":
        data, error = _safe_call(enhancements.file_integrity_baseline)
    elif action == "check":
        data, error = _safe_call(enhancements.file_integrity_check)
    else:
        return _fail("invalid_action", "Unknown FIM action", 400)
    _audit(sess, "fim_action", detail={"action": action})
    return error or _json(data)


@phase2_bp.route("/audit", methods=["GET", "POST"])
@require_auth
@needs("audit:read")
def audit(sess: dict[str, Any]):
    from audit.tamper_evident import get_audit_summary, verify_audit_chain
    if request.method == "GET":
        summary, error = _safe_call(get_audit_summary)
        if error:
            return error
        # Global audit summaries may include cross-workload records; deny non-admin access to unscoped record lists.
        if sess.get('user', {}).get('role') != 'admin':
            if isinstance(summary, dict):
                summary = _scope_any_records(sess, summary)
                # If no workload-scoped records are present, return only minimal scoped-safe metadata.
                if not any(isinstance(summary.get(k), list) and summary.get(k) for k in ('items','records','events','alerts','incidents','timeline')):
                    summary = {
                        'available': bool(summary.get('available', True)),
                        'scoped': True,
                        'message': 'Audit record details are restricted to assigned workloads; no authorized workload-scoped audit records available.',
                    }
            else:
                summary = {'scoped': True, 'message': 'Audit details restricted.'}
        return _json(summary)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "verify":
        return _fail("invalid_action", "Unknown audit action", 400)
    result, error = _safe_call(verify_audit_chain)
    _audit(sess, "audit_chain_verified")
    return error or _json(result)


@phase2_bp.get("/reports/history")
@require_auth
def reports_history(sess: dict[str, Any]):
    # Report artifacts are not workload-scoped records; deny regular-user access to prevent cross-tenant leakage.
    if sess["user"].get("role") != "admin":
        _audit(sess, "reports_history_denied", "failure", {"reason": "workload_scope_required"})
        return _fail("forbidden", "Report history is available to administrators only.", 403)
    items = []
    if REPORT_DIR.exists():
        for path in sorted(REPORT_DIR.glob("*"), reverse=True):
            if path.is_file():
                st = path.stat()
                items.append({"name": path.name, "size": st.st_size, "modified_at": st.st_mtime})
    return _json({"items": items[:100], "count": len(items)})


@phase2_bp.route("/reports", methods=["GET", "POST"])
@require_auth
def reports(sess: dict[str, Any]):
    if request.method == "GET":
        if sess["user"].get("role") != "admin":
            _audit(sess, "reports_list_denied", "failure", {"reason": "workload_scope_required"})
            return _fail("forbidden", "Reports are available to administrators only.", 403)
        items = []
        if REPORT_DIR.exists():
            items = []
            for path in sorted(REPORT_DIR.glob("*"), reverse=True):
                if path.is_file():
                    st = path.stat()
                    items.append({"name": path.name, "size": st.st_size, "modified_at": st.st_mtime})
        return _json({"items": items, "reports": items, "count": len(items)})
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "generate":
        return _fail("invalid_action", "Unknown report action", 400)
    report, error = _safe_call(enhancements.security_report_json)
    if error:
        return error
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = REPORT_DIR / ("security-report-" + stamp + ".json")
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True),
                         encoding="utf-8")
    pdf, error = _safe_call(enhancements.security_report_pdf)
    if error:
        return error
    pdf_path = REPORT_DIR / ("security-report-" + stamp + ".pdf")
    pdf_path.write_bytes(pdf)
    _audit(sess, "report_generated", detail={"files": [json_path.name,
                                                         pdf_path.name]})
    return _json({"json": json_path.name, "pdf": pdf_path.name,
                  "bytes_pdf": len(pdf)})


@phase2_bp.route("/notifications", methods=["GET", "POST"])
@require_auth
@needs("metrics:read")
def notifications(sess: dict[str, Any]):
    data, error = _safe_call(enhancements.notification_events)
    if error:
        return error
    if request.method == "GET":
        return _json(data)
    if sess["user"]["role"] != "admin":
        return _fail("forbidden", "Administrator role required", 403)
    action = str(_body().get("action", "")).strip()
    if action != "test":
        return _fail("invalid_action", "Unknown notification action", 400)
    from monitoring.evidence_store import append_jsonl
    event = {"time": _utc_now(), "kind": "operator_test",
             "severity": "INFO", "message": "In-app notification test",
             "delivery": "in_app"}
    result = append_jsonl(PHASE2_STATE / "notification-test.jsonl", [event],
                          key_fields=("time", "kind"), max_records=100,
                          source="notification-test")
    _audit(sess, "notification_test")
    try:
        from .delivery import delivery_status as _email_status
        email_state = "configured" if _email_status().get("configured") else "unavailable"
    except Exception:
        email_state = "unavailable"
    result["external_channels"] = {
        "email": email_state,
        "telegram": "configured" if os.getenv("SCS_TELEGRAM_TOKEN") else "unavailable",
    }
    return _json(result)


@phase2_bp.get("/containers")
@require_auth
def containers_view(sess: dict[str, Any]):
    data = {"containers": [], "generated_at": _utc_now()}
    try:
        sandbox = {}
        try:
            from monitoring.docker_adapter import inspect_container
            sandbox = inspect_container()
        except Exception:
            sandbox = {"available": False, "reason": "docker_inspect_unavailable"}
        container_name = (sandbox.get("name") or "scs-phase2-sandbox") if isinstance(sandbox, dict) else "scs-phase2-sandbox"
        # Non-admin users see only explicitly assigned workloads.
        if sess["user"]["role"] != "admin":
            allowed = set(str(x) for x in (sess["user"].get("allowed_workloads") or []))
            if container_name not in allowed and "sandbox" not in allowed and "scs-phase2-sandbox" not in allowed:
                _audit(sess, "containers_view", detail={"scoped": True, "count": 0})
                return _json({"containers": [], "generated_at": _utc_now(), "note": "No authorized containers assigned."})
        if isinstance(sandbox, dict) and sandbox:
            data["containers"] = [{
                "name": container_name,
                "image": sandbox.get("image"),
                "image_id": sandbox.get("image_id"),
                "status": sandbox.get("status") or ("running" if sandbox.get("running") else "unknown"),
                "health": sandbox.get("health") or "unknown",
                "runtime": "docker",
                "checked_at": _utc_now(),
                "security": {
                    "run_as_non_root": str(sandbox.get("user") or "") not in ("", "0", "root", "0:0"),
                    "read_only_rootfs": sandbox.get("readonly_rootfs"),
                    "cap_drop": sandbox.get("cap_drop"),
                    "no_new_privileges": any("no-new-privileges" in str(x).lower() for x in (sandbox.get("security_opt") or [])),
                }
            }]
    except Exception as exc:
        return _fail("internal_error", "Container status unavailable: " + type(exc).__name__, 500)
    _audit(sess, "containers_view")
    return _json(data)


@phase2_bp.get("/alerts")
@require_auth
def alerts_view(sess: dict[str, Any]):
    limit = min(int(request.args.get("limit", "200") or 200), 1000)
    items = _read_jsonl(PROJECT_ROOT / "monitoring" / "alerts" / "alert-log.jsonl", limit=limit)
    # newest first for UI
    items = list(reversed(items))
    if sess["user"]["role"] != "admin":
        allowed = set(str(x) for x in (sess["user"].get("allowed_workloads") or []))
        if not allowed:
            items = []
        else:
            scoped = []
            for a in items:
                vals = {str(a.get(k, "")) for k in ("workload","deployment","container","container_name","namespace","resource","pod")}
                if vals & allowed:
                    scoped.append(a)
            items = scoped
    _audit(sess, "alerts_view", detail={"count": len(items)})
    return _json({"items": items, "count": len(items), "generated_at": _utc_now()})


@phase2_bp.get("/health")
@require_auth
@needs("metrics:read")
def health(sess: dict[str, Any]):
    from r2_archive.config import load_config
    from r2_archive.scheduler import status as scheduler_status
    return _json({
        "status": "healthy",
        "api": "healthy",
        "uptime_seconds": round(time.time() - _STARTED_AT, 1),
        "scheduler": scheduler_status(load_config()),
        "phase2_state_dir": str(PHASE2_STATE),
    })


@phase2_bp.get("/users")
@require_admin
def users(sess: dict[str, Any]):
    store: AuthStore = _store()
    result = store.list_users(
        limit=max(1, min(int(request.args.get("limit", 50)), 200)),
        offset=max(0, int(request.args.get("offset", 0))))
    return _json(result)


@phase2_bp.route("/settings", methods=["GET", "POST"])
@require_auth
def settings(sess: dict[str, Any]):
    user = sess["user"]
    if request.method == "GET":
        return _json({"user": user, "permissions": user["permissions"],
                      "is_admin": user["role"] == "admin"})
    data = _body()
    email = data.get("email")
    display_name = data.get("display_name")
    if email is None and display_name is None:
        return _fail("invalid_request", "No settings supplied", 400)
    store: AuthStore = _store()
    update = getattr(store, "update_profile", None)
    if update is None:
        return _fail("not_supported", "Profile update unavailable", 503)
    try:
        updated = update(user["id"], email=email,
                         display_name=display_name)
    except ValueError as exc:
        return _fail(str(exc) or "update_failed",
                     "Profile could not be updated", 400)
    _audit(sess, "profile_updated")
    return _json({"user": updated}, message="Profile updated")


@phase2_bp.get("/recovery-status")
@require_auth
@needs("incidents:read")
def phase2_recovery_status(sess: dict[str, Any]):
    """Read-only authoritative recovery status (Phase 2 session auth + RBAC)."""
    try:
        from monitoring.recovery_status import list_recovery_status
        data = list_recovery_status(limit=20)
    except Exception:
        data = {"ok": True, "available": False, "items": [], "note": "recovery_status_unavailable"}
    items = data.get("items") if isinstance(data.get("items"), list) else []
    user = sess["user"]
    if user.get("role") != "admin":
        allowed = set(str(x).strip() for x in (user.get("allowed_workloads") or []) if str(x).strip())
        if not allowed:
            items = []
        else:
            def allowed_record(rec: dict[str, Any]) -> bool:
                hay = " ".join(str(rec.get(k) or "") for k in ("old_container_id", "new_container_id", "container_name", "workload", "service")).lower()
                return any(str(a).lower() in hay for a in allowed)
            items = [r for r in items if isinstance(r, dict) and allowed_record(r)]
        data = {**data, "items": items, "count": len(items), "scoped": True}
    _audit(sess, "recovery_status_view", "success", {"count": len(items)})
    return _json(data=data, message="Recovery status (read-only)")
