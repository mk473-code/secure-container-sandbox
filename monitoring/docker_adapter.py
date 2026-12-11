#!/usr/bin/env python3
"""Docker runtime adapter for Phase 2 (read-only inspection / guarded actions).

This module supports the Phase 2 Docker Engine migration without weakening the
existing Kubernetes response path. Destructive actions remain disabled until
explicitly enabled after live validation.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALLOWED_CONTAINER = os.environ.get("SCS_DOCKER_SANDBOX_CONTAINER", "scs-phase2-sandbox")
ALLOWED_IMAGE_REPO = "secure-container-sandbox"
ALLOWED_IMAGE = os.environ.get("SCS_DOCKER_SANDBOX_IMAGE", "secure-container-sandbox:phase2-sandbox-rc4")
ALLOWED_COMPOSE_PROJECT = os.environ.get("SCS_DOCKER_COMPOSE_PROJECT", "scs-phase2")
ALLOWED_COMPOSE_SERVICE = os.environ.get("SCS_DOCKER_SANDBOX_SERVICE", "sandbox")
EXPECTED_DOCKER_CONTEXT = os.environ.get("SCS_DOCKER_EXPECTED_CONTEXT", "default")
EXPECTED_ENGINE_ID = os.environ.get("SCS_DOCKER_EXPECTED_ENGINE_ID", "").strip()
DEFAULT_HEALTH_URL = os.environ.get("RESPONSE_HEALTH_URL", "http://127.0.0.1:5500/health")
ALERT_MAX_AGE_SECONDS = int(os.environ.get("SCS_ALERT_MAX_AGE_SECONDS", "900"))
ALERT_FUTURE_SKEW_SECONDS = int(os.environ.get("SCS_ALERT_FUTURE_SKEW_SECONDS", "300"))
# Narrowly scoped host-side status snapshot (no Docker socket in management container).
STATUS_SNAPSHOT_FILE = os.environ.get("SCS_DOCKER_STATUS_FILE", "").strip()
STATUS_SNAPSHOT_MAX_AGE_SECONDS = int(os.environ.get("SCS_STATUS_SNAPSHOT_MAX_AGE_SECONDS", "300"))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", "docker_not_found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def docker_available() -> bool:
    return shutil.which("docker") is not None


def docker_engine_identity(timeout: int = 10) -> dict[str, Any]:
    """Return trusted Docker engine identity signals (read-only)."""
    rc_ctx, out_ctx, err_ctx = _run(["docker", "context", "show"], timeout=timeout)
    rc_info, out_info, err_info = _run(["docker", "info", "--format", "{{json .}}"], timeout=timeout)
    info: dict[str, Any] = {}
    if rc_info == 0 and out_info:
        try:
            info = json.loads(out_info)
        except Exception:
            info = {"raw": out_info[:500]}
    context = out_ctx.strip() if rc_ctx == 0 else None
    server_name = info.get("Name") if isinstance(info, dict) else None
    server_id = info.get("ID") if isinstance(info, dict) else None
    server_addr = os.environ.get("DOCKER_HOST") or "local-unix/default"
    return {
        "available": rc_info == 0 or rc_ctx == 0,
        "context": context,
        "context_error": err_ctx if rc_ctx != 0 else None,
        "server_name": server_name,
        "engine_id": server_id,
        "server_address": server_addr,
        "info_error": err_info if rc_info != 0 else None,
    }


def verify_engine_identity(identity: dict[str, Any]) -> tuple[bool, str]:
    if not identity.get("available"):
        return False, "docker_engine_identity_unavailable"
    context = str(identity.get("context") or "").strip()
    if EXPECTED_DOCKER_CONTEXT and context != EXPECTED_DOCKER_CONTEXT:
        return False, f"docker_context_mismatch expected={EXPECTED_DOCKER_CONTEXT!r} actual={context!r}"
    engine_id = str(identity.get("engine_id") or "").strip()
    if EXPECTED_ENGINE_ID and engine_id != EXPECTED_ENGINE_ID:
        return False, "docker_engine_id_mismatch"
    return True, "docker_engine_identity_verified"


def _parse_alert_time(value: Any):
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def validate_alert_freshness(alert: dict[str, Any], now: datetime | None = None) -> tuple[bool, str]:
    now = now or datetime.now(timezone.utc)
    ts = _parse_alert_time(alert.get("time") or alert.get("source_timestamp") or alert.get("detection_time"))
    if ts is None:
        return False, "alert_time_missing_or_invalid"
    age = (now - ts).total_seconds()
    if age > ALERT_MAX_AGE_SECONDS:
        return False, f"alert_stale age_seconds={int(age)} max={ALERT_MAX_AGE_SECONDS}"
    if age < -ALERT_FUTURE_SKEW_SECONDS:
        return False, f"alert_time_in_future skew_seconds={int(-age)}"
    return True, "alert_fresh"


def _load_status_snapshot(name: str) -> dict[str, Any] | None:
    # Trusted host-side status file written by protected startup/watchdog scripts.
    # Management reads this file only; it must not be treated as trusted if stale/malformed.
    candidates = [STATUS_SNAPSHOT_FILE] if STATUS_SNAPSHOT_FILE else []
    docker_mode = (os.environ.get('SCS_SANDBOX_RUNTIME','').lower() == 'docker') or (os.environ.get('RESPONSE_TARGET_ENGINE','').lower() == 'docker')
    # Dedicated protected read-only runtime-status mount is the trusted management source in Docker mode.
    candidates += ["/app/monitoring/runtime_status/runtime-status.json"]
    if not docker_mode:
        candidates += [
            "/app/monitoring/phase2/runtime-status.json",
            "monitoring/runtime_status/runtime-status.json",
            "monitoring/phase2/runtime-status.json",
        ]
    max_age = STATUS_SNAPSHOT_MAX_AGE_SECONDS
    for raw in candidates:
        if not raw:
            continue
        try:
            p = Path(raw)
            if not p.exists() or not p.is_file():
                continue
            # Freshness guard: stale/future-dated snapshots are not trusted as current runtime status.
            age = datetime.now(timezone.utc).timestamp() - p.stat().st_mtime
            if age > max_age or age < -int(os.environ.get('SCS_STATUS_SNAPSHOT_FUTURE_SKEW_SECONDS','120')):
                continue
            obj = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(obj, dict):
                continue
            src = str(obj.get("source") or "")
            if not src.startswith("host_"):
                # only host-generated snapshots with explicit source marker are trusted
                continue
            gen = obj.get('generated_at')
            if isinstance(gen, str):
                try:
                    ts = gen.replace('Z', '+00:00')
                    dt = datetime.fromisoformat(ts)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    gen_age = (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).total_seconds()
                    if gen_age > max_age or gen_age < -int(os.environ.get('SCS_STATUS_SNAPSHOT_FUTURE_SKEW_SECONDS','120')):
                        continue
                except Exception:
                    continue
            else:
                continue
            # accept either a direct container status object or {"containers":[...]}
            if isinstance(obj.get("containers"), list):
                for item in obj["containers"]:
                    if isinstance(item, dict) and str(item.get("name") or "") == name:
                        item = dict(item)
                        item.setdefault("available", True)
                        item["source"] = "host_status_snapshot"
                        item["snapshot_file"] = str(p)
                        item["snapshot_age_seconds"] = int(age)
                        return item
                return None
            if str(obj.get("name") or "") == name:
                obj = dict(obj)
                obj.setdefault("available", True)
                obj["source"] = "host_status_snapshot"
                obj["snapshot_file"] = str(p)
                obj["snapshot_age_seconds"] = int(age)
                return obj
        except Exception:
            continue
    return None


def inspect_container(name: str = ALLOWED_CONTAINER, timeout: int = 20) -> dict[str, Any]:
    rc, out, err = _run(["docker", "inspect", name], timeout=timeout)
    if rc != 0:
        snapshot = _load_status_snapshot(name)
        if isinstance(snapshot, dict):
            return snapshot
        return {"available": False, "reason": "inspect_failed", "error": (err or out)[:300], "name": name}
    try:
        arr = json.loads(out)
        obj = arr[0] if isinstance(arr, list) and arr else None
    except Exception as exc:
        return {"available": False, "reason": "inspect_unparseable", "error": str(exc), "name": name}
    if not isinstance(obj, dict):
        return {"available": False, "reason": "inspect_empty", "name": name}
    state = obj.get("State") or {}
    cfg = obj.get("Config") or {}
    hostcfg = obj.get("HostConfig") or {}
    labels = cfg.get("Labels") or {}
    return {
        "available": True,
        "runtime": "docker",
        "name": str(obj.get("Name") or "").lstrip("/") or name,
        "id": obj.get("Id"),
        "id_short": (obj.get("Id") or "")[:12],
        "image": cfg.get("Image"),
        "image_id": obj.get("Image"),
        "created": obj.get("Created"),
        "running": bool(state.get("Running")),
        "status": state.get("Status"),
        "health": ((state.get("Health") or {}).get("Status")),
        "started_at": state.get("StartedAt"),
        "finished_at": state.get("FinishedAt"),
        "restart_policy": ((hostcfg.get("RestartPolicy") or {}).get("Name")),
        "user": cfg.get("User"),
        "privileged": bool(hostcfg.get("Privileged")),
        "readonly_rootfs": bool(hostcfg.get("ReadonlyRootfs")),
        "cap_drop": hostcfg.get("CapDrop") or [],
        "cap_add": hostcfg.get("CapAdd") or [],
        "security_opt": hostcfg.get("SecurityOpt") or [],
        "memory": hostcfg.get("Memory"),
        "nano_cpus": hostcfg.get("NanoCpus"),
        "pids_limit": hostcfg.get("PidsLimit"),
        "ports": hostcfg.get("PortBindings") or {},
        "networks": list(((obj.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
        "labels": labels,
    }


def _is_full_container_id(value: str) -> bool:
    v = (value or "").strip().lower()
    return len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _normalize_image_digest(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "@" in raw:
        raw = raw.rsplit("@", 1)[-1]
    if raw.startswith("sha256:"):
        return raw.lower()
    return ""


def validate_target(alert: dict[str, Any], container: dict[str, Any], *, require_exact_container_id: bool = True,
                    expected_image_digest: str | None = None) -> tuple[bool, str]:
    if not container.get("available"):
        return False, f"container_unavailable:{container.get('reason')}"
    expected_name = ALLOWED_CONTAINER
    name = str(container.get("name") or "")
    if name != expected_name:
        return False, f"container_name_mismatch expected={expected_name!r} actual={name!r}"
    alert_container = str(alert.get("container") or alert.get("container_name") or "").strip()
    if alert_container and alert_container not in (expected_name, name):
        return False, f"alert_container_mismatch alert={alert_container!r} actual={name!r}"
    alert_id = str(alert.get("container_id") or "").strip().lower()
    actual_id = str(container.get("id") or "").strip().lower()
    if require_exact_container_id:
        if not _is_full_container_id(alert_id):
            return False, "alert_container_id_not_full_64_hex"
        if not _is_full_container_id(actual_id):
            return False, "actual_container_id_not_full_64_hex"
        if alert_id != actual_id:
            return False, "container_id_mismatch"
    else:
        # Legacy non-destructive callers may pass short IDs; still require safe prefix match.
        if alert_id and actual_id and not (actual_id.startswith(alert_id) or alert_id.startswith(actual_id)):
            return False, "container_id_mismatch"
    image = str(container.get("image") or "")
    image_id = str(container.get("image_id") or "")
    expected_image = ALLOWED_IMAGE
    expected_image_id = os.environ.get("SCS_DOCKER_SANDBOX_IMAGE_ID", "").strip()
    expected_digest = _normalize_image_digest(expected_image_digest or expected_image_id)
    actual_digest = _normalize_image_digest(image_id) or (_normalize_image_digest(image) if "@sha256:" in image else "")
    if image and ALLOWED_IMAGE_REPO not in image:
        return False, f"image_not_allowlisted image={image!r}"
    if expected_image and image and image != expected_image and not (actual_digest and expected_digest and actual_digest == expected_digest):
        if not (expected_image_id and image_id == expected_image_id):
            return False, f"image_mismatch expected={expected_image!r} actual={image!r}"
    if expected_digest:
        if not actual_digest:
            return False, "image_digest_missing"
        if actual_digest != expected_digest:
            return False, "image_id_mismatch"
    if not container.get("running"):
        return False, f"container_not_running status={container.get('status')!r}"
    labels = container.get("labels") or {}
    compose_service = labels.get("com.docker.compose.service")
    compose_project = labels.get("com.docker.compose.project")
    if compose_service != ALLOWED_COMPOSE_SERVICE:
        return False, "compose_service_mismatch"
    if compose_project != ALLOWED_COMPOSE_PROJECT:
        return False, "compose_project_mismatch"
    return True, "docker_target_valid"


def security_control_summary(container: dict[str, Any]) -> dict[str, Any]:
    secopts = [str(x).lower() for x in (container.get("security_opt") or [])]
    caps = [str(x) for x in (container.get("cap_drop") or [])]
    user = str(container.get("user") or "")
    return {
        "runAsNonRoot": user not in ("", "0", "root", "0:0"),
        "readOnlyRootFilesystem": bool(container.get("readonly_rootfs")),
        "capabilitiesDropAll": caps == ["ALL"],
        "noNewPrivileges": any(x == "no-new-privileges:true" or x == "no-new-privileges" for x in secopts),
        "seccompProfile": next((x for x in secopts if x.startswith("seccomp")), "docker-default-or-unset"),
        "memoryLimit": container.get("memory"),
        "cpuLimitNano": container.get("nano_cpus"),
        "pidsLimit": container.get("pids_limit"),
    }


def planned_response(alert: dict[str, Any]) -> dict[str, Any]:
    """Return a dry-run plan. No destructive action is performed."""
    container = inspect_container()
    engine = docker_engine_identity()
    engine_ok, engine_detail = verify_engine_identity(engine)
    fresh_ok, fresh_detail = validate_alert_freshness(alert)
    target_ok, target_detail = validate_target(alert, container, require_exact_container_id=False,
                                               expected_image_digest=os.environ.get("SCS_DOCKER_SANDBOX_IMAGE_ID", ""))
    ok = bool(engine_ok and fresh_ok and target_ok)
    detail = target_detail
    if not engine_ok:
        detail = engine_detail
    elif not fresh_ok:
        detail = fresh_detail
    return {
        "time": _utc_now(),
        "engine": "docker",
        "engine_identity": {
            "ok": engine_ok,
            "detail": engine_detail,
            "context": engine.get("context"),
            "engine_id": engine.get("engine_id"),
            "server_name": engine.get("server_name"),
            "server_address": engine.get("server_address"),
        },
        "alert_freshness": {"ok": fresh_ok, "detail": fresh_detail},
        "dry_run": True,
        "destructive_action_performed": False,
        "target_validation": {"ok": target_ok, "detail": target_detail},
        "container": {k: container.get(k) for k in ("name", "id_short", "image", "image_id", "running", "status", "health", "labels")},
        "security_controls": security_control_summary(container) if container.get("available") else None,
        "planned_action": "restart_or_recreate_sandbox_container" if ok else "no_action",
        "note": "Automated destructive response disabled until live validation is approved.",
        "validation_ok": ok,
        "validation_detail": detail,
    }
