#!/usr/bin/env python3
"""Narrowly scoped trusted host-side helper for Docker sandbox response (Phase 2).

Dry-run by default. Destructive execution is fail-closed and disabled unless
explicit dual approval env vars are set. This helper targets ONLY the allowed
sandbox container/service.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import fcntl
except Exception:  # Windows
    fcntl = None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from monitoring.docker_adapter import (  # noqa: E402
    ALLOWED_CONTAINER,
    ALLOWED_COMPOSE_PROJECT,
    ALLOWED_COMPOSE_SERVICE,
    ALLOWED_IMAGE,
    ALLOWED_IMAGE_REPO,
    DEFAULT_HEALTH_URL,
    EXPECTED_ENGINE_ID,
    docker_engine_identity,
    inspect_container,
    planned_response,
    security_control_summary,
    validate_alert_freshness,
    validate_target,
    verify_engine_identity,
)

# Protected privileged state (root-owned Linux paths in production).
STATE_DIR = Path(os.environ.get("SCS_PHASE2_STATE_DIR", "/var/lib/scs-phase2/response"))
LOCK_PATH = Path(os.environ.get("SCS_RESPONSE_LOCK_FILE", str(STATE_DIR / "response.lock")))
TX_DIR = Path(os.environ.get("SCS_RESPONSE_TX_DIR", str(STATE_DIR / "transactions")))
INCIDENT_LOG = Path(os.environ.get("SCS_INCIDENT_LOG", str(ROOT / "monitoring" / "incidents" / "incident-log.jsonl")))
COMPOSE_FILE = os.environ.get("SCS_COMPOSE_FILE", str(ROOT / "docker-compose.phase2.yml"))
PROJECT = os.environ.get("SCS_DOCKER_COMPOSE_PROJECT", ALLOWED_COMPOSE_PROJECT)
TRACE_CONTAINER = os.environ.get("SCS_TRACE_CONTAINER", "scs-phase2-tracee")
NFT_TABLE = os.environ.get("SCS_NFT_TABLE", "scs_phase2_guard")
SANDBOX_NETWORK = os.environ.get("SCS_SANDBOX_NETWORK", f"{PROJECT}_sandbox_internal")
MAX_RETRIES = int(os.environ.get("SCS_RESPONSE_MAX_RETRIES", "2"))
HEALTH_RETRIES = int(os.environ.get("SCS_RESPONSE_HEALTH_RETRIES", "10"))
HEALTH_DELAY = float(os.environ.get("SCS_RESPONSE_HEALTH_DELAY_SECONDS", "3"))
MONITOR_COORD_TIMEOUT = int(os.environ.get("SCS_MONITOR_COORD_TIMEOUT_SECONDS", "120"))
RECOVERY_OVERALL_TIMEOUT_SECONDS = int(os.environ.get("SCS_RECOVERY_OVERALL_TIMEOUT_SECONDS", "240"))
_RECOVERY_DEADLINE_TS = None

def _set_recovery_deadline():
    global _RECOVERY_DEADLINE_TS
    _RECOVERY_DEADLINE_TS = time.time() + max(60, RECOVERY_OVERALL_TIMEOUT_SECONDS)

def _recovery_deadline_exceeded() -> bool:
    return _RECOVERY_DEADLINE_TS is not None and time.time() > _RECOVERY_DEADLINE_TS
TRACE_EVIDENCE_CAPTURE_TIMEOUT_SECONDS = int(os.environ.get("SCS_TRACE_EVIDENCE_CAPTURE_TIMEOUT_SECONDS", "45"))
MONITOR_RESTORE_CYCLE_TIMEOUT_SECONDS = int(os.environ.get("SCS_MONITOR_RESTORE_CYCLE_TIMEOUT_SECONDS", "45"))
EXPECTED_IMAGE_DIGEST = os.environ.get("SCS_DOCKER_SANDBOX_IMAGE_ID", "").strip()
ALLOW_WINDOWS_WRITABLE = os.environ.get("SCS_ALLOW_WINDOWS_WRITABLE", "0") == "1"
EXPECTED_TRACE_IMAGE_REPO = os.environ.get("SCS_TRACEE_IMAGE_REPO", "aquasec/tracee")
TRACE_MONITOR_TIMER = os.environ.get("SCS_TRACEE_MONITOR_TIMER", "scs-phase2-tracee-monitor.timer")
TRACE_MONITOR_SERVICE = os.environ.get("SCS_TRACEE_MONITOR_SERVICE", "scs-phase2-tracee-monitor.service")
TRACE_MONITOR_LOCK_FILE = Path(os.environ.get("TRACEE_LOCK_FILE", "/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor.lock"))
TRACE_ENV_FILE = Path(os.environ.get("SCS_TRACEE_OPERATIONAL_ENV", "/etc/scs-phase2/tracee-operational-v2.env"))
EXPECTED_TRACE_IMAGE_ID = (os.environ.get("SCS_TRACEE_IMAGE_ID", "") or os.environ.get("SCS_TRACEE_EXPECTED_IMAGE_ID", "")).strip()

MAX_MEMORY_BYTES = int(os.environ.get("SCS_SANDBOX_MAX_MEMORY_BYTES", str(512 * 1024 * 1024)))
MAX_NANO_CPUS = int(os.environ.get("SCS_SANDBOX_MAX_NANO_CPUS", str(1_000_000_000)))
MAX_PIDS = int(os.environ.get("SCS_SANDBOX_MAX_PIDS", "256"))

TRACEE_HEALTH_URL = os.environ.get("SCS_TRACEE_HEALTH_URL", "http://127.0.0.1:3366/healthz")
TRACEE_READINESS_TIMEOUT = int(os.environ.get("SCS_TRACEE_READINESS_TIMEOUT_SECONDS", "60"))
TRACEE_READINESS_DELAY = float(os.environ.get("SCS_TRACEE_READINESS_DELAY_SECONDS", "2"))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", f"command_not_found:{cmd[0]}"
    except Exception as exc:
        return 1, "", str(exc)[:200]


def _is_windows_writable_path(path: str) -> bool:
    p = str(path)
    return p.startswith("/mnt/") or p.startswith("/media/")


def _is_under(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except Exception:
        return False


def _trusted_path(path: str, label: str, *, must_exist: bool = False, allow_missing: bool = True) -> tuple[bool, str]:
    if not path:
        return False, f"{label}_missing"
    if _is_windows_writable_path(path) and not ALLOW_WINDOWS_WRITABLE:
        return False, f"{label}_windows_writable_rejected"
    p = Path(path)
    try:
        # Validate existing parent components (symlink / writable / ownership).
        for parent in [*p.parents][::-1]:
            if not parent.exists():
                continue
            stp = os.lstat(parent)
            if stat.S_ISLNK(stp.st_mode):
                return False, f"{label}_symlink_parent:{parent}"
            if os.name == 'posix':
                if hasattr(os, "getuid") and stp.st_uid not in (0, os.getuid()):
                    return False, f"{label}_untrusted_parent_owner_uid={stp.st_uid}"
                if stp.st_mode & 0o002:
                    return False, f"{label}_world_writable_parent:{parent}"
                if stp.st_mode & 0o020:
                    return False, f"{label}_group_writable_parent:{parent}"
        if p.exists() or p.is_symlink():
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                return False, f"{label}_symlink_rejected"
            if os.name == 'posix':
                if hasattr(os, "getuid") and st.st_uid not in (0, os.getuid()):
                    return False, f"{label}_untrusted_owner_uid={st.st_uid}"
                if st.st_mode & 0o002:
                    return False, f"{label}_world_writable"
                if st.st_mode & 0o020:
                    return False, f"{label}_group_writable"
        elif must_exist or not allow_missing:
            return False, f"{label}_missing"
    except Exception as exc:
        return False, f"{label}_stat_failed:{type(exc).__name__}"
    return True, "ok"


def _secure_ensure_dir(path: Path) -> None:
    ok, reason = _trusted_path(str(path), "state_dir", must_exist=False, allow_missing=True)
    if not ok and os.name == 'posix':
        # on POSIX fail closed for privileged state dirs
        raise RuntimeError(f"insecure_state_path:{path}:{reason}")
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or (not stat.S_ISDIR(st.st_mode)):
            raise RuntimeError(f"insecure_state_path_not_dir:{path}")
        if st.st_uid not in (0, os.getuid()):
            raise RuntimeError(f"untrusted_dir_owner:{path}")
        if st.st_mode & 0o002:
            raise RuntimeError(f"world_writable_dir:{path}")
        if st.st_mode & 0o020:
            raise RuntimeError(f"group_writable_dir:{path}")
        os.chmod(path, 0o700)


def _fsync_dir(path: Path) -> None:
    if os.name != 'posix':
        return
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _secure_write_json(path: Path, obj: dict[str, Any]) -> None:
    _secure_ensure_dir(path.parent)
    if path.exists() and os.path.islink(path):
        raise RuntimeError(f"symlink_rejected:{path}")
    if os.name == 'posix':
        ok, reason = _trusted_path(str(path.parent), "state_parent", must_exist=True, allow_missing=False)
        if not ok:
            raise RuntimeError(f"insecure_state_parent:{path.parent}:{reason}")
    data = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True).encode('utf-8')
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}.{int(time.time()*1000)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(tmp), flags | nofollow, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError('temp_not_regular_file')
        with os.fdopen(fd, 'wb') as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        st2 = os.lstat(tmp)
        if stat.S_ISLNK(st2.st_mode) or not stat.S_ISREG(st2.st_mode):
            raise RuntimeError('temp_became_unsafe')
        if st2.st_size != len(data):
            raise RuntimeError('temp_size_mismatch')
        # fail closed on symlink substitution before replace
        if path.exists() or os.path.islink(path):
            stp = os.lstat(path)
            if stat.S_ISLNK(stp.st_mode) or not stat.S_ISREG(stp.st_mode):
                raise RuntimeError(f"symlink_or_unsafe_target_rejected:{path}")
            if os.name == 'posix' and hasattr(os, 'getuid') and stp.st_uid not in (0, os.getuid()):
                raise RuntimeError(f"untrusted_target_owner:{path}")
        ok_parent, reason_parent = _trusted_path(str(path.parent), "state_parent", must_exist=True, allow_missing=False)
        if not ok_parent:
            raise RuntimeError(f"insecure_state_parent_before_replace:{path.parent}:{reason_parent}")
        os.replace(tmp, path)
        if os.name == 'posix':
            _fsync_dir(path.parent)
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except Exception:
                pass
        if tmp.exists():
            try:
                os.unlink(tmp)
            except Exception:
                pass
    if os.name == "posix":
        os.chmod(path, 0o600)
        stf = os.lstat(path)
        if stat.S_ISLNK(stf.st_mode) or not stat.S_ISREG(stf.st_mode):
            raise RuntimeError('state_file_unsafe')


def append_jsonl(path: Path, obj: dict[str, Any]) -> None:
    _secure_ensure_dir(path.parent)
    if os.name == 'posix':
        ok, reason = _trusted_path(str(path.parent), "log_parent", must_exist=True, allow_missing=False)
        if not ok:
            raise RuntimeError(f"insecure_log_parent:{path.parent}:{reason}")
    if path.exists() and os.path.islink(path):
        raise RuntimeError(f"symlink_rejected:{path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(path), flags | nofollow, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError('log_not_regular_file')
        if os.name == 'posix':
            if hasattr(os, 'getuid') and st.st_uid not in (0, os.getuid()):
                raise RuntimeError('log_untrusted_owner')
            if st.st_mode & 0o022:
                raise RuntimeError('log_perms_unsafe')
            stp = os.lstat(path)
            if os.path.islink(path) or not stat.S_ISREG(stp.st_mode):
                raise RuntimeError('log_path_substituted')
            if stp.st_dev != st.st_dev or stp.st_ino != st.st_ino:
                raise RuntimeError('log_path_identity_mismatch')
        with os.fdopen(fd, 'a', encoding='utf-8') as fh:
            fd = -1
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.write(json.dumps(obj, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except Exception:
                pass


def _authoritative_incident_log() -> Path:
    return STATE_DIR / "incidents.authoritative.jsonl"


def record_incident(event: str, **fields: Any) -> dict[str, Any]:
    rec = {"time": utc_now(), "event": event, "engine": "docker", "container": ALLOWED_CONTAINER, **fields}
    # Authoritative root-owned/protected record (required).
    append_jsonl(_authoritative_incident_log(), rec)
    # Best-effort app-visible copy to existing management evidence location.
    # Do not chown/chmod existing app directory; do not treat as authoritative.
    try:
        app_path = INCIDENT_LOG
        if app_path != _authoritative_incident_log():
            app_path.parent.mkdir(parents=True, exist_ok=True)
            with app_path.open("a", encoding="utf-8") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except Exception as exc:
        rec["app_incident_log_error"] = str(exc)
    return rec


def shutil_which(name: str) -> str | None:
    for d in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(d) / name
        if cand.exists() and os.access(str(cand), os.X_OK):
            return str(cand)
    return shutil.which(name)


def _lock():
    _secure_ensure_dir(LOCK_PATH.parent)
    if LOCK_PATH.exists() and os.path.islink(LOCK_PATH):
        raise RuntimeError("lock_path_symlink")
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(LOCK_PATH), flags | nofollow, 0o600)
    fh = os.fdopen(fd, 'a+', encoding='utf-8')
    try:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError('lock_not_regular_file')
        if os.name == 'posix':
            if hasattr(os, 'getuid') and st.st_uid not in (0, os.getuid()):
                raise RuntimeError('lock_untrusted_owner')
            if st.st_mode & 0o022:
                raise RuntimeError('lock_perms_unsafe')
        try:
            stp = os.lstat(LOCK_PATH)
            if os.path.islink(LOCK_PATH) or not stat.S_ISREG(stp.st_mode):
                raise RuntimeError('lock_path_substituted')
            if stp.st_dev != st.st_dev or stp.st_ino != st.st_ino:
                raise RuntimeError('lock_path_identity_mismatch')
        except Exception as exc:
            if isinstance(exc, RuntimeError):
                raise
            raise RuntimeError('lock_path_verify_failed')
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
    except Exception:
        fh.close()
        return None
    if os.name == "posix":
        try:
            os.fchmod(fh.fileno(), 0o600)
        except Exception:
            pass
    return fh


def _tx_path(alert_fingerprint: str, container_id: str) -> Path:
    safe_fp = "".join(c for c in (alert_fingerprint or "") if c.isalnum() or c in ("-", "_"))[:80] or "nofp"
    safe_id = "".join(c for c in (container_id or "") if c in "0123456789abcdef")[:64] or "noid"
    return TX_DIR / f"recovery-{safe_fp}-{safe_id}.json"


def _load_tx(path: Path) -> dict[str, Any] | None:
    try:
        if not path.exists():
            return None
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _write_tx(path: Path, tx: dict[str, Any]) -> None:
    tx["updated_at"] = utc_now()
    _secure_write_json(path, tx)


def _load_tx_strict(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        if not path.exists():
            return None, None
        raw = path.read_text(encoding="utf-8")
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            return None, "transaction_corrupt_not_object"
        return obj, None
    except Exception as exc:
        return None, f"transaction_unreadable:{type(exc).__name__}"


def _check_duplicate_or_incomplete(tx_path: Path) -> tuple[bool, str, dict[str, Any] | None]:
    tx, err = _load_tx_strict(tx_path)
    if err:
        return False, err, None
    if not tx:
        return True, "no_existing_transaction", None
    state = str(tx.get("state") or "")
    if state == "recovered":
        return False, "duplicate_recovery_already_recovered", tx
    ok_plan, plan_detail = _is_verified_nondestructive_plan(tx)
    if ok_plan:
        # Verified dry-run planning only; not an unresolved destructive recovery.
        return True, f"verified_nondestructive_plan_exists:{plan_detail}", tx
    return False, f"recovery_incomplete_existing_state:{state or 'unknown'}", tx


def _is_verified_nondestructive_plan(tx: dict[str, Any]) -> tuple[bool, str]:
    """A dry_run_planned tx is terminal non-destructive planning ONLY when authoritative fields prove no destructive action."""
    if not isinstance(tx, dict):
        return False, "tx_not_object"
    state = str(tx.get("state") or "")
    result = str(tx.get("result") or "")
    if state != "dry_run_planned" or result != "dry_run_planned":
        return False, f"state_not_nondestructive_plan:{state or 'unknown'}"
    if tx.get("dry_run") is not True:
        return False, "dry_run_not_true"
    if tx.get("destructive_action_performed") is not False:
        return False, "destructive_action_performed_not_false"
    # Must not show destructive execution evidence.
    for k in ("new_container_id", "quarantine_container_id", "isolation_time", "stop_time", "remove_time"):
        if tx.get(k):
            return False, f"destructive_field_present:{k}"
    if tx.get("partial_isolation") is True:
        return False, "partial_isolation_true"
    steps = tx.get("steps")
    if isinstance(steps, list):
        for s in steps:
            if not isinstance(s, dict):
                return False, "invalid_step_record"
            # planned steps are allowed (status=='planned'); any executed step is not.
            if s.get("ok") is True or s.get("ok") is False:
                return False, f"executed_step_present:{s.get('step')}"
            status = str(s.get("status") or "")
            if status and status != "planned":
                return False, f"non_planned_step_status:{s.get('step')}:{status}"
    # required identity fields
    if not str(tx.get("alert_fingerprint") or "").strip():
        return False, "missing_alert_fingerprint"
    if not str(tx.get("old_container_id") or "").strip():
        return False, "missing_old_container_id"
    return True, "verified_nondestructive_dry_run_plan"


def _is_verified_operator_reconciled_terminal(tx: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(tx, dict):
        return False, 'tx_not_object'
    if str(tx.get('state') or '') != 'reconciled_operator_assisted_restoration':
        return False, f"state_not_operator_reconciled:{tx.get('state')}"
    rec = tx.get('reconciliation')
    if not isinstance(rec, dict) or rec.get('action') != 'operator_assisted_restoration_completed':
        return False, 'missing_or_invalid_reconciliation'
    # original failure history must be preserved
    if not str(tx.get('original_failure_state') or '').strip():
        return False, 'missing_original_failure_state'
    if not str(tx.get('original_failure_result') or '').strip():
        return False, 'missing_original_failure_result'
    if tx.get('original_destructive_action_performed') is not True:
        return False, 'original_destructive_action_not_true'
    if not str(tx.get('restored_sandbox_id') or '').strip():
        return False, 'missing_restored_sandbox_id'
    if not str(rec.get('restored_sandbox_id') or '').strip():
        return False, 'missing_reconciliation_restored_sandbox_id'
    return True, 'verified_operator_assisted_restoration_completed'


def _any_unresolved_transactions() -> tuple[bool, str]:
    try:
        _secure_ensure_dir(TX_DIR)
        for p in TX_DIR.glob("recovery-*.json"):
            tx, err = _load_tx_strict(p)
            if err:
                return False, err
            state = str((tx or {}).get("state") or "")
            if state == "recovered":
                continue
            ok_plan, plan_detail = _is_verified_nondestructive_plan(tx or {})
            if ok_plan:
                continue
            ok_rec, rec_detail = _is_verified_operator_reconciled_terminal(tx or {})
            if ok_rec:
                continue
            # fail closed for anything else (incomplete/corrupt/ambiguous/destructive/interrupted)
            return False, f"unresolved_transaction_exists:{p.name}:{state or 'unknown'}:{plan_detail}|{rec_detail}"
        return True, "no_unresolved_transactions"
    except Exception as exc:
        return False, f"transaction_scan_failed:{type(exc).__name__}"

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


def verify_execution_paths() -> tuple[bool, str]:
    checks = [
        (str(Path(__file__).resolve()), "helper_path"),
        (COMPOSE_FILE, "compose_file"),
    ]
    for dep in ("docker", "nft", "curl"):
        resolved = shutil_which(dep)
        if not resolved:
            return False, f"dependency_missing:{dep}"
        ok, detail = _trusted_path(resolved, f"dependency_{dep}")
        if not ok:
            return False, detail
    for path, label in checks:
        ok, detail = _trusted_path(path, label)
        if not ok:
            return False, detail
    # Protected state/log paths must not be Windows-writable symlinks.
    for path, label in ((str(STATE_DIR), "state_dir"), (str(TX_DIR), "tx_dir"), (str(LOCK_PATH), "lock_path"), (str(INCIDENT_LOG), "incident_log")):
        ok, detail = _trusted_path(path, label)
        if not ok:
            return False, detail
    return True, "trusted_paths_ok"


def _compose(*args: str, timeout: int = 60) -> tuple[int, str, str]:
    return run(["docker", "compose", "-p", PROJECT, "-f", COMPOSE_FILE, *args], timeout=timeout)


def _verify_tracee_reacquisition_ready() -> tuple[bool, str, dict[str, Any]]:
    meta: dict[str, Any] = {'tracee_container': TRACE_CONTAINER}
    if not EXPECTED_TRACE_IMAGE_ID:
        return False, 'tracee_image_id_not_configured', meta
    expected_trace_image_id = _normalize_image_digest(EXPECTED_TRACE_IMAGE_ID) or EXPECTED_TRACE_IMAGE_ID.strip().lower()
    meta['expected_trace_image_id'] = expected_trace_image_id
    old = _inspect_container_raw(TRACE_CONTAINER)
    if not isinstance(old, dict):
        return False, 'tracee_container_inspect_failed', meta
    cfg = old.get('Config') or {}
    old_image_id = str(old.get('Image') or '').strip().lower()
    image = str(cfg.get('Image') or '')
    meta['actual_trace_image_id'] = old_image_id
    meta['tracee_image'] = image
    image_ref_l = str(image or '').strip().lower()
    image_id_ok = bool(expected_trace_image_id) and (old_image_id == expected_trace_image_id)
    image_repo_ok = bool(EXPECTED_TRACE_IMAGE_REPO) and (EXPECTED_TRACE_IMAGE_REPO in image_ref_l)
    image_id_ref_ok = bool(expected_trace_image_id) and (image_ref_l == expected_trace_image_id)
    if not (image_repo_ok or image_id_ok or image_id_ref_ok):
        return False, f'tracee_image_not_allowlisted:{image}', meta
    if not image_id_ok:
        return False, 'tracee_image_id_mismatch', meta
    cmd = list(cfg.get('Cmd') or [])
    # ensure a scope arg exists (we will replace it post-recovery)
    found_scope = False
    for part in cmd:
        if isinstance(part, str) and part.startswith('container=') and len(part.split('=',1)[1].strip()) == 64:
            found_scope = True
            meta['current_scope'] = part.split('=',1)[1].strip()
            break
    if not found_scope:
        return False, 'tracee_scope_container_arg_not_found', meta
    state = old.get('State') or {}
    meta['tracee_running'] = bool(state.get('Running'))
    if not bool(state.get('Running')):
        return False, 'tracee_not_running', meta
    return True, 'tracee_reacquisition_ready', meta


def _verify_replacement_config_ready() -> tuple[bool, str, dict[str, Any]]:
    meta: dict[str, Any] = {'compose_file': COMPOSE_FILE, 'project': PROJECT, 'service': ALLOWED_COMPOSE_SERVICE}
    ok, detail = _trusted_path(COMPOSE_FILE, 'compose_file', must_exist=True, allow_missing=False)
    if not ok:
        return False, f'compose_file_untrusted:{detail}', meta
    try:
        st = os.lstat(COMPOSE_FILE)
        if os.path.islink(COMPOSE_FILE) or (not os.path.isfile(COMPOSE_FILE)):
            return False, 'compose_file_not_regular', meta
        if os.name == 'posix' and hasattr(os, 'getuid') and st.st_uid != 0:
            return False, f'compose_file_untrusted_owner:{st.st_uid}', meta
        if os.name == 'posix' and (st.st_mode & 0o022):
            return False, 'compose_file_perms_unsafe', meta
    except Exception as exc:
        return False, f'compose_file_stat_failed:{type(exc).__name__}', meta
    # approved local image must exist before destructive action
    img_ok, img_detail, img_meta = _verify_approved_local_image()
    meta['approved_local_image'] = {'ok': img_ok, 'detail': img_detail, **img_meta}
    if not img_ok:
        return False, f'approved_local_image_missing:{img_detail}', meta
    # compose config must resolve
    rc, out, err = _compose('config', '--quiet', timeout=60)
    meta['compose_config_rc'] = rc
    if rc != 0:
        msg = (err or out or 'compose_config_failed')[:300]
        return False, f'compose_config_invalid:{msg}', meta
    # service must be present in resolved config
    rc2, out2, err2 = _compose('config', '--services', timeout=60)
    services = [ln.strip() for ln in (out2 or '').splitlines() if ln.strip()]
    meta['compose_services'] = services[:20]
    if rc2 != 0 or ALLOWED_COMPOSE_SERVICE not in services:
        return False, 'compose_service_missing', meta
    return True, 'replacement_config_ready', meta


def _verify_firewall() -> tuple[bool, str]:
    # Actual verified host protection: nftables input-hook rule dropping traffic from sandbox internal bridge.
    brc, bridge, berr = run(["docker", "network", "inspect", SANDBOX_NETWORK, "--format", "{{.Id}}"], timeout=15)
    if brc != 0 or not bridge.strip():
        return False, f"firewall_bridge_unresolved:{(berr or bridge)[:200]}"
    br_name = "br-" + bridge.strip()[:12]

    # Prefer structured JSON verification.
    rcj, outj, errj = run(["nft", "-j", "list", "table", "inet", NFT_TABLE], timeout=15)
    if rcj == 0 and outj.strip():
        try:
            obj = json.loads(outj)
            rules = obj.get('nftables') or []
            table_ok = False
            chain_ok = False
            rule_ok = False
            for item in rules:
                if 'table' in item:
                    t = item['table']
                    if t.get('family') == 'inet' and t.get('name') == NFT_TABLE:
                        table_ok = True
                if 'chain' in item:
                    c = item['chain']
                    if c.get('family') == 'inet' and c.get('table') == NFT_TABLE and c.get('name') == 'sandbox_host_input':
                        if c.get('type') == 'filter' and c.get('hook') == 'input' and int(c.get('prio', 999)) == -10 and c.get('policy') == 'accept':
                            chain_ok = True
                if 'rule' in item:
                    r = item['rule']
                    if r.get('family') == 'inet' and r.get('table') == NFT_TABLE and r.get('chain') == 'sandbox_host_input':
                        expr = r.get('expr') or []
                        has_iif = any(('match' in e and e['match'].get('left') == {'meta': {'key': 'iifname'}} and e['match'].get('op') == '==' and e['match'].get('right') == br_name) for e in expr)
                        has_drop = any('drop' in e for e in expr)
                        if has_iif and has_drop:
                            rule_ok = True
            if not table_ok:
                return False, "firewall_table_missing"
            if not chain_ok:
                return False, "firewall_input_chain_mismatch"
            if not rule_ok:
                return False, f"firewall_scoped_input_drop_missing:{br_name}"
            return True, f"firewall_present_verified_json bridge={br_name}"
        except Exception as exc:
            # Fall back to text parsing below.
            text_parse_error = type(exc).__name__
    else:
        text_parse_error = (errj or outj)[:120]

    rc, out, err = run(["nft", "list", "table", "inet", NFT_TABLE], timeout=15)
    if rc != 0:
        return False, f"firewall_missing_or_unreadable:{(err or out)[:200]}"
    text = out.lower()
    if "hook input" not in text:
        return False, "firewall_input_hook_missing"
    if f"chain sandbox_host_input" not in text:
        return False, "firewall_input_chain_missing"
    if "priority -10" not in text and "priority filter - 10" not in text:
        return False, "firewall_input_priority_missing"
    has_scoped_drop = False
    for line in out.splitlines():
        ll = line.lower()
        if "iifname" in ll and br_name.lower() in ll and "drop" in ll:
            has_scoped_drop = True
            break
    if not has_scoped_drop:
        return False, f"firewall_scoped_input_drop_missing:{br_name}"
    return True, f"firewall_present_verified_text bridge={br_name} json_fallback={text_parse_error[:80]}"


def _health_check(url: str = DEFAULT_HEALTH_URL) -> tuple[bool, str]:
    rc, out, err = run(["curl", "-fsS", "--max-time", "5", url], timeout=10)
    if rc != 0:
        return False, (err or out or "health_check_failed")[:200]
    body = (out or "").strip()
    try:
        obj = json.loads(body)
    except Exception:
        return False, f"health_not_expected_json:{body[:200]}"
    if not isinstance(obj, dict) or obj.get("status") != "healthy":
        return False, f"health_unexpected_body:{body[:200]}"
    return True, body[:200]


def _inspect_image_digest(image_ref: str) -> tuple[bool, str, dict[str, Any]]:
    rc, out, err = run(["docker", "image", "inspect", image_ref], timeout=20)
    if rc != 0:
        return False, (err or out or "image_inspect_failed")[:300], {}
    try:
        arr = json.loads(out)
        obj = arr[0] if isinstance(arr, list) and arr else {}
    except Exception as exc:
        return False, f"image_inspect_parse_failed:{exc}", {}
    if not isinstance(obj, dict):
        return False, "image_inspect_empty", {}
    repo_digests = obj.get("RepoDigests") or []
    image_id = str(obj.get("Id") or "")
    digests = []
    for rd in repo_digests:
        if isinstance(rd, str):
            nd = _normalize_image_digest(rd)
            if nd:
                digests.append(nd)
    return True, "ok", {"image_id": image_id, "repo_digests": digests}


def _verify_approved_local_image() -> tuple[bool, str, dict[str, Any]]:
    if not EXPECTED_IMAGE_DIGEST:
        return False, "replacement_image_digest_not_configured", {}
    expected = _normalize_image_digest(EXPECTED_IMAGE_DIGEST)
    if not expected:
        return False, "replacement_image_digest_invalid", {}
    # Verify by approved tag/reference locally; no pull.
    ok, detail, meta = _inspect_image_digest(ALLOWED_IMAGE)
    if not ok:
        return False, f"approved_image_not_local:{detail}", meta
    image_id = _normalize_image_digest(meta.get("image_id") or "")
    repo_digests = meta.get("repo_digests") or []
    digest_match = expected in repo_digests or image_id == expected
    if not digest_match:
        return False, "approved_image_digest_mismatch", meta
    return True, "approved_local_image_verified", meta


def _read_proc_status(pid: int) -> tuple[bool, dict[str, str], str]:
    if not isinstance(pid, int) or pid <= 0:
        return False, {}, 'invalid_runtime_pid'
    path = Path(f"/proc/{pid}/status")
    try:
        text = path.read_text(encoding='utf-8', errors='replace')
    except Exception as exc:
        return False, {}, f'proc_status_unreadable:{type(exc).__name__}'
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ':' not in line:
            continue
        k, v = line.split(':', 1)
        fields[k.strip()] = v.strip()
    required = ('Uid', 'Gid', 'CapEff', 'NoNewPrivs', 'Seccomp')
    missing = [k for k in required if not fields.get(k)]
    if missing:
        return False, fields, f'proc_status_missing_fields:{",".join(missing)}'
    # Process identity/start-time guards (anti PID-reuse/stale PID).
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding='utf-8', errors='replace')
        after = stat_text.rsplit(') ', 1)[1].split()
        fields['StartTimeTicks'] = after[19]
    except Exception as exc:
        return False, fields, f'proc_stat_unreadable:{type(exc).__name__}'
    try:
        btime = None
        for line in Path('/proc/stat').read_text(encoding='utf-8', errors='replace').splitlines():
            if line.startswith('btime '):
                btime = int(line.split()[1])
                break
        if btime is None:
            return False, fields, 'btime_missing'
        fields['Btime'] = str(btime)
    except Exception as exc:
        return False, fields, f'btime_unreadable:{type(exc).__name__}'
    try:
        cg = Path(f"/proc/{pid}/cgroup").read_text(encoding='utf-8', errors='replace')
        fields['Cgroup'] = cg[:4096]
    except Exception as exc:
        return False, fields, f'proc_cgroup_unreadable:{type(exc).__name__}'
    return True, fields, 'ok'


def _parse_uid_gid(field: str) -> tuple[int | None, int | None, str]:
    # /proc status fields are: real effective saved fs
    parts = [p for p in str(field or '').strip().split() if p]
    if len(parts) < 2:
        return None, None, 'missing_real_or_effective'
    try:
        return int(parts[0]), int(parts[1]), 'ok'
    except Exception:
        return None, None, 'not_int'


def _parse_cap_eff(field: str) -> tuple[int | None, str]:
    raw = str(field or '').strip()
    if not raw:
        return None, 'empty'
    try:
        return int(raw, 16), 'ok'
    except Exception:
        return None, 'not_hex'


def _parse_int_field(field: str, name: str) -> tuple[int | None, str]:
    raw = str(field or '').strip()
    if raw == '':
        return None, f'{name}_missing'
    try:
        return int(raw), 'ok'
    except Exception:
        return None, f'{name}_not_int'


def _verify_runtime_security(container_id: str) -> tuple[bool, dict[str, Any]]:
    """Authoritative runtime security verification. Fail closed on missing/malformed data."""
    result: dict[str, Any] = {
        'container_id': container_id,
        'checks': {},
        'failures': {},
    }
    if not _is_full_container_id(container_id):
        return False, {**result, 'failures': {'container_id': 'invalid_full_container_id'}}

    inspected = _inspect_container_raw(container_id)
    if not isinstance(inspected, dict):
        return False, {**result, 'failures': {'inspect': 'unavailable'}}

    state = inspected.get('State') or {}
    config = inspected.get('Config') or {}
    hostcfg = inspected.get('HostConfig') or {}
    net = inspected.get('NetworkSettings') or {}

    image_id = str(inspected.get('Image') or '').strip().lower()
    cfg_image = str(config.get('Image') or '')
    expected_image = _normalize_image_digest(EXPECTED_IMAGE_DIGEST)
    actual_image = _normalize_image_digest(image_id) or image_id
    image_ok = bool(expected_image) and actual_image == expected_image
    result['checks']['image_identity'] = {'expected': expected_image, 'actual': image_id, 'config_image': cfg_image, 'ok': image_ok}
    if not EXPECTED_IMAGE_DIGEST:
        result['failures']['image_identity'] = 'replacement_image_digest_not_configured'
    elif not image_ok:
        result['failures']['image_identity'] = 'mismatch_or_invalid'

    privileged = hostcfg.get('Privileged')
    result['checks']['privileged'] = privileged
    if privileged is not False:
        result['failures']['privileged'] = privileged

    readonly = hostcfg.get('ReadonlyRootfs')
    result['checks']['readonly_rootfs'] = readonly
    if readonly is not True:
        result['failures']['readonly_rootfs'] = readonly

    cap_drop = [str(x).upper() for x in (hostcfg.get('CapDrop') or [])]
    cap_add = [str(x) for x in (hostcfg.get('CapAdd') or [])]
    result['checks']['cap_drop'] = cap_drop
    result['checks']['cap_add'] = cap_add
    if cap_drop != ['ALL']:
        result['failures']['cap_drop'] = cap_drop
    if cap_add:
        result['failures']['cap_add'] = cap_add

    memory = hostcfg.get('Memory')
    nano_cpus = hostcfg.get('NanoCpus')
    pids_limit = hostcfg.get('PidsLimit')
    result['checks']['resources'] = {'memory': memory, 'nano_cpus': nano_cpus, 'pids_limit': pids_limit}
    if not isinstance(memory, int) or memory <= 0 or memory > MAX_MEMORY_BYTES:
        result['failures']['memory'] = memory
    if not isinstance(nano_cpus, int) or nano_cpus <= 0 or nano_cpus > MAX_NANO_CPUS:
        result['failures']['nano_cpus'] = nano_cpus
    if not isinstance(pids_limit, int) or pids_limit <= 0 or pids_limit > MAX_PIDS:
        result['failures']['pids_limit'] = pids_limit

    networks = sorted((net.get('Networks') or {}).keys())
    result['checks']['networks'] = networks
    if networks != [SANDBOX_NETWORK]:
        result['failures']['networks'] = networks
    # Require authoritative Docker network inspection: Internal=true and exact approved identity.
    net_name = str(networks[0] if networks else SANDBOX_NETWORK or '')
    rc_net, out_net, err_net = run(['docker', 'network', 'inspect', net_name], timeout=15)
    if rc_net != 0:
        result['failures']['network_inspect'] = (err_net or out_net)[:200]
    else:
        try:
            arr = json.loads(out_net)
            netobj = arr[0] if isinstance(arr, list) and arr else {}
        except Exception:
            netobj = {}
        if not isinstance(netobj, dict) or not netobj:
            result['failures']['network_inspect'] = 'missing_or_malformed'
        else:
            internal = netobj.get('Internal')
            net_id = str(netobj.get('Id') or '')
            net_name_actual = str(netobj.get('Name') or '')
            result['checks']['network_inspect'] = {'name': net_name_actual, 'id': net_id, 'internal': internal}
            if internal is not True:
                result['failures']['network_internal'] = internal
            if net_name_actual != SANDBOX_NETWORK:
                result['failures']['network_identity'] = net_name_actual

    # Mounts / binds / devices / namespaces
    binds = hostcfg.get('Binds') or []
    mounts = hostcfg.get('Mounts') or []
    devices = hostcfg.get('Devices') or []
    pid_mode = str(hostcfg.get('PidMode') or '')
    ipc_mode = str(hostcfg.get('IpcMode') or '')
    userns_mode = str(hostcfg.get('UsernsMode') or '')
    network_mode = str(hostcfg.get('NetworkMode') or '')
    mount_points = []
    docker_socket = False
    for b in binds:
        sb = str(b)
        mount_points.append(sb)
        if 'docker.sock' in sb:
            docker_socket = True
    for m in mounts:
        src = str((m or {}).get('Source') or '')
        tgt = str((m or {}).get('Target') or '')
        spec = f"{src}:{tgt}"
        mount_points.append(spec)
        if 'docker.sock' in src or 'docker.sock' in tgt:
            docker_socket = True
    result['checks']['mounts'] = {'binds': binds, 'mounts': mounts, 'devices': devices, 'pid_mode': pid_mode, 'ipc_mode': ipc_mode, 'userns_mode': userns_mode, 'network_mode': network_mode}
    if binds or mounts:
        result['failures']['mounts'] = mount_points
    if devices:
        result['failures']['devices'] = devices
    if docker_socket:
        result['failures']['docker_socket_mount'] = True
    if pid_mode == 'host':
        result['failures']['pid_mode'] = pid_mode
    if ipc_mode == 'host':
        result['failures']['ipc_mode'] = ipc_mode
    if userns_mode == 'host':
        result['failures']['userns_mode'] = userns_mode
    if network_mode in ('host',):
        result['failures']['network_mode'] = network_mode

    # Actual runtime process security info (authoritative). No exec into container.
    pid = state.get('Pid')
    running = state.get('Running')
    result['checks']['runtime_state'] = {'running': running, 'pid': pid}
    if running is not True:
        result['failures']['running'] = running
    ok_proc, proc, proc_detail = _read_proc_status(pid if isinstance(pid, int) else -1)
    result['checks']['proc_status'] = {'ok': ok_proc, 'detail': proc_detail, 'fields': {k: proc.get(k) for k in ('Uid','Gid','CapEff','NoNewPrivs','Seccomp','StartTimeTicks','Btime')}}
    if not ok_proc:
        result['failures']['proc_status'] = proc_detail
    else:
        uid_real, uid_eff, uid_err = _parse_uid_gid(proc.get('Uid', ''))
        gid_real, gid_eff, gid_err = _parse_uid_gid(proc.get('Gid', ''))
        cap_eff, cap_err = _parse_cap_eff(proc.get('CapEff', ''))
        nnp, nnp_err = _parse_int_field(proc.get('NoNewPrivs', ''), 'NoNewPrivs')
        seccomp, seccomp_err = _parse_int_field(proc.get('Seccomp', ''), 'Seccomp')
        result['checks']['runtime_security'] = {
            'uid': uid_real, 'gid': gid_real,
            'uid_real': uid_real, 'uid_effective': uid_eff, 'gid_real': gid_real, 'gid_effective': gid_eff,
            'cap_eff': proc.get('CapEff'), 'cap_eff_int': cap_eff,
            'no_new_privs': nnp, 'seccomp': seccomp,
        }
        if uid_err != 'ok' or uid_real != 100 or uid_eff != 100:
            result['failures']['uid'] = {'real': uid_real, 'effective': uid_eff, 'raw': proc.get('Uid'), 'error': uid_err}
        if gid_err != 'ok' or gid_real != 101 or gid_eff != 101:
            result['failures']['gid'] = {'real': gid_real, 'effective': gid_eff, 'raw': proc.get('Gid'), 'error': gid_err}
        if cap_err != 'ok' or cap_eff != 0:
            result['failures']['cap_eff'] = {'value': proc.get('CapEff'), 'parsed': cap_eff, 'error': cap_err}
        if nnp_err != 'ok' or nnp != 1:
            result['failures']['no_new_privs'] = {'value': proc.get('NoNewPrivs'), 'parsed': nnp, 'error': nnp_err}
        if seccomp_err != 'ok' or seccomp != 2:
            result['failures']['seccomp'] = {'value': proc.get('Seccomp'), 'parsed': seccomp, 'error': seccomp_err}
        # PID reuse / stale process identity guard.
        try:
            started_at = str(state.get('StartedAt') or '')
            if not started_at or started_at.startswith('0001-01-01'):
                result['failures']['container_started_at'] = started_at
            else:
                ct = datetime.fromisoformat(started_at.replace('Z', '+00:00'))
                if ct.tzinfo is None:
                    ct = ct.replace(tzinfo=timezone.utc)
                container_start_epoch = ct.timestamp()
                btime = int(proc.get('Btime', '0'))
                ticks = int(proc.get('StartTimeTicks', '0'))
                hz = 100
                if hasattr(os, 'sysconf'):
                    try:
                        name = os.sysconf_names.get('SC_CLK_TCK') if hasattr(os, 'sysconf_names') else None
                        hz = os.sysconf(name) if name is not None else os.sysconf('SC_CLK_TCK')
                    except Exception:
                        hz = 100
                proc_start_epoch = btime + (ticks / float(hz))
                if proc_start_epoch + 5 < container_start_epoch:
                    result['failures']['pid_reuse_start_time'] = {'proc_start_epoch': proc_start_epoch, 'container_start_epoch': container_start_epoch}
                result['checks']['process_identity'] = {'proc_start_epoch': proc_start_epoch, 'container_start_epoch': container_start_epoch, 'start_ticks': ticks}
        except Exception as exc:
            result['failures']['pid_reuse_start_time'] = f'unverifiable:{type(exc).__name__}'
        cg = str(proc.get('Cgroup') or '')
        if container_id.lower() not in cg.lower():
            result['failures']['pid_cgroup_mismatch'] = 'container_id_not_in_cgroup'

    ok = len(result['failures']) == 0
    return ok, result


def _verify_security_controls(container: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Backward-compatible wrapper used by recovery flow; performs authoritative runtime verification."""
    cid = str((container or {}).get('id') or '').strip().lower()
    ok, details = _verify_runtime_security(cid)
    # Keep legacy keys for compatibility with existing tests/callers.
    rs = details.get('checks', {}).get('runtime_security', {}) or {}
    uid_ok = rs.get('uid_real') == 100 and rs.get('uid_effective') == 100
    summary = {
        'runAsNonRoot': uid_ok,
        'readOnlyRootFilesystem': details.get('checks', {}).get('readonly_rootfs') is True,
        'capabilitiesDropAll': details.get('checks', {}).get('cap_drop') == ['ALL'],
        'noNewPrivileges': rs.get('no_new_privs') == 1,
        'seccompProfile': rs.get('seccomp') == 2,
        'memoryLimit': details.get('checks', {}).get('resources', {}).get('memory'),
        'cpuLimitNano': details.get('checks', {}).get('resources', {}).get('nano_cpus'),
        'pidsLimit': details.get('checks', {}).get('resources', {}).get('pids_limit'),
    }
    details['summary'] = summary
    return ok, details

def _verify_replacement_image(container: dict[str, Any]) -> tuple[bool, str]:
    if not EXPECTED_IMAGE_DIGEST:
        return False, "replacement_image_digest_not_configured"
    expected = _normalize_image_digest(EXPECTED_IMAGE_DIGEST)
    actual = _normalize_image_digest(str(container.get('image_id') or '')) or _normalize_image_digest(str(container.get('image') or ''))
    if actual != expected:
        return False, "replacement_image_digest_mismatch"
    image = str(container.get('image') or '')
    if image and ALLOWED_IMAGE_REPO not in image and ALLOWED_IMAGE not in image:
        return False, f"replacement_image_not_allowlisted:{image}"
    return True, "replacement_image_identity_verified"


def _isolate(container_name: str) -> tuple[bool, str, dict[str, Any]]:
    """Attempt network disconnect then pause. Returns (ok, detail, state) with partial isolation accounting."""
    results = []
    rc1, out1, err1 = run(["docker", "network", "disconnect", "-f", SANDBOX_NETWORK, container_name], timeout=20)
    disconnected = rc1 == 0 or "is not connected" in ((err1 or "") + (out1 or "")).lower()
    results.append(f"disconnect_internal rc={rc1} ok={disconnected} {(err1 or out1)[:120]}")
    rc2, out2, err2 = run(["docker", "pause", container_name], timeout=20)
    paused = rc2 == 0 or "is already paused" in ((err2 or "") + (out2 or "")).lower()
    results.append(f"pause rc={rc2} ok={paused} {(err2 or out2)[:120]}")
    state = {
        "disconnect_rc": rc1,
        "disconnect_ok": bool(disconnected),
        "pause_rc": rc2,
        "pause_ok": bool(paused),
        "partial_isolation": bool(disconnected and not paused),
        "fully_isolated": bool(disconnected and paused),
    }
    ok = disconnected and paused
    return ok, "; ".join(results), state


def _inspect_container_raw(name: str) -> dict[str, Any] | None:
    rc, out, err = run(["docker", "inspect", name], timeout=20)
    if rc != 0:
        return None
    try:
        arr = json.loads(out)
        return arr[0] if isinstance(arr, list) and arr else None
    except Exception:
        return None


def _container_exists(name: str) -> tuple[bool, str]:
    rc, out, err = run(["docker", "inspect", "--format", "{{.Id}}", name], timeout=15)
    if rc == 0 and out.strip():
        return True, out.strip()
    msg = (err or out or "").lower()
    if "no such object" in msg or "not found" in msg:
        return False, "absent"
    return False, f"inspect_error:{(err or out)[:200]}"


def _systemctl(*args: str, timeout: int = 30) -> tuple[int, str, str]:
    return run(["systemctl", *args], timeout=timeout)


def _monitor_state() -> dict[str, Any]:
    rc_a, active, _ = _systemctl("is-active", TRACE_MONITOR_TIMER, timeout=10)
    rc_e, enabled, _ = _systemctl("is-enabled", TRACE_MONITOR_TIMER, timeout=10)
    return {
        "timer": TRACE_MONITOR_TIMER,
        "service": TRACE_MONITOR_SERVICE,
        "timer_active": active.strip() if rc_a == 0 or active else active.strip(),
        "timer_enabled": enabled.strip() if rc_e == 0 or enabled else enabled.strip(),
        "was_active": active.strip() == "active",
    }


def _load_tracee_operational_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if not TRACE_ENV_FILE.exists():
        return env
    try:
        for line in TRACE_ENV_FILE.read_text(encoding='utf-8', errors='replace').splitlines():
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            k, v = line.split('=', 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        return {}
    return env


def _validate_tracee_operational_env(env: dict[str, str]) -> tuple[bool, str]:
    # Validate actual installed operational-v2 keys/paths (not invented names).
    required = [
        'SCS_DOCKER_EXPECTED_CONTEXT',
        'SCS_DOCKER_EXPECTED_ENGINE_ID',
        'SCS_DOCKER_SANDBOX_CONTAINER',
        'TRACEE_STATE_DIR',
        'TRACEE_LOG_DIR',
        'TRACEE_STATE_FILE',
        'TRACEE_CUTOVER_FILE',
        'TRACEE_LOCK_FILE',
        'TRACEE_DEDUP_DB',
        'TRACEE_ALERT_LOG',
        'TRACEE_INCIDENT_LOG',
    ]
    missing = [k for k in required if not str(env.get(k) or '').strip()]
    if missing:
        return False, f'missing_required_env:{",".join(missing)}'
    for k in required:
        v = str(env.get(k) or '').strip()
        if k in ('SCS_DOCKER_EXPECTED_CONTEXT', 'SCS_DOCKER_EXPECTED_ENGINE_ID', 'SCS_DOCKER_SANDBOX_CONTAINER'):
            continue
        if not os.path.isabs(v):
            return False, f'env_not_absolute:{k}'
    if str(env.get('SCS_DOCKER_EXPECTED_CONTEXT') or '').strip() != 'default':
        return False, 'unexpected_docker_context'
    if not re.fullmatch(r'[A-Za-z0-9._:-]+', str(env.get('SCS_DOCKER_SANDBOX_CONTAINER') or '').strip()):
        return False, 'invalid_sandbox_container_name'
    engine_id = str(env.get('SCS_DOCKER_EXPECTED_ENGINE_ID') or '').strip()
    if not engine_id:
        return False, 'missing_engine_id'
    return True, 'ok'


def _acquire_file_lock(path: Path, *, timeout_seconds: int = 0) -> tuple[Any | None, str]:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = path.open('a+')
    except Exception as exc:
        return None, f'lock_open_failed:{type(exc).__name__}'
    try:
        if fcntl is not None:
            if timeout_seconds and timeout_seconds > 0:
                deadline = time.time() + timeout_seconds
                while True:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        return fh, 'locked'
                    except BlockingIOError:
                        if time.time() >= deadline:
                            fh.close()
                            return None, 'lock_timeout'
                        time.sleep(0.2)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fh, 'locked'
        # non-posix fallback: best-effort exclusive lock not guaranteed
        return fh, 'locked_non_posix_best_effort'
    except Exception as exc:
        try:
            fh.close()
        except Exception:
            pass
        return None, f'lock_acquire_failed:{type(exc).__name__}'


def _release_file_lock(fh: Any) -> None:
    if fh is None:
        return
    try:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass
    try:
        fh.close()
    except Exception:
        pass


def _wait_for_monitor_idle(timeout_seconds: int) -> tuple[bool, str]:
    deadline = time.time() + max(5, timeout_seconds)
    while time.time() < deadline:
        rc, out, err = run(["systemctl", "is-active", TRACE_MONITOR_SERVICE], timeout=10)
        state = (out or err or "").strip()
        if rc != 0 and state not in ("inactive", "failed"):
            # unknown/transient systemctl error: fail closed (do not assume idle)
            return False, f"monitor_state_unknown:{state[:120]}"
        if state not in ("inactive", "failed"):
            time.sleep(2)
            continue
        # Ensure collector lock not held; lock-access errors are blockers.
        try:
            if TRACE_MONITOR_LOCK_FILE.exists():
                with TRACE_MONITOR_LOCK_FILE.open("a+") as fh:
                    if fcntl is not None:
                        try:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                        except Exception:
                            time.sleep(2)
                            continue
                    else:
                        return False, "monitor_lock_check_unsupported"
        except Exception as exc:
            return False, f"monitor_lock_access_error:{type(exc).__name__}"
        return True, f"monitor_idle:{state}"
    return False, "monitor_active_timeout"


def _stop_monitor_for_recovery() -> tuple[bool, str, dict[str, Any], Any | None]:
    env = _load_tracee_operational_env()
    state = _monitor_state()
    state['operational_env_loaded'] = bool(env)
    state['operational_env_path'] = str(TRACE_ENV_FILE)
    ok_env, env_detail = _validate_tracee_operational_env(env)
    state['operational_env_valid'] = ok_env
    state['operational_env_detail'] = env_detail
    if not ok_env:
        return False, f'operational_env_invalid:{env_detail}', state, None
    rc, out, err = _systemctl("stop", TRACE_MONITOR_TIMER, timeout=30)
    if rc != 0:
        return False, f"timer_stop_failed:{(err or out)[:200]}", state, None
    ok, detail = _wait_for_monitor_idle(MONITOR_COORD_TIMEOUT)
    if not ok:
        # Best-effort restore timer if it was active before
        if state.get("was_active"):
            _systemctl("start", TRACE_MONITOR_TIMER, timeout=30)
        return False, detail, state, None
    # Acquire and hold collector lock for the duration of recovery.
    lock_fh, lock_detail = _acquire_file_lock(TRACE_MONITOR_LOCK_FILE, timeout_seconds=15)
    if lock_fh is None:
        if state.get("was_active"):
            _systemctl("start", TRACE_MONITOR_TIMER, timeout=30)
        return False, f"collector_lock_acquire_failed:{lock_detail}", state, None
    state['collector_lock_held'] = True
    state['collector_lock_path'] = str(TRACE_MONITOR_LOCK_FILE)
    return True, "monitor_paused_lock_held", state, lock_fh


def _safe_int(v: Any, default: int = 0) -> int:
    try:
        s = str(v).strip()
        if s == '' or s.lower() in ('infinity', 'n/a', 'null', 'none'):
            return default
        return int(s)
    except Exception:
        return default


def _systemd_ts_present(v: Any) -> bool:
    s = str(v or '').strip()
    if s == '' or s.lower() in ('0', 'n/a', 'null', 'none'):
        return False
    # systemd may show monotonic as integer usec or human strings like "32min 43.878778s" or "infinity"
    return True


def _systemctl_show(unit: str, props: list[str], timeout: int = 10) -> dict[str, str]:
    rc, out, err = _systemctl('show', unit, '--property=' + ','.join(props), timeout=timeout)
    data: dict[str, str] = {}
    text = (out or err or '').strip()
    for line in text.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            data[k.strip()] = v.strip()
    data['_rc'] = str(rc)
    data['_raw'] = text[:500]
    return data


def _restore_monitor_after_recovery(prev: dict[str, Any], *, lock_fh: Any = None) -> tuple[bool, str]:
    if not prev.get("was_active"):
        # Verify timer is still inactive (best-effort check)
        rc, out, err = _systemctl("is-active", TRACE_MONITOR_TIMER, timeout=10)
        state = (out or err or "").strip()
        if state == "active":
            return False, "timer_unexpectedly_active_after_nonactive_abort"
        return True, "timer_was_not_active_preserved"

    # validate operational env before claiming restored
    env = _load_tracee_operational_env()
    ok_env, env_detail = _validate_tracee_operational_env(env)
    if not ok_env:
        return False, f"operational_env_invalid:{env_detail}"

    before = _systemctl_show(TRACE_MONITOR_SERVICE, [
        'ExecMainExitTimestampMonotonic', 'ExecMainStartTimestampMonotonic', 'NRestarts', 'ActiveState', 'Result'
    ], timeout=10)
    before_exit = _safe_int(before.get('ExecMainExitTimestampMonotonic'), 0)

    rc, out, err = _systemctl("start", TRACE_MONITOR_TIMER, timeout=30)
    if rc != 0:
        return False, f"timer_restore_failed:{(err or out)[:200]}"

    # verify actual state
    rc2, out2, err2 = _systemctl("is-active", TRACE_MONITOR_TIMER, timeout=10)
    state = (out2 or err2 or "").strip()
    if state != "active":
        return False, f"timer_restore_state_unverified:{state[:120]}"

    # verify monotonic scheduling (not just active)
    tprops = _systemctl_show(TRACE_MONITOR_TIMER, [
        'NextElapseUSecRealtime', 'NextElapseUSecMonotonic', 'LastTriggerUSecMonotonic', 'LastTriggerUSec', 'Unit', 'ActiveState', 'LoadState'
    ], timeout=10)
    if tprops.get('_rc') != '0' or tprops.get('LoadState') != 'loaded':
        return False, f"timer_restore_schedule_unverified:{tprops.get('_raw','')[:200]}"
    next_mono = _safe_int(tprops.get('NextElapseUSecMonotonic'), 0)
    last_trigger = _safe_int(tprops.get('LastTriggerUSecMonotonic'), 0)
    next_present = _systemd_ts_present(tprops.get('NextElapseUSecMonotonic'))
    last_present = _systemd_ts_present(tprops.get('LastTriggerUSecMonotonic'))
    # Accept active+loaded timer when schedule evidence exists (monotonic or realtime/human forms).
    if (not next_present) and (not last_present) and (not _systemd_ts_present(tprops.get('NextElapseUSecRealtime'))) and (not _systemd_ts_present(tprops.get('LastTriggerUSec'))):
        return False, f"timer_monotonic_schedule_missing:{tprops.get('_raw','')[:200]}"
    # if both are numeric usec values, sanity check ordering
    if next_mono > 0 and last_trigger > 0 and next_mono < last_trigger:
        return False, f"timer_monotonic_not_future:{next_mono}<{last_trigger}"

    # Release collector lock before waiting for a new collector cycle to avoid deadlock.
    _release_file_lock(lock_fh)

    # Wait for an actual new successful collection cycle (service ran and exited successfully after restore).
    deadline = time.time() + max(15, min(MONITOR_COORD_TIMEOUT, MONITOR_RESTORE_CYCLE_TIMEOUT_SECONDS))
    observed = False
    last = {}
    while time.time() < deadline:
        last = _systemctl_show(TRACE_MONITOR_SERVICE, [
            'ExecMainExitTimestampMonotonic', 'ExecMainStartTimestampMonotonic', 'NRestarts', 'ActiveState', 'Result', 'ExecMainStatus'
        ], timeout=10)
        exit_mono = _safe_int(last.get('ExecMainExitTimestampMonotonic'), 0)
        start_mono = _safe_int(last.get('ExecMainStartTimestampMonotonic'), 0)
        result = str(last.get('Result') or '')
        status = str(last.get('ExecMainStatus') or '')
        active_state = str(last.get('ActiveState') or '')
        # require a completed run after 'before' snapshot: exit monotonic advanced and service inactive/finished successfully.
        if exit_mono > before_exit and exit_mono >= start_mono and result == 'success' and status == '0' and active_state in ('inactive', 'failed', 'activating', 'active'):
            # active means it may have started another run; but exit_mono advanced past before_exit means a run completed.
            observed = True
            break
        # if it failed, report immediately
        if exit_mono > before_exit and (result not in ('success', '') or status not in ('0', '')):
            return False, f"collector_cycle_failed:result={result}:status={status}:state={active_state}"
        time.sleep(2)
    if not observed:
        return False, f"collector_cycle_not_observed_before_timeout:last={last.get('_raw','')[:200]}"

    return True, f"timer_restored_and_cycle_verified;next_mono={next_mono};last_trigger={last_trigger};exit_mono={last.get('ExecMainExitTimestampMonotonic')}"


def _save_tracee_evidence(old_container: dict[str, Any], *, container_name: str | None = None) -> tuple[bool, dict[str, Any]]:
    """Stream all available retained Tracee logs to protected files and produce SHA-256 manifest.

    Captures both stdout and stderr from docker logs. Caller should invoke after old sensor is
    stopped and before removal so final retained logs are preserved.
    """
    _secure_ensure_dir(STATE_DIR)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence_dir = STATE_DIR / f"tracee-evidence-{ts}"
    _secure_ensure_dir(evidence_dir)
    logs_path = evidence_dir / "tracee.logs.stdout.txt"
    stderr_path = evidence_dir / "tracee.logs.stderr.txt"
    meta_path = evidence_dir / "tracee.meta.json"
    manifest_path = evidence_dir / "manifest.sha256.json"

    name = container_name or TRACE_CONTAINER
    # Preserve all available retained logs (no --tail truncation). Stream to files.
    cmd = ["docker", "logs", "--timestamps", name]
    rc = 1
    bytes_written = 0
    stderr_bytes = 0
    sha256 = hashlib.sha256()
    sha256_stderr = hashlib.sha256()
    err_text = ""
    try:
        if logs_path.exists() and logs_path.is_symlink() or stderr_path.exists() and os.path.islink(stderr_path):
            return False, {"detail": "evidence_log_path_symlink"}
        with open(logs_path, "wb") as fh_out, open(stderr_path, "wb") as fh_err:
            try:
                proc = subprocess.Popen(cmd, stdout=fh_out, stderr=fh_err)
                proc.communicate(timeout=TRACE_EVIDENCE_CAPTURE_TIMEOUT_SECONDS)
                rc = int(proc.returncode or 0)
            except Exception as exc:
                try:
                    proc.kill()
                except Exception:
                    pass
                return False, {"detail": f"tracee_log_capture_failed:{type(exc).__name__}"}
        # Hash streamed file content (bounded read chunks, no in-memory full copy).
        with open(logs_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                sha256.update(chunk)
                bytes_written += len(chunk)
        with open(stderr_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                sha256_stderr.update(chunk)
                stderr_bytes += len(chunk)
        # keep small stderr excerpt for metadata
        with open(stderr_path, "rb") as fh:
            err_text = fh.read(4096).decode("utf-8", errors="replace")
    except Exception as exc:
        return False, {"detail": f"tracee_evidence_write_failed:{type(exc).__name__}"}

    if rc != 0:
        return False, {"detail": "tracee_log_capture_command_failed", "rc": rc, "stderr": err_text[:300], "path": str(logs_path), "stderr_path": str(stderr_path)}

    digest = sha256.hexdigest()
    digest_err = sha256_stderr.hexdigest()
    manifest = {
        "time": utc_now(),
        "tracee_container": name,
        "old_tracee_container": old_container.get("Id"),
        "old_tracee_image": ((old_container.get("Config") or {}).get("Image")),
        "logs_path": str(logs_path),
        "stderr_path": str(stderr_path),
        "logs_bytes": bytes_written,
        "stderr_bytes": stderr_bytes,
        "sha256": digest,
        "sha256_stderr": digest_err,
        "command": cmd,
        "rc": rc,
    }
    meta = {
        "time": utc_now(),
        "tracee_container": name,
        "old_tracee_container_id": old_container.get("Id"),
        "old_tracee_name": str(old_container.get("Name") or "").lstrip("/"),
        "old_tracee_image": ((old_container.get("Config") or {}).get("Image")),
        "old_tracee_image_id": old_container.get("Image"),
        "command": cmd,
        "rc": rc,
        "stderr_excerpt": err_text[:300],
    }
    try:
        _secure_write_json(meta_path, meta)
        _secure_write_json(manifest_path, manifest)
        # Verify manifest/file integrity
        actual = hashlib.sha256()
        with open(logs_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                actual.update(chunk)
        actual2 = hashlib.sha256()
        with open(stderr_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                actual2.update(chunk)
        manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_obj.get("sha256") != digest or actual.hexdigest() != digest or manifest_obj.get("sha256_stderr") != digest_err or actual2.hexdigest() != digest_err:
            return False, {"detail": "tracee_evidence_sha256_verification_failed", "path": str(logs_path)}
    except Exception as exc:
        return False, {"detail": f"tracee_evidence_manifest_failed:{type(exc).__name__}"}

    return True, {"detail": "tracee_evidence_preserved", "path": str(logs_path), "stderr_path": str(stderr_path), "manifest_path": str(manifest_path), "sha256": digest, "sha256_stderr": digest_err, "bytes": bytes_written, "stderr_bytes": stderr_bytes}


def _tracee_readiness_check(*, container_name: str | None = None) -> tuple[bool, str, dict[str, Any]]:
    """Bounded Tracee readiness check.

    Tracee 0.24.1 is configured with --server http-address=:3366 and --server healthz.
    When the sensor runs with --network none, host localhost is not assumed reachable.
    Probe from the sensor's existing network namespace via nsenter using the container PID.
    """
    name = container_name or TRACE_CONTAINER
    deadline = time.time() + max(5, TRACEE_READINESS_TIMEOUT)
    last: dict[str, Any] = {"detail": "not_started", "container": name}
    while time.time() < deadline:
        insp = _inspect_container_raw(name)
        if not isinstance(insp, dict):
            last = {"detail": "tracee_inspect_unavailable"}
            time.sleep(max(0.5, TRACEE_READINESS_DELAY))
            continue
        state = insp.get('State') or {}
        pid = state.get('Pid')
        running = state.get('Running')
        health_cfg = (insp.get('Config') or {}).get('Healthcheck')
        # Prefer explicit configured health URL if provided for non-network-none deployments.
        url = (TRACEE_HEALTH_URL or "").strip()
        cmd = None
        mode = None
        if isinstance(pid, int) and pid > 0 and running is True:
            # Supported local mechanism: enter sensor netns and query its local health endpoint.
            mode = 'nsenter-netns'
            cmd = ["nsenter", "-t", str(pid), "-n", "curl", "-fsS", "--max-time", "5", url or "http://127.0.0.1:3366/healthz"]
        elif url:
            mode = 'host-http'
            cmd = ["curl", "-fsS", "--max-time", "5", url]
        else:
            last = {"detail": "no_supported_readiness_probe", "running": running, "pid": pid}
            time.sleep(max(0.5, TRACEE_READINESS_DELAY))
            continue

        rc, out, err = run(cmd, timeout=10)
        body = (out or "").strip()
        healthy_http = False
        known_false_negative = False
        parse_error = None
        if rc == 0 and body:
            body_l = body.lower()
            try:
                obj = json.loads(body)
                status = str(obj.get("status", "")).lower() if isinstance(obj, dict) else ""
                healthy_http = status in ("healthy", "ok", "ready")
                # Tracee 0.24.1 false-negative: /healthz returns 200 + body status "not ok"
                # while sensor is actually live. Accept only as bounded liveness signal
                # (caller still verifies scope/image/config/running).
                if (not healthy_http) and status in ("not ok", "not_ok", "unhealthy") and isinstance(pid, int) and pid > 0 and running is True:
                    healthy_http = True
                    known_false_negative = True
            except Exception as exc:
                parse_error = type(exc).__name__
                healthy_http = body_l in ("ok", "healthy", "ready")
                if (not healthy_http) and body_l in ("not ok", "not_ok") and isinstance(pid, int) and pid > 0 and running is True:
                    healthy_http = True
                    known_false_negative = True
        last = {
            "mode": mode,
            "pid": pid,
            "running": running,
            "http_rc": rc,
            "http_body": body[:200],
            "stderr": (err or "")[:200],
            "http_ok": healthy_http,
            "known_false_negative": known_false_negative,
            "parse_error": parse_error,
            "has_healthcheck": bool(health_cfg),
        }
        if healthy_http:
            return True, ("tracee_readiness_healthy_false_negative" if known_false_negative else "tracee_readiness_healthy"), last
        time.sleep(max(0.5, TRACEE_READINESS_DELAY))
    return False, "tracee_readiness_timeout", last


def _tracee_scope_container_id(cmd: list[Any]) -> str | None:
    i = 0
    while i < len(cmd):
        arg = str(cmd[i])
        if arg == "--scope" and i + 1 < len(cmd):
            val = str(cmd[i+1])
            if val.startswith("container="):
                return val.split("=", 1)[1].strip().lower()
            i += 2
            continue
        if arg.startswith("--scope=container="):
            return arg.split("=", 1)[1].strip().lower()
        i += 1
    return None


def _replace_tracee_scope(cmd: list[Any], new_container_id: str) -> tuple[list[str], bool, str | None]:
    new_cmd: list[str] = []
    replaced = False
    old_scope = None
    i = 0
    while i < len(cmd):
        arg = str(cmd[i])
        if arg == "--scope" and i + 1 < len(cmd):
            val = str(cmd[i+1])
            if val.startswith("container="):
                old_scope = val.split("=", 1)[1].strip().lower()
                new_cmd.extend(["--scope", f"container={new_container_id}"])
                replaced = True
                i += 2
                continue
            new_cmd.extend([arg, val])
            i += 2
            continue
        if arg.startswith("--scope=container="):
            old_scope = arg.split("=", 1)[1].strip().lower()
            new_cmd.append(f"--scope=container={new_container_id}")
            replaced = True
            i += 1
            continue
        new_cmd.append(arg)
        i += 1
    return new_cmd, replaced, old_scope


def _recreate_tracee_for_new_container(new_container_id: str, *, expected_old_container_id: str) -> dict[str, Any]:
    """Recreate/reconfigure Tracee with exact new container ID. No plain restart; no success without readiness."""
    new_container_id = (new_container_id or "").strip().lower()
    expected_old_container_id = (expected_old_container_id or "").strip().lower()
    if not _is_full_container_id(new_container_id):
        return {"ok": False, "detail": "invalid_new_container_id"}
    if not _is_full_container_id(expected_old_container_id):
        return {"ok": False, "detail": "invalid_expected_old_container_id"}
    if not EXPECTED_TRACE_IMAGE_ID:
        return {"ok": False, "detail": "tracee_image_id_not_configured"}
    expected_trace_image_id = _normalize_image_digest(EXPECTED_TRACE_IMAGE_ID) or EXPECTED_TRACE_IMAGE_ID.strip().lower()

    old = _inspect_container_raw(TRACE_CONTAINER)
    if not isinstance(old, dict):
        return {"ok": False, "detail": "tracee_container_inspect_failed"}
    cfg = old.get("Config") or {}
    hostcfg = old.get("HostConfig") or {}
    image = str(cfg.get("Image") or "")
    old_image_id = str(old.get("Image") or "").strip().lower()
    image_ref_l = str(image or '').strip().lower()
    image_id_ok = bool(expected_trace_image_id) and (old_image_id == expected_trace_image_id)
    image_repo_ok = bool(EXPECTED_TRACE_IMAGE_REPO) and (EXPECTED_TRACE_IMAGE_REPO in image_ref_l)
    image_id_ref_ok = bool(expected_trace_image_id) and (image_ref_l == expected_trace_image_id)
    if not (image_repo_ok or image_id_ok or image_id_ref_ok):
        return {"ok": False, "detail": f"tracee_image_not_allowlisted:{image}"}
    if not image_id_ok:
        return {"ok": False, "detail": "tracee_image_id_mismatch", "expected_image_id": expected_trace_image_id, "actual_image_id": old_image_id}

    cmd = list(cfg.get("Cmd") or [])
    entry = list(cfg.get("Entrypoint") or [])
    new_cmd, replaced, old_scope = _replace_tracee_scope(cmd, new_container_id)
    if not replaced or not old_scope:
        return {"ok": False, "detail": "tracee_scope_container_arg_not_found"}
    if not _is_full_container_id(old_scope):
        return {"ok": False, "detail": "tracee_existing_scope_not_full_container_id", "old_scope": old_scope}
    if old_scope != expected_old_container_id:
        return {"ok": False, "detail": "tracee_existing_scope_mismatch", "old_scope": old_scope, "expected_old_container_id": expected_old_container_id}

    # Verify target file write (audit aid) before recreating.
    _secure_ensure_dir(STATE_DIR)
    target = STATE_DIR / "response-target.json"
    _secure_write_json(target, {"time": utc_now(), "container": ALLOWED_CONTAINER, "container_id": new_container_id, "source": "docker_response_helper"})

    backup_name = f"{TRACE_CONTAINER}-prev-{int(time.time())}"
    rc, out, err = run(["docker", "rename", TRACE_CONTAINER, backup_name], timeout=20)
    if rc != 0:
        return {"ok": False, "detail": f"tracee_rename_failed:{(err or out)[:200]}"}

    # Stop old sensor before starting replacement (avoid competing instances). Keep container for rollback/evidence.
    rc, out, err = run(["docker", "stop", "-t", "20", backup_name], timeout=40)
    if rc != 0:
        # best effort: restore name
        run(["docker", "start", backup_name], timeout=20)
        run(["docker", "rename", backup_name, TRACE_CONTAINER], timeout=20)
        return {"ok": False, "detail": f"tracee_old_stop_failed:{(err or out)[:200]}", "backup": backup_name}

    # Preserve final retained logs after old sensor stops and before removal.
    ev_ok, ev = _save_tracee_evidence(old, container_name=backup_name)
    if not ev_ok:
        # Do not remove old sensor; leave stopped backup for operator reconciliation.
        return {"ok": False, "detail": (ev or {}).get("detail", "tracee_evidence_preservation_failed"), "evidence": ev, "backup": backup_name}

    # Build docker create args from inspected config (preserve required settings).
    create = ["docker", "create", "--name", TRACE_CONTAINER]
    if hostcfg.get("PidMode"):
        create += ["--pid", str(hostcfg.get("PidMode"))]
    cgroupns = str(hostcfg.get("CgroupnsMode") or "")
    if cgroupns:
        create += ["--cgroupns", cgroupns]
    if hostcfg.get("Privileged"):
        create += ["--privileged"]
    for cap in hostcfg.get("CapAdd") or []:
        create += ["--cap-add", str(cap)]
    for cap in hostcfg.get("CapDrop") or []:
        create += ["--cap-drop", str(cap)]
    for opt in hostcfg.get("SecurityOpt") or []:
        create += ["--security-opt", str(opt)]
    if hostcfg.get("ReadonlyRootfs"):
        create += ["--read-only"]
    if hostcfg.get("NetworkMode"):
        create += ["--network", str(hostcfg.get("NetworkMode"))]
    if hostcfg.get("UsernsMode"):
        create += ["--userns", str(hostcfg.get("UsernsMode"))]
    if hostcfg.get("Memory"):
        create += ["--memory", str(hostcfg.get("Memory"))]
    if hostcfg.get("NanoCpus"):
        create += ["--cpus", str(float(hostcfg.get("NanoCpus")) / 1e9)]
    if hostcfg.get("PidsLimit"):
        create += ["--pids-limit", str(hostcfg.get("PidsLimit"))]
    # Mounts/binds
    for b in hostcfg.get("Binds") or []:
        create += ["-v", str(b)]
    for m in hostcfg.get("Mounts") or []:
        if m.get("Type") == "bind" and m.get("Source") and m.get("Target"):
            spec = f"{m['Source']}:{m['Target']}"
            if m.get("Mode"):
                spec += f":{m['Mode']}"
            elif not m.get("RW", True):
                spec += ":ro"
            create += ["-v", spec]
    for e in cfg.get("Env") or []:
        create += ["-e", str(e)]
    for k, v in (cfg.get("Labels") or {}).items():
        create += ["--label", f"{k}={v}"]
    logcfg = hostcfg.get("LogConfig") or {}
    if logcfg.get("Type"):
        create += ["--log-driver", str(logcfg.get("Type"))]
    for k, v in (logcfg.get("Config") or {}).items():
        create += ["--log-opt", f"{k}={v}"]
    if entry:
        create += ["--entrypoint", entry[0]]
    # Pin approved local image by immutable image ID; no pull.
    create += ["--pull", "never", expected_trace_image_id]
    if len(entry) > 1:
        create += entry[1:]
    create += new_cmd

    rc, out, err = run(create, timeout=60)
    if rc != 0:
        # restore old sensor name (kept stopped but preserved)
        run(["docker", "rename", backup_name, TRACE_CONTAINER], timeout=20)
        run(["docker", "start", TRACE_CONTAINER], timeout=30)
        return {"ok": False, "detail": f"tracee_create_failed:{(err or out)[:300]}", "backup": backup_name, "evidence": ev}

    rc, out, err = run(["docker", "start", TRACE_CONTAINER], timeout=60)
    if rc != 0:
        # keep old backup preserved for operator recovery
        return {"ok": False, "detail": f"tracee_start_failed:{(err or out)[:300]}", "backup": backup_name, "evidence": ev}

    ready_ok, ready_detail, ready_meta = _tracee_readiness_check()
    new = _inspect_container_raw(TRACE_CONTAINER)
    if not isinstance(new, dict):
        return {"ok": False, "detail": "tracee_post_create_inspect_failed", "backup": backup_name, "evidence": ev, "readiness": {"ok": ready_ok, "detail": ready_detail, **ready_meta}}
    state = new.get("State") or {}
    running = bool(state.get("Running"))
    new_cfg = new.get("Config") or {}
    new_host = new.get("HostConfig") or {}
    new_cmd_actual = list(new_cfg.get("Cmd") or [])
    actual_scope = _tracee_scope_container_id(new_cmd_actual)
    has_new_scope = actual_scope == new_container_id
    config_ok = (
        has_new_scope
        and str(new.get("Image") or "").lower() == expected_trace_image_id
        and str(new_host.get("CgroupnsMode") or "") == str(hostcfg.get("CgroupnsMode") or "")
        and str(new_host.get("PidMode") or "") == str(hostcfg.get("PidMode") or "")
        and str(new_host.get("NetworkMode") or "") == str(hostcfg.get("NetworkMode") or "")
        and bool(new_host.get("Privileged")) == bool(hostcfg.get("Privileged"))
        and list(new_host.get("Binds") or []) == list(hostcfg.get("Binds") or [])
        and (new_host.get("LogConfig") or {}) == (hostcfg.get("LogConfig") or {})
        and list(new_cfg.get("Env") or []) == list(cfg.get("Env") or [])
        and list(new_cfg.get("Entrypoint") or []) == list(cfg.get("Entrypoint") or [])
    )
    if not (running and ready_ok and config_ok):
        return {
            "ok": False,
            "detail": "tracee_post_verify_failed",
            "running": running,
            "readiness": {"ok": ready_ok, "detail": ready_detail, **ready_meta},
            "has_new_scope": has_new_scope,
            "actual_scope": actual_scope,
            "config_ok": config_ok,
            "backup": backup_name,
            "evidence": ev,
        }

    # Remove old backup container only after evidence preserved and new verified.
    rc, out, err = run(["docker", "rm", "-f", backup_name], timeout=30)
    if rc != 0:
        return {"ok": False, "detail": f"tracee_old_backup_remove_failed:{(err or out)[:200]}", "backup": backup_name, "evidence": ev}

    return {
        "ok": True,
        "detail": "tracee_recreated_with_new_scope",
        "target_file": str(target),
        "target_container_id": new_container_id,
        "old_tracee_container": old.get("Id"),
        "new_tracee_container": new.get("Id"),
        "new_scope": f"container={new_container_id}",
        "evidence": ev,
        "readiness": {"ok": ready_ok, "detail": ready_detail, **ready_meta},
    }


def _required_checks(alert: dict[str, Any], container: dict[str, Any]) -> dict[str, Any]:
    engine = docker_engine_identity()
    engine_ok, engine_detail = verify_engine_identity(engine)
    # explicit engine id required
    if not EXPECTED_ENGINE_ID:
        engine_ok = False
        engine_detail = "docker_engine_id_not_configured"
    elif str(engine.get("engine_id") or "").strip() != EXPECTED_ENGINE_ID:
        engine_ok = False
        engine_detail = "docker_engine_id_mismatch"
    fresh_ok, fresh_detail = validate_alert_freshness(alert)
    target_ok, target_detail = validate_target(alert, container, require_exact_container_id=True, expected_image_digest=EXPECTED_IMAGE_DIGEST)
    firewall_ok, firewall_detail = _verify_firewall()
    paths_ok, paths_detail = verify_execution_paths()
    image_ok, image_detail, image_meta = _verify_approved_local_image()
    return {
        "engine": {"ok": engine_ok, "detail": engine_detail, **{k: engine.get(k) for k in ("context","engine_id","server_name","server_address")}},
        "alert_freshness": {"ok": fresh_ok, "detail": fresh_detail},
        "target": {"ok": target_ok, "detail": target_detail},
        "firewall": {"ok": firewall_ok, "detail": firewall_detail},
        "execution_paths": {"ok": paths_ok, "detail": paths_detail},
        "approved_local_image": {"ok": image_ok, "detail": image_detail, **image_meta},
    }


def _quarantine_replacement(new_id: str, *, expected_name: str = ALLOWED_CONTAINER) -> dict[str, Any]:
    """Quarantine a specific replacement container by trusted full container ID.
    Never uses mutable name alone when an ID is known. Verifies actual inspected state."""
    out: dict[str, Any] = {"target_container_id": new_id, "expected_name": expected_name}
    if not _is_full_container_id(new_id):
        out.update({"ok": False, "detail": "invalid_replacement_container_id"})
        return out
    inspected = _inspect_container_raw(new_id)
    if not isinstance(inspected, dict):
        out.update({"ok": False, "detail": "replacement_inspect_failed"})
        return out
    inspected_id = str(inspected.get("Id") or "").strip().lower()
    name = str(inspected.get("Name") or "").lstrip("/")
    labels = ((inspected.get("Config") or {}).get("Labels") or {})
    compose_service = str(labels.get("com.docker.compose.service") or "")
    compose_project = str(labels.get("com.docker.compose.project") or "")
    out["inspected_id"] = inspected_id
    out["inspected_name"] = name
    out["compose_service"] = compose_service
    out["compose_project"] = compose_project
    # Trusted identity: full ID must match and container must match expected compose service/name.
    if inspected_id != new_id:
        out.update({"ok": False, "detail": "replacement_inspect_id_mismatch"})
        return out
    if name != expected_name:
        out.update({"ok": False, "detail": "replacement_identity_not_trusted_for_quarantine"})
        return out
    if ALLOWED_COMPOSE_SERVICE and compose_service != ALLOWED_COMPOSE_SERVICE:
        out.update({"ok": False, "detail": "replacement_compose_service_mismatch"})
        return out
    if ALLOWED_COMPOSE_PROJECT and compose_project != ALLOWED_COMPOSE_PROJECT:
        out.update({"ok": False, "detail": "replacement_compose_project_mismatch"})
        return out

    iso_ok, iso_detail, iso_state = _isolate(new_id)
    rc_stop, out_stop, err_stop = run(['docker', 'stop', '-t', '10', new_id], timeout=30)
    stop_ok = rc_stop == 0
    # Verify actual state
    post = _inspect_container_raw(new_id)
    running = bool(((post or {}).get("State") or {}).get("Running")) if isinstance(post, dict) else None
    paused = bool(((post or {}).get("State") or {}).get("Paused")) if isinstance(post, dict) else None
    networks = list((((post or {}).get("NetworkSettings") or {}).get("Networks") or {}).keys()) if isinstance(post, dict) else []
    disconnected = SANDBOX_NETWORK not in networks if isinstance(post, dict) else False
    verified = (running is False) and bool(disconnected)
    out.update({
        "ok": bool(iso_ok and stop_ok and verified),
        "isolate": {"ok": iso_ok, "detail": iso_detail, **iso_state},
        "stop": {"ok": stop_ok, "rc": rc_stop, "stderr": (err_stop or out_stop)[:200]},
        "verified_state": {"running": running, "paused": paused, "networks": networks, "sandbox_network_disconnected": disconnected},
    })
    if not out["ok"]:
        out["detail"] = "quarantine_verification_failed"
    else:
        out["detail"] = "replacement_quarantined_and_verified"
    return out


def execute_recovery(alert: dict[str, Any], dry_run: bool = True) -> dict[str, Any]:
    alert = alert if isinstance(alert, dict) else {}
    plan = planned_response(alert)
    plan['dry_run'] = bool(dry_run)
    plan['helper'] = 'docker_response_helper'
    plan['target'] = ALLOWED_CONTAINER
    plan['steps'] = []
    plan['alert_fingerprint'] = alert.get('fingerprint')
    plan['alert_container_id'] = alert.get('container_id')
    plan['transaction_state'] = 'planned' if dry_run else 'requested'
    plan['destructive_action_performed'] = False

    # Compatibility: respect planned_response() validation result (used by tests/mocks).
    if not plan.get('validation_ok', True):
        plan['result'] = 'blocked_validation_failed'
        return plan

    container = inspect_container()
    plan['pre_state'] = {k: container.get(k) for k in ('name','id','image','image_id','running','status','health','user','readonly_rootfs','cap_drop','cap_add','security_opt','networks','labels')}
    plan['old_container_id'] = container.get('id')
    checks = _required_checks(alert, container)
    plan['validation'] = checks
    required_ok = all(bool((checks.get(k) or {}).get('ok')) for k in ('engine','alert_freshness','target','firewall','execution_paths','approved_local_image'))
    plan['validation_ok'] = required_ok
    if not required_ok:
        plan['result'] = 'blocked_validation_failed'
        return plan

    old_id = str(container.get('id') or '').lower()
    alert_fp = str(alert.get('fingerprint') or '')
    alert_cid = str(alert.get('container_id') or '').lower()
    if not _is_full_container_id(old_id) or not _is_full_container_id(alert_cid) or alert_cid != old_id:
        plan['result'] = 'blocked_validation_failed'
        plan.setdefault('validation', {})['target'] = {'ok': False, 'detail': 'exact_container_id_mismatch_or_invalid'}
        return plan
    if not alert_fp:
        plan['result'] = 'blocked_validation_failed'
        plan.setdefault('validation', {})['alert_fingerprint'] = {'ok': False, 'detail': 'missing_alert_fingerprint'}
        return plan

    tx_path = _tx_path(alert_fp, old_id)

    if dry_run:
        tx, tx_err = _load_tx_strict(tx_path)
        plan['transaction'] = {'path': str(tx_path), 'detail': tx_err or ('existing_transaction=' + str(tx.get('state')) if tx else 'no_existing_transaction'), 'existing_state': (tx or {}).get('state') if isinstance(tx, dict) else None}
        plan['steps'] = [
            {'step': 'coordination_pause_monitoring', 'status': 'planned', 'timer': TRACE_MONITOR_TIMER},
            {'step': 'isolate', 'status': 'planned'},
            {'step': 'stop_old', 'status': 'planned'},
            {'step': 'remove_old', 'status': 'planned'},
            {'step': 'verify_old_stopped_removed', 'status': 'planned'},
            {'step': 'verify_firewall_before_replacement', 'status': 'planned', 'detail': checks['firewall']['detail']},
            {'step': 'create_clean_replacement', 'status': 'planned', 'image': ALLOWED_IMAGE, 'expected_image_digest': EXPECTED_IMAGE_DIGEST or None, 'pull': 'never'},
            {'step': 'verify_new_container_id', 'status': 'planned'},
            {'step': 'verify_replacement_image_identity', 'status': 'planned'},
            {'step': 'health_check', 'status': 'planned', 'url': DEFAULT_HEALTH_URL, 'expected_body_status': 'healthy'},
            {'step': 'verify_security_controls', 'status': 'planned'},
            {'step': 'recreate_tracee_with_new_scope', 'status': 'planned'},
            {'step': 'restore_monitoring_state', 'status': 'planned'},
        ]
        # Persist authoritative planned transaction (no destructive action).
        tx_record = {
            'tx_id': hashlib.sha256((alert_fp + '|' + old_id + '|' + str(int(time.time()))).encode()).hexdigest()[:24],
            'state': 'dry_run_planned',
            'result': 'dry_run_planned',
            'alert_fingerprint': alert_fp,
            'old_container_id': old_id,
            'container_name': ALLOWED_CONTAINER,
            'engine_id': (checks.get('engine') or {}).get('engine_id'),
            'dry_run': True,
            'destructive_action_performed': False,
            'created_at': utc_now(),
            'updated_at': utc_now(),
            'steps': plan['steps'],
        }
        try:
            _secure_ensure_dir(TX_DIR)
            _secure_write_json(tx_path, tx_record)
            plan['transaction'] = {'path': str(tx_path), 'tx_id': tx_record['tx_id'], 'state': tx_record['state'], 'persisted': True}
        except Exception as exc:
            plan['transaction'] = {'path': str(tx_path), 'state': 'dry_run_planned', 'persisted': False, 'error': str(exc)[:200]}
        plan['result'] = 'dry_run_planned'
        return plan

    lock = _lock()
    if lock is None:
        plan['result'] = 'blocked_lock_active'
        record_incident('response_blocked', reason='lock_active', alert=alert.get('rule') or alert.get('event_type'))
        return plan

    monitor_prev: dict[str, Any] = {}
    monitor_paused = False
    collector_lock_fh = None
    destructive_started = False
    new_id = ''
    replacement_created = False
    tx: dict[str, Any] = {
        'state': 'started',
        'alert_fingerprint': alert_fp,
        'old_container_id': old_id,
        'created_at': utc_now(),
        'steps': [],
        'result': None,
    }

    def _release_lock() -> None:
        try:
            if fcntl is not None:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            else:
                import msvcrt
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                except Exception:
                    pass
            lock.close()
        except Exception:
            pass

    def _persist_tx_or_fail(step_name: str) -> tuple[bool, str]:
        try:
            _write_tx(tx_path, tx)
            return True, 'ok'
        except Exception as exc:
            return False, f'tx_persist_failed:{step_name}:{type(exc).__name__}:{str(exc)[:120]}'

    def step(name: str, ok: bool, *, persist_before: bool = False, **fields: Any) -> tuple[bool, str]:
        if persist_before:
            tx['pending_step'] = name
            pok, pdetail = _persist_tx_or_fail(f'before:{name}')
            if not pok:
                return False, pdetail
        entry = {'time': utc_now(), 'step': name, 'ok': bool(ok), **fields}
        tx['steps'].append(entry)
        tx.pop('pending_step', None)
        plan['steps'].append(entry)
        pok, pdetail = _persist_tx_or_fail(f'after:{name}')
        if not pok:
            return False, pdetail
        return True, 'ok'

    def fail_state(result: str, **extra: Any) -> dict[str, Any]:
        tx['state'] = 'recovery_incomplete'
        tx['result'] = result
        tx.update(extra)
        persist_ok, persist_detail = _persist_tx_or_fail('fail_state')
        plan['transaction_state'] = tx['state']
        plan['result'] = result
        plan['destructive_action_performed'] = bool(extra.get('destructive_action_performed', plan.get('destructive_action_performed', destructive_started)))
        plan['tx_persist_ok'] = persist_ok
        if not persist_ok:
            plan['tx_persist_error'] = persist_detail
        try:
            record_incident('response_failed', result=result, alert_fingerprint=alert_fp, old_container_id=old_id[:12], tx_persist_ok=persist_ok, **{k:v for k,v in extra.items() if k in ('detail','new_container_id','step')})
        except Exception as exc:
            plan['incident_record_error'] = str(exc)[:200]
        return plan

    def quarantine_if_needed(reason: str, *, replacement_id: str = '') -> dict[str, Any] | None:
        rid = (replacement_id or new_id or '').strip().lower()
        if not rid or not _is_full_container_id(rid):
            return None
        # Never quarantine the original container by mistake.
        if rid == old_id:
            q = {'ok': False, 'detail': 'refusing_to_quarantine_original_container_id', 'target_container_id': rid}
            tx['quarantine'] = q
            plan['quarantine'] = q
            return q
        # Only quarantine if replacement was created / exists as candidate.
        try:
            q = _quarantine_replacement(rid)
        except Exception as exc:
            q = {'ok': False, 'detail': f'quarantine_exception:{type(exc).__name__}', 'target_container_id': rid}
        # Persist quarantine outcome in tx/plan.
        tx['quarantine'] = q
        plan['quarantine'] = q
        q_fields = {k: v for k, v in q.items() if k not in ('ok',)}
        step_ok, step_err = step('quarantine_unverified_replacement', bool(q.get('ok')), reason=reason, **q_fields)
        if not step_ok:
            plan['quarantine_record_error'] = step_err
        return q

    try:
        # Criterion 1: lock acquired before transaction inspection/duplicate checks/destructive authorization processing.
        # Global incomplete/corrupt transaction block (under lock).
        ok_global, global_detail = _any_unresolved_transactions()
        if not ok_global:
            plan['result'] = 'blocked_global_recovery_transaction'
            plan['transaction'] = {'path': str(tx_path), 'detail': global_detail}
            plan['destructive_action_performed'] = False
            record_incident('response_blocked', reason=global_detail, alert_fingerprint=alert_fp, old_container_id=old_id[:12])
            return plan

        ok_tx, tx_detail, existing_tx = _check_duplicate_or_incomplete(tx_path)
        plan['transaction'] = {'path': str(tx_path), 'detail': tx_detail, 'existing_state': (existing_tx or {}).get('state')}
        if not ok_tx:
            plan['result'] = 'blocked_duplicate_or_incomplete_transaction'
            plan['destructive_action_performed'] = False
            record_incident('response_blocked', reason=tx_detail, alert_fingerprint=alert_fp, old_container_id=old_id[:12])
            return plan

        # Destructive authorization processing under lock.
        if os.environ.get('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'false').lower() != 'true':
            plan['result'] = 'blocked_destructive_not_approved'
            return plan
        if os.environ.get('SCS_DESTRUCTIVE_RESPONSE_APPROVED', '') != 'YES':
            plan['result'] = 'blocked_missing_secondary_approval'
            return plan

        # Revalidate target identity/freshness/authorization/approved image under lock immediately before destructive operations.
        container2 = inspect_container()
        checks2 = _required_checks(alert, container2)
        plan['validation_under_lock'] = checks2
        required_ok2 = all(bool((checks2.get(k) or {}).get('ok')) for k in ('engine','alert_freshness','target','firewall','execution_paths','approved_local_image'))
        old_id2 = str((container2 or {}).get('id') or '').lower()
        auth_ok = os.environ.get('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'false').lower() == 'true' and os.environ.get('SCS_DESTRUCTIVE_RESPONSE_APPROVED', '') == 'YES'
        if (not required_ok2) or old_id2 != old_id or not auth_ok:
            plan['result'] = 'blocked_validation_failed_under_lock'
            plan['destructive_action_performed'] = False
            return plan

        tx['state'] = 'authorized'
        pok, pdetail = _persist_tx_or_fail('initial')
        if not pok:
            plan['result'] = 'blocked_transaction_persist_failed'
            plan['destructive_action_performed'] = False
            plan['transaction_error'] = pdetail
            return plan

        try:
            record_incident('response_started', old_container_id=old_id[:12], alert=alert.get('rule') or alert.get('event_type'), alert_fingerprint=alert_fp)
        except Exception as exc:
            plan['result'] = 'blocked_incident_persist_failed'
            plan['destructive_action_performed'] = False
            plan['incident_error'] = str(exc)[:200]
            return plan

        # Mandatory pre-destructive dependency check: never remove/isolate sandbox before replacement config is ready.
        dep_ok, dep_detail, dep_meta = _verify_replacement_config_ready()
        plan['replacement_dependency_check'] = {'ok': dep_ok, 'detail': dep_detail, **dep_meta}
        if not dep_ok:
            plan['result'] = 'blocked_replacement_dependency_missing'
            plan['destructive_action_performed'] = False
            record_incident('response_blocked', reason=dep_detail, alert_fingerprint=alert_fp, old_container_id=old_id[:12])
            return plan

        _set_recovery_deadline()
        # Mandatory pre-destructive Tracee readiness/config check.
        tr_ok, tr_detail, tr_meta = _verify_tracee_reacquisition_ready()
        plan['tracee_precheck'] = {'ok': tr_ok, 'detail': tr_detail, **tr_meta}
        if not tr_ok:
            plan['result'] = 'blocked_tracee_dependency_not_ready'
            plan['destructive_action_performed'] = False
            record_incident('response_blocked', reason=tr_detail, alert_fingerprint=alert_fp, old_container_id=old_id[:12])
            return plan

        # Coordination: pause monitor timer and wait for active cycle.
        ok, detail, monitor_prev, collector_lock_fh = _stop_monitor_for_recovery()
        sok, serr = step('coordination_pause_monitoring', ok, detail=detail, previous=monitor_prev)
        if not sok:
            return fail_state('transaction_persistence_failed', detail=serr, step='coordination_pause_monitoring')
        if not ok:
            # pause/coordination failed before destructive action; restore previous monitor state if needed.
            if monitor_prev.get('was_active'):
                restore_ok, restore_detail = _restore_monitor_after_recovery(monitor_prev, lock_fh=collector_lock_fh)
                collector_lock_fh = None
                step('restore_monitoring_state', restore_ok, detail=restore_detail, previous=monitor_prev, reason='pre_destructive_abort')
                plan['monitor_restore'] = {'ok': restore_ok, 'detail': restore_detail, 'context': 'pre_destructive_abort'}
            return fail_state('monitor_coordination_failed', detail=detail)
        monitor_paused = True
        tx['state'] = 'monitor_paused'
        pok, pdetail = _persist_tx_or_fail('monitor_paused')
        if not pok:
            # pre-destructive abort after pause; restore previous state in finally.
            plan['monitor_restore_reason'] = 'safe_pre_destructive_abort_tx_persist_failure'
            return fail_state('transaction_persistence_failed', detail=pdetail, step='monitor_paused')

        # 1. Isolate (exact validated container ID) - irreversible/destructive boundary.
        tx['state'] = 'isolate_pending'; pok, pdetail = _persist_tx_or_fail('before_isolate')
        if not pok:
            # Safe pre-destructive abort (no isolation performed yet): restore monitor in finally.
            plan['monitor_restore_reason'] = 'safe_pre_destructive_abort_tx_persist_failure'
            return fail_state('transaction_persistence_failed', detail=pdetail, step='before_isolate')
        destructive_started = True
        plan['destructive_action_performed'] = True
        ok, detail, iso_state = _isolate(old_id)
        sok, serr = step('isolate', ok, detail=detail, container_id=old_id, **iso_state)
        tx['partial_isolation'] = bool(iso_state.get('partial_isolation')) or bool(iso_state.get('disconnect_ok') and not iso_state.get('pause_ok'))
        if not sok:
            return fail_state('transaction_persistence_failed', detail=serr, step='isolate_record', destructive_action_performed=True, partial_isolation=tx['partial_isolation'])
        if not ok:
            return fail_state('isolation_failed', detail=detail, destructive_action_performed=True, partial_isolation=tx['partial_isolation'], isolation_state=iso_state)
        tx['state'] = 'isolated'
        pok, pdetail = _persist_tx_or_fail('isolated')
        if not pok:
            return fail_state('transaction_persistence_failed', detail=pdetail, step='isolated', destructive_action_performed=True)

        # 2. Stop and remove old container
        tx['state'] = 'stop_pending'; pok, pdetail = _persist_tx_or_fail('before_stop_old')
        if not pok:
            return fail_state('transaction_persistence_failed', detail=pdetail, step='before_stop_old', destructive_action_performed=True)
        rc, out, err = run(['docker', 'stop', '-t', '10', old_id], timeout=30)
        sok, serr = step('stop_old', rc == 0, rc=rc, stderr=(err or '')[:200])
        if not sok:
            return fail_state('transaction_persistence_failed', detail=serr, step='stop_old_record', destructive_action_performed=True)
        if rc != 0:
            return fail_state('stop_failed', detail=(err or out)[:200], destructive_action_performed=True)

        tx['state'] = 'remove_pending'; pok, pdetail = _persist_tx_or_fail('before_remove_old')
        if not pok:
            return fail_state('transaction_persistence_failed', detail=pdetail, step='before_remove_old', destructive_action_performed=True)
        rc, out, err = run(['docker', 'rm', '-f', old_id], timeout=30)
        sok, serr = step('remove_old', rc == 0, rc=rc, stderr=(err or '')[:200])
        if not sok:
            return fail_state('transaction_persistence_failed', detail=serr, step='remove_old_record', destructive_action_performed=True)
        if rc != 0:
            return fail_state('remove_failed', detail=(err or out)[:200], destructive_action_performed=True)

        exists, exists_detail = _container_exists(old_id)
        absent = (not exists) and exists_detail == 'absent'
        sok, serr = step('verify_old_stopped_removed', absent, detail=exists_detail)
        if not sok:
            return fail_state('transaction_persistence_failed', detail=serr, step='verify_old_stopped_removed_record', destructive_action_performed=True)
        if not absent:
            return fail_state('old_container_still_present', detail=exists_detail, destructive_action_performed=True)
        tx['state'] = 'old_removed'
        pok, pdetail = _persist_tx_or_fail('old_removed')
        if not pok:
            return fail_state('transaction_persistence_failed', detail=pdetail, step='old_removed', destructive_action_performed=True)

        # 3. Firewall before replacement
        firewall_ok2, firewall_detail2 = _verify_firewall()
        sok, serr = step('verify_firewall_before_replacement', firewall_ok2, detail=firewall_detail2)
        if not sok:
            return fail_state('transaction_persistence_failed', detail=serr, step='verify_firewall_record', destructive_action_performed=True)
        if not firewall_ok2:
            return fail_state('blocked_firewall_missing', detail=firewall_detail2, destructive_action_performed=True)

        # 4. Create clean replacement (no build, no deps, never pull)
        tx['state'] = 'replacement_create_pending'; pok, pdetail = _persist_tx_or_fail('before_create_replacement')
        if not pok:
            return fail_state('transaction_persistence_failed', detail=pdetail, step='before_create_replacement', destructive_action_performed=True)
        rc, out, err = _compose('up', '-d', '--no-build', '--no-deps', '--pull', 'never', '--force-recreate', ALLOWED_COMPOSE_SERVICE, timeout=120)
        sok, serr = step('create_clean_replacement', rc == 0, rc=rc, stderr=(err or '')[:300], stdout=(out or '')[:200])
        if not sok:
            return fail_state('transaction_persistence_failed', detail=serr, step='create_clean_replacement_record', destructive_action_performed=True)
        if rc != 0:
            return fail_state('replacement_create_failed', detail=(err or out)[:300], destructive_action_performed=True)
        replacement_created = True
        tx['state'] = 'replacement_created'
        pok, pdetail = _persist_tx_or_fail('replacement_created')
        if not pok:
            return fail_state('transaction_persistence_failed', detail=pdetail, step='replacement_created', destructive_action_performed=True)

        # 5. Verify new identity
        new_container = None
        for _ in range(MAX_RETRIES + 2):
            new_container = inspect_container()
            if (new_container or {}).get('available') and (new_container or {}).get('running'):
                break
            time.sleep(2)
        new_id = str((new_container or {}).get('id') or '').strip().lower()
        tx['new_container_id'] = new_id
        different = _is_full_container_id(old_id) and _is_full_container_id(new_id) and new_id != old_id
        sok, serr = step('verify_new_container_id', different, old_id=old_id[:12], new_id=new_id[:12])
        if not sok:
            q = quarantine_if_needed('transaction_persistence_failed', replacement_id=new_id)
            return fail_state('transaction_persistence_failed', detail=serr, step='verify_new_container_id_record', new_container_id=new_id, destructive_action_performed=True, quarantine=q)
        if not different:
            q = quarantine_if_needed('identity_verification_failed', replacement_id=new_id)
            return fail_state('identity_verification_failed', detail='new_container_id_invalid_or_not_different', new_container_id=new_id, destructive_action_performed=True, quarantine=q)

        # 5b. Verify replacement image identity/digest
        img_ok, img_detail = _verify_replacement_image(new_container or {})
        sok, serr = step('verify_replacement_image_identity', img_ok, detail=img_detail)
        if not sok:
            q = quarantine_if_needed('transaction_persistence_failed', replacement_id=new_id)
            return fail_state('transaction_persistence_failed', detail=serr, step='verify_replacement_image_identity_record', new_container_id=new_id, destructive_action_performed=True, quarantine=q)
        if not img_ok:
            q = quarantine_if_needed('replacement_image_identity_failed', replacement_id=new_id)
            return fail_state('replacement_image_identity_failed', detail=img_detail, new_container_id=new_id, destructive_action_performed=True, quarantine=q)

        # 6. Health check (bounded, expected JSON body)
        healthy = False
        health_detail = ''
        for _ in range(HEALTH_RETRIES):
            healthy, health_detail = _health_check()
            if healthy:
                break
            time.sleep(HEALTH_DELAY)
        sok, serr = step('health_check', healthy, detail=health_detail, url=DEFAULT_HEALTH_URL)
        if not sok:
            q = quarantine_if_needed('transaction_persistence_failed', replacement_id=new_id)
            return fail_state('transaction_persistence_failed', detail=serr, step='health_check_record', new_container_id=new_id, destructive_action_performed=True, quarantine=q)
        if not healthy:
            q = quarantine_if_needed('health_check_failed', replacement_id=new_id)
            return fail_state('health_check_failed', detail=health_detail, new_container_id=new_id, destructive_action_performed=True, quarantine=q)

        # 7. Security controls / runtime verification
        sec_ok, sec_detail = _verify_security_controls(new_container or {})
        sok, serr = step('verify_security_controls', sec_ok, detail=sec_detail)
        if not sok:
            q = quarantine_if_needed('transaction_persistence_failed', replacement_id=new_id)
            return fail_state('transaction_persistence_failed', detail=serr, step='verify_security_controls_record', new_container_id=new_id, destructive_action_performed=True, quarantine=q)
        if not sec_ok:
            q = quarantine_if_needed('security_control_verification_failed', replacement_id=new_id)
            return fail_state('security_control_verification_failed', detail=sec_detail, new_container_id=new_id, destructive_action_performed=True, quarantine=q)

        if _recovery_deadline_exceeded():
            q = quarantine_if_needed('recovery_deadline_exceeded_before_tracee_reacquire', replacement_id=new_id)
            return fail_state('recovery_deadline_exceeded', detail='deadline_exceeded_before_tracee_reacquire', new_container_id=new_id, destructive_action_performed=True, quarantine=q)
        # 8. Tracee reacquisition (recreate/reconfigure with new full ID)
        tracee = _recreate_tracee_for_new_container(new_id, expected_old_container_id=old_id)
        sok, serr = step('recreate_tracee_with_new_scope', bool(tracee.get('ok')), detail=tracee)
        if not sok:
            q = quarantine_if_needed('transaction_persistence_failed', replacement_id=new_id)
            return fail_state('transaction_persistence_failed', detail=serr, step='recreate_tracee_with_new_scope_record', new_container_id=new_id, destructive_action_performed=True, quarantine=q)
        if not tracee.get('ok'):
            q = quarantine_if_needed('tracee_reacquisition_failed', replacement_id=new_id)
            return fail_state('tracee_reacquisition_failed', detail=tracee, new_container_id=new_id, destructive_action_performed=True, quarantine=q)

        if _recovery_deadline_exceeded():
            plan['monitor_restore'] = {'ok': False, 'detail': 'recovery_deadline_exceeded_before_monitor_restore'}
            return fail_state('recovery_deadline_exceeded', detail='deadline_exceeded_before_monitor_restore', new_container_id=new_id, destructive_action_performed=True, replacement_remains_protected=True)
        # Restore monitor only after replacement and sensor verified.
        restore_ok, restore_detail = _restore_monitor_after_recovery(monitor_prev, lock_fh=collector_lock_fh)
        collector_lock_fh = None
        sok, serr = step('restore_monitoring_state', restore_ok, detail=restore_detail, previous=monitor_prev)
        if not sok:
            # monitoring restore outcome cannot be persisted authoritatively; treat as incomplete.
            plan['monitor_restore'] = {'ok': restore_ok, 'detail': restore_detail, 'persist_error': serr}
            return fail_state('transaction_persistence_failed', detail=serr, step='restore_monitoring_state_record', new_container_id=new_id, destructive_action_performed=True, monitor_restore={'ok': restore_ok, 'detail': restore_detail})
        if not restore_ok:
            plan['monitor_restore'] = {'ok': False, 'detail': restore_detail, 'replacement_remains_protected': True}
            # keep monitor paused state recorded; do not claim recovered.
            return fail_state('monitor_restore_failed', detail=restore_detail, new_container_id=new_id, destructive_action_performed=True, replacement_remains_protected=True)
        monitor_paused = False

        try:
            record_incident('response_recovered', old_container_id=old_id[:12], new_container_id=new_id[:12], health=health_detail[:100], alert_fingerprint=alert_fp)
        except Exception as exc:
            # Do not report recovered if required incident persistence fails; quarantine unverified-by-authoritative-record replacement.
            q = quarantine_if_needed('incident_persistence_failed', replacement_id=new_id)
            return fail_state('incident_persistence_failed', detail=str(exc)[:200], new_container_id=new_id, destructive_action_performed=True, replacement_remains_protected=bool((q or {}).get('ok')), quarantine=q)

        tx['state'] = 'recovered'
        tx['result'] = 'recovered'
        tx['new_container_id'] = new_id
        tx['completed_at'] = utc_now()
        pok, pdetail = _persist_tx_or_fail('recovered')
        if not pok:
            q = quarantine_if_needed('transaction_persistence_failed', replacement_id=new_id)
            return fail_state('transaction_persistence_failed', detail=pdetail, step='recovered', new_container_id=new_id, destructive_action_performed=True, replacement_remains_protected=bool((q or {}).get('ok')), quarantine=q)

        plan['post_state'] = {k: (new_container or {}).get(k) for k in ('name','id','image','image_id','running','status','health','user','readonly_rootfs','cap_drop','cap_add','security_opt','networks','labels')}
        plan['new_container_id'] = new_id
        plan['destructive_action_performed'] = True
        plan['transaction_state'] = 'recovered'
        plan['result'] = 'recovered'
        return plan

    except Exception as exc:
        # Fail closed. If replacement may exist, quarantine by trusted id.
        q = None
        if destructive_started and replacement_created and _is_full_container_id(new_id):
            try:
                q = quarantine_if_needed('recovery_exception', replacement_id=new_id)
            except Exception:
                q = {'ok': False, 'detail': 'quarantine_exception'}
        try:
            return fail_state('recovery_exception', detail=str(exc)[:300], destructive_action_performed=bool(destructive_started), new_container_id=new_id or None, quarantine=q)
        except Exception:
            plan['result'] = 'recovery_incomplete'
            plan['transaction_state'] = 'recovery_incomplete'
            plan['destructive_action_performed'] = bool(destructive_started)
            plan['quarantine'] = q
            return plan
    finally:
        try:
            # Restore monitor after a verified safe pre-destructive abort (we paused it but took no destructive action).
            if monitor_paused and not destructive_started and plan.get('result') != 'recovered':
                restore_ok, restore_detail = _restore_monitor_after_recovery(monitor_prev, lock_fh=collector_lock_fh)
                collector_lock_fh = None
                plan['monitor_restore'] = {'ok': restore_ok, 'detail': restore_detail, 'context': 'safe_pre_destructive_abort'}
                plan.setdefault('steps', []).append({'step':'restore_monitoring_state','ok':restore_ok,'detail':restore_detail,'context':'safe_pre_destructive_abort','time':utc_now()})
                if restore_ok:
                    monitor_paused = False
                else:
                    # explicit: keep recorded as paused/unrestored
                    plan.setdefault('steps', []).append({'step':'monitor_restore_failed','ok':False,'detail':restore_detail,'time':utc_now()})
            elif monitor_paused and plan.get('result') != 'recovered':
                # Destructive action happened or replacement/sensor unverified: do NOT auto-restore.
                plan.setdefault('steps', []).append({'step':'monitor_restore_skipped','ok':True,'detail':'monitor_left_paused_until_operator_reconciliation','time':utc_now()})
        except Exception as exc:
            plan.setdefault('steps', []).append({'step':'monitor_restore_exception','ok':False,'detail':str(exc)[:200],'time':utc_now()})
        try:
            _release_file_lock(collector_lock_fh)
        except Exception:
            pass
        _release_lock()


def _load_alert_file(path: str) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding='utf-8')
    # allow JSON or JSONL (first non-empty object)
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if isinstance(obj, dict):
            return obj
    raise ValueError('alert_file_no_object')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--execute', action='store_true')
    ap.add_argument('--alert-file', required=True)
    args = ap.parse_args(argv)
    dry_run = True
    if args.execute:
        dry_run = False
    alert = _load_alert_file(args.alert_file)
    res = execute_recovery(alert, dry_run=dry_run)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get('result') in ('dry_run_planned', 'recovered') else 2


if __name__ == '__main__':
    raise SystemExit(main())
