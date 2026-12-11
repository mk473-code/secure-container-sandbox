"""Read-only recovery status view for management API/dashboard.

Authoritative source: protected recovery transaction records.
Application-visible incident log is secondary context only.

For unprivileged management containers, a root-owned publisher may write a sanitized
summary to SCS_RECOVERY_STATUS_FILE (readable by app, no secrets/signing keys/tx dirs).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

STATE_DIR = Path(os.environ.get('SCS_PHASE2_STATE_DIR', '/var/lib/scs-phase2/response'))
TX_DIR = Path(os.environ.get('SCS_RESPONSE_TX_DIR', str(STATE_DIR / 'transactions')))
STATUS_FILE = Path(os.environ.get('SCS_RECOVERY_STATUS_FILE', str(STATE_DIR / 'recovery-status.json')))

STATUS_MAP = {
    'planned': 'dry_run_planned',
    'dry_run_planned': 'dry_run_planned',
    'requested': 'recovery_requested',
    'authorized': 'recovery_requested',
    'monitor_paused': 'recovery_in_progress',
    'isolate_pending': 'recovery_in_progress',
    'isolated': 'container_isolated',
    'stop_pending': 'container_isolated',
    'remove_pending': 'container_isolated',
    'old_removed': 'container_isolated',
    'replacement_create_pending': 'container_isolated',
    'replacement_created': 'replacement_created',
    'recovered': 'recovery_completed',
    'recovery_incomplete': 'recovery_incomplete',
}


def _safe_read_json(path: Path) -> dict[str, Any] | None:
    try:
        obj = json.loads(path.read_text(encoding='utf-8'))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def summarize_transaction(tx: dict[str, Any]) -> dict[str, Any]:
    steps = tx.get('steps') if isinstance(tx.get('steps'), list) else []
    has_quarantine = any(s.get('step') == 'quarantine_unverified_replacement' for s in steps if isinstance(s, dict))
    quarantine_ok = any(s.get('step') == 'quarantine_unverified_replacement' and s.get('ok') is True for s in steps if isinstance(s, dict))
    sandbox_verified = any(s.get('step') == 'verify_security_controls' and s.get('ok') is True for s in steps if isinstance(s, dict))
    tracee_ready = any(s.get('step') == 'recreate_tracee_with_new_scope' and s.get('ok') is True for s in steps if isinstance(s, dict))
    monitoring_restored = any(s.get('step') == 'restore_monitoring_state' and s.get('ok') is True for s in steps if isinstance(s, dict))
    monitoring_skipped = any(s.get('step') == 'monitor_restore_skipped' for s in steps if isinstance(s, dict))
    tx_state = str(tx.get('state') or '')
    result = str(tx.get('result') or '')
    status = STATUS_MAP.get(tx_state, 'recovery_in_progress' if tx_state else 'unknown')
    operator_required = tx_state not in ('recovered', 'planned') and tx_state != ''
    if result == 'incident_persistence_failed':
        status = 'recovery_incomplete'
    if has_quarantine and not quarantine_ok:
        status = 'quarantine_failed'
        operator_required = True
    if monitoring_skipped or (result == 'monitor_restore_failed'):
        operator_required = True
    return {
        'transaction_id': Path(str(tx.get('_path') or tx.get('transaction_id') or '')).name or None,
        'status': status,
        'transaction_state': tx_state,
        'result': result,
        'alert_fingerprint': tx.get('alert_fingerprint'),
        'old_container_id': tx.get('old_container_id'),
        'new_container_id': tx.get('new_container_id'),
        'created_at': tx.get('created_at'),
        'updated_at': tx.get('updated_at'),
        'completed_at': tx.get('completed_at'),
        'sandbox_security_verified': sandbox_verified,
        'tracee_sensor_ready': tracee_ready,
        'continuous_monitoring_restored': monitoring_restored and not monitoring_skipped,
        'monitoring_restore_skipped': monitoring_skipped,
        'operator_intervention_required': operator_required,
        'quarantine_attempted': has_quarantine,
        'quarantine_verified': quarantine_ok,
        'steps': steps[-20:],
    }


def _load_published(limit: int) -> dict[str, Any] | None:
    obj = _safe_read_json(STATUS_FILE)
    if not obj or not isinstance(obj.get('items'), list):
        return None
    items = obj.get('items') if isinstance(obj.get('items'), list) else []
    return {
        'ok': True,
        'available': True,
        'items': items[:max(1, min(limit, 100))],
        'count': min(len(items), max(1, min(limit, 100))),
        'source': str(obj.get('source') or 'published_recovery_status'),
        'published_at': obj.get('published_at'),
    }


def list_recovery_status(limit: int = 20) -> dict[str, Any]:
    published = _load_published(limit)
    if published is not None:
        return published

    items = []
    if not TX_DIR.exists():
        return {'ok': True, 'available': False, 'items': [], 'note': 'authoritative_recovery_state_unavailable'}
    try:
        paths = sorted(TX_DIR.glob('recovery-*.json'), key=lambda x: x.stat().st_mtime, reverse=True)
    except Exception:
        return {'ok': True, 'available': False, 'items': [], 'note': 'authoritative_recovery_state_unavailable'}
    for p in paths[:max(1, min(limit, 100))]:
        tx = _safe_read_json(p)
        if not tx:
            continue
        tx['_path'] = str(p)
        items.append(summarize_transaction(tx))
    return {'ok': True, 'available': True, 'items': items, 'count': len(items), 'source': 'authoritative_transactions'}


def publish_recovery_status(limit: int = 50) -> dict[str, Any]:
    """Root-only publisher: writes sanitized summary for unprivileged API/dashboard."""
    payload = {'ok': True, 'available': False, 'items': [], 'count': 0, 'source': 'published_recovery_status'}
    if TX_DIR.exists():
        items = []
        try:
            paths = sorted(TX_DIR.glob('recovery-*.json'), key=lambda x: x.stat().st_mtime, reverse=True)
        except Exception:
            paths = []
        for p in paths[:max(1, min(limit, 100))]:
            tx = _safe_read_json(p)
            if not tx:
                continue
            tx['_path'] = str(p)
            items.append(summarize_transaction(tx))
        payload = {'ok': True, 'available': True, 'items': items, 'count': len(items), 'source': 'published_recovery_status', 'published_at': __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()}

    parent = STATUS_FILE.parent
    parent.mkdir(parents=True, exist_ok=True)
    if os.name == 'posix':
        try:
            pst = os.lstat(parent)
            if os.path.islink(parent) or not parent.is_dir():
                raise RuntimeError('unsafe_status_parent')
            if pst.st_uid != 0 or (pst.st_mode & 0o022):
                raise RuntimeError('unsafe_status_parent_perms')
        except Exception as e:
            raise RuntimeError(f'unsafe_status_parent:{e}')
        if STATUS_FILE.exists() and os.path.islink(STATUS_FILE):
            raise RuntimeError('unsafe_status_symlink')

    tmp = STATUS_FILE.with_suffix('.tmp')
    data = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode('utf-8')
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(tmp), flags | nofollow, 0o640)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise
    os.replace(tmp, STATUS_FILE)
    try:
        os.chmod(STATUS_FILE, 0o644)
    except Exception:
        pass
    return payload
