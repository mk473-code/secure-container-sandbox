"""Local notification planning/outbox only. No network or delivery transport.

Queue presence is not delivery. Destination configuration and sender authority are
intentionally outside this module. Disabled unless exact local policy enables it.
"""
from pathlib import Path
import re

from phase2.storage import Claims, append_jsonl, digest, read_jsonl, utcnow, file_lock

SUPPORTED = frozenset(('critical_detection', 'response_failed', 'recovery_complete'))


def validate_policy(policy):
    if not isinstance(policy, dict) or not isinstance(policy.get('enabled', False), bool):
        raise ValueError('notification policy must have boolean enabled')
    rules = policy.get('rules', [])
    if not isinstance(rules, list) or len(rules) > len(SUPPORTED) or any(not isinstance(r, str) or r not in SUPPORTED for r in rules):
        raise ValueError('unsupported local notification rules')
    if len(set(rules)) != len(rules):
        raise ValueError('duplicate notification rules')
    if set(policy) - {'enabled', 'rules'}:
        raise ValueError('local outbox accepts no destinations, credentials or transport configuration')
    return policy.get('enabled', False), rules


def plan(incident, policy):
    enabled, rules = validate_policy(policy)
    if not enabled:
        return []
    if not isinstance(incident, dict) or not re.fullmatch('[a-f0-9]{64}', str(incident.get('event_id', ''))):
        raise ValueError('valid incident event ID required')
    result = incident.get('result')
    # Dry-run/observed outcomes must never produce recovery/failure claims.
    candidates = []
    if incident.get('severity') == 'CRITICAL':
        candidates.append('critical_detection')
    if incident.get('dry_run') is False and result == 'response_failed':
        candidates.append('response_failed')
    if incident.get('dry_run') is False and result == 'response_complete':
        candidates.append('recovery_complete')
    rows = []
    for kind in candidates:
        if kind not in rules:
            continue
        key = digest({'event_id': incident['event_id'], 'kind': kind, 'dry_run': bool(incident.get('dry_run'))})
        # No event output, arbitrary note text, commands, destinations or secrets.
        rows.append({'notification_id': key, 'event_id': incident['event_id'], 'kind': kind,
                     'time': utcnow(), 'state': 'pending_local_review', 'delivered': False,
                     'dry_run_evidence': bool(incident.get('dry_run')),
                     'summary': {'critical_detection': 'Critical classified event retained; investigation required.',
                                 'response_failed': 'Response reported failure; inspect real workload state before recovery.',
                                 'recovery_complete': 'Response verification reported complete; retained evidence requires review.'}[kind],
                     'limitation': 'Local outbox only. No recipient configured, no external send attempted.'})
    return rows


def enqueue(root, incident, policy):
    rows = plan(incident, policy)
    if not rows:
        return {'enabled': False if not policy.get('enabled', False) else True,
                'queued': 0, 'external_sends': 0}
    root = Path(root)
    queued = 0
    # Durable claims fail closed on interrupted writes. Do not retry blindly.
    with file_lock(root / 'notification-outbox'):
        claims = Claims(root / 'notifications')
        for row in rows:
            if not claims.claim(row['notification_id']):
                continue
            append_jsonl(root / 'notifications.jsonl', row)
            claims.finish(row['notification_id'], 'pending_local_review')
            queued += 1
    return {'enabled': True, 'queued': queued, 'external_sends': 0}


def inspect(root):
    from phase2.reconcile import claim_snapshot
    import sqlite3
    root = Path(root)
    rows = read_jsonl(root / 'notifications.jsonl', 1000)
    try:
        snapshot = claim_snapshot(root / 'notifications' / 'claims.sqlite3')
        claims = snapshot.pop('rows')
        unresolved = [r for r in claims if r['state'] == 'processing']
    except (OSError, sqlite3.Error):
        snapshot, unresolved = {'available': False}, []
    return {'records': rows, 'historical': True, 'transport_implemented': False,
            'external_sends': 0, 'claim_window': snapshot, 'unresolved_claims': unresolved,
            'note': 'Local plans are not delivery receipts. Processing claims may be active or interrupted; never automatically retried.'}
