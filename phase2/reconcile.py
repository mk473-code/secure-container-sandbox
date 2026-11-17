"""Read-only evidence/claim reconciliation. Never retries effects or clears claims."""
import json
from pathlib import Path
import sqlite3

from phase2.storage import Audit, MAX_LOG_BYTES, bounded_lines, data_root, utcnow


def claim_snapshot(path):
    path = Path(path)
    if not path.exists():
        return {'count': 0, 'rows': [], 'window_complete': True}
    if path.stat().st_size > MAX_LOG_BYTES:
        raise OSError('claim database exceeds inspection budget')
    with sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=2) as db:
        db.set_progress_handler(lambda: 1, 100000)
        rows = db.execute('SELECT id, state, time FROM claims ORDER BY rowid DESC LIMIT 1001').fetchall()
    return {'rows': [{'event_id': r[0], 'state': r[1], 'time': r[2]} for r in rows[:1000]],
            'window_complete': len(rows) <= 1000}


def indexed_evidence(path):
    if not Path(path).exists():
        return {}
    result = {}
    for line in bounded_lines(path):
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError('evidence record must be an object')
        event_id = row.get('event_id')
        if isinstance(event_id, str):
            result[event_id] = row.get('result', row.get('action', 'present'))
    return result


def inspect(root):
    """Unresolved does not mean interrupted: a writer might still be active."""
    root = Path(root)
    report = {'time': utcnow(), 'read_only': True, 'automatic_retry': False,
              'warning': 'Processing may be active or interrupted. Inspect real state before manual recovery. No claim is cleared.',
              'issues': [], 'claims': {}, 'evidence': {}}
    evidence = {}
    for name in ('events', 'incidents', 'audit'):
        try:
            evidence[name] = indexed_evidence(root / (name + '.jsonl'))
            report['evidence'][name] = {'available': True, 'unique_event_ids': len(evidence[name])}
        except (OSError, ValueError, UnicodeError) as exc:
            report['evidence'][name] = {'available': False, 'error': type(exc).__name__}
    try:
        report['audit_verification'] = Audit(root).verify()
    except OSError as exc:
        report['audit_verification'] = {'valid': False, 'error': type(exc).__name__}
    for scope, directory in (('enforcement', root), ('intake', root / 'intake')):
        try:
            snapshot = claim_snapshot(directory / 'claims.sqlite3')
            rows = snapshot.pop('rows')
            report['claims'][scope] = dict(snapshot, inspected=len(rows))
            for row in rows:
                event_id = row['event_id']
                reasons = []
                if row['state'] == 'processing':
                    reasons.append('processing_active_or_interrupted')
                for name in ('events', 'incidents', 'audit'):
                    if name in evidence and event_id not in evidence[name]:
                        reasons.append('missing_' + name + '_evidence')
                if row['state'] != 'processing':
                    for name in ('incidents', 'audit'):
                        if event_id in evidence.get(name, {}) and evidence[name][event_id] != row['state']:
                            reasons.append(name + '_result_disagrees_with_claim')
                if reasons:
                    report['issues'].append(dict(row, scope=scope, reasons=reasons))
        except (OSError, sqlite3.Error) as exc:
            report['claims'][scope] = {'available': False, 'error': type(exc).__name__}
    report['complete'] = (all(v['available'] for v in report['evidence'].values()) and
                          all(v.get('window_complete', False) for v in report['claims'].values()))
    report['status'] = 'review_required' if report['issues'] or not report['complete'] or not report['audit_verification']['valid'] else 'no_inconsistency_observed'
    if report['status'] == 'no_inconsistency_observed' and not any(v['inspected'] for v in report['claims'].values()):
        report['status'] = 'insufficient_claim_evidence'
    report['limitation'] = 'Latest 1000 claims per scope, bounded logs. This is not live cluster verification or authorization to retry.'
    return report


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=data_root())
    args = parser.parse_args()
    print(json.dumps(inspect(args.data_dir), indent=2))
