"""Consume genuine Falco JSONL on stdin. Dry-run is the default.

Example: kubectl --context YOUR_CONTEXT -n monitoring logs -f POD -c falco
  --since=30s | python -m phase2.worker

Missing identity metadata rejects enforcement. Do not invent UIDs from pod names.
Use a trusted collector/enricher when Falco cannot emit pod UID/container name.
"""
import argparse
import json
from pathlib import Path
import sys
import sqlite3

from phase2.events import normalize, validate_fresh
from phase2.response import Engine, Kubectl
from phase2.storage import append_jsonl, data_root, utcnow, Claims


def consume(stream, engine, enforce=False, enricher=None):
    totals = {'processed': 0, 'rejected': 0, 'duplicates': 0}
    intake_claims = Claims(engine.root / 'intake')
    while True:
        line = stream.readline(262145)
        if not line:
            break
        if len(line) > 262144:
            totals['rejected'] += 1
            print('Rejected: oversized input; stream stopped without parsing its remainder', file=sys.stderr, flush=True)
            break
        if not line.strip():
            continue
        try:
            if len(line) > 262144:
                raise ValueError('oversized_event')
            raw = json.loads(line)
            identity_evidence = None
            if enricher is not None:
                raw, identity_evidence = enricher(raw)
            event = normalize(raw)
            if identity_evidence is not None:
                event['identity_evidence'] = identity_evidence
            validate_fresh(event, max_age=engine.policy.get('max_event_age_seconds', 120))
            # Recorded separately from historical Phase 1 logs. Only this
            # live stdin input drives response evaluation, never log replay.
            if not intake_claims.claim(event['event_id']):
                totals['duplicates'] += 1
                continue
            append_jsonl(engine.root / 'events.jsonl', event)
            result = engine.process(raw, enforce=enforce)
            intake_claims.finish(event['event_id'], result['result'])
            # Notification planning happens after core evidence is durable. A
            # local outbox failure must not turn a completed response into a retry.
            from phase2.notifications import enqueue
            try:
                notification = enqueue(engine.root, result, engine.policy.get('notifications', {}))
                if notification.get('enabled'):
                    print('Local notification plans queued: ' + str(notification['queued']) + '; external sends: 0', file=sys.stderr, flush=True)
            except (ValueError, OSError, RuntimeError, sqlite3.Error) as exc:
                print('Local notification outbox unavailable: ' + type(exc).__name__ + '; no delivery attempted', file=sys.stderr, flush=True)
            totals['processed'] += 1
            totals['duplicates'] += result['result'] == 'duplicate_ignored'
            print(json.dumps(result), flush=True)
        except (ValueError, KeyError, OSError, RuntimeError) as exc:
            totals['rejected'] += 1
            append_jsonl(engine.root / 'rejected.jsonl', {'time': utcnow(), 'reason': str(exc)[:200]})
            print('Rejected: ' + str(exc)[:200], file=sys.stderr, flush=True)
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy', default='policies/phase2.json')
    parser.add_argument('--data-dir', type=Path, default=data_root())
    parser.add_argument('--enforce', action='store_true', help='Also requires SCS_ENABLE_ENFORCEMENT=1 and verified live identity')
    parser.add_argument('--enrich-from-cluster', action='store_true',
                        help='Optional read-only full-container-ID correlation in the explicit policy context')
    args = parser.parse_args()
    policy = json.loads(Path(args.policy).read_text())
    enricher = None
    if args.enrich_from_cluster:
        from phase2.collector import enrich
        cluster = Kubectl(policy.get('kube_context'))
        enricher = lambda raw: enrich(raw, policy, cluster)
    totals = consume(sys.stdin, Engine(args.data_dir, policy), args.enforce, enricher)
    print(json.dumps(totals), file=sys.stderr)
    return 1 if totals['rejected'] else 0


if __name__ == '__main__':
    sys.exit(main())
