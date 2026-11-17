"""Historical investigation views over retained evidence, never live attribution."""
from collections import Counter, defaultdict
import math

from phase2.events import parse_time


def timestamp(row):
    try:
        return parse_time(row.get('time'))
    except (ValueError, TypeError):
        return None


def analytics(events, incidents):
    days = defaultdict(lambda: {'events': 0, 'incidents': 0, 'critical': 0})
    workloads = defaultdict(lambda: {'events': 0, 'incidents': 0, 'response_failures': 0})
    invalid_times = 0
    for kind, rows in (('events', events), ('incidents', incidents)):
        for row in rows:
            stamp = timestamp(row)
            if stamp is None:
                invalid_times += 1
            else:
                day = stamp.date().isoformat()
                days[day][kind] += 1
                if kind == 'events' and row.get('severity') == 'CRITICAL':
                    days[day]['critical'] += 1
            namespace, pod_uid = row.get('namespace'), row.get('pod_uid') or row.get('old_pod_uid')
            # Names are only a display label, never identity correlation proof.
            key = (namespace or 'unknown', pod_uid or 'unresolved')
            workloads[key][kind] += 1
            if kind == 'incidents' and row.get('result') == 'response_failed':
                workloads[key]['response_failures'] += 1
    live = [r for r in incidents if r.get('dry_run') is False and r.get('result') in ('response_complete', 'response_failed')]
    success = sum(r['result'] == 'response_complete' for r in live)
    durations = [r['duration_seconds'] for r in live if isinstance(r.get('duration_seconds'), (int, float))
                 and not isinstance(r['duration_seconds'], bool) and math.isfinite(r['duration_seconds']) and r['duration_seconds'] >= 0]
    ingestion = []
    rejected_pairs = 0
    for row in events:
        try:
            delta = (parse_time(row.get('received_at')) - parse_time(row.get('time'))).total_seconds()
            if delta < 0:
                raise ValueError('negative clock delta')
            ingestion.append(delta)
        except (ValueError, TypeError):
            rejected_pairs += 1
    return {'scope': 'retained record window only, not lifetime or live state',
            'daily_utc': [{'day': day, **value} for day, value in sorted(days.items())],
            'workloads': [{'namespace': key[0], 'pod_uid': None if key[1] == 'unresolved' else key[1],
                           'identity_resolved': key[1] != 'unresolved', **value} for key, value in sorted(workloads.items())],
            'invalid_record_timestamps': invalid_times,
            'response_measurements': {'sample_size': len(live), 'successful': success,
                                      'failed': len(live) - success, 'success_fraction': success / len(live) if live else None,
                                      'duration_sample_size': len(durations),
                                      'mean_duration_seconds': sum(durations) / len(durations) if durations else None,
                                      'note': 'Retained non-dry-run response outcomes only; not independently verified live success.'},
            'event_to_intake': {'sample_size': len(ingestion), 'unusable_pairs': rejected_pairs,
                                'mean_seconds': sum(ingestion) / len(ingestion) if ingestion else None,
                                'max_seconds': max(ingestion) if ingestion else None,
                                'note': 'Collector event timestamp to local receipt, not kernel detection latency. Clock skew/transport affect this value.'},
            'accuracy': {'false_positive_rate': None, 'false_negative_rate': None,
                         'note': 'No labeled evaluation population; accuracy cannot be inferred from incident notes.'}}


def timeline(event_id, events, incidents, notes, audit):
    items = []
    for kind, rows in (('event', events), ('incident', incidents), ('note', notes), ('audit', audit)):
        for row in rows:
            if row.get('event_id') != event_id:
                continue
            stamp = timestamp(row)
            items.append({'kind': kind, 'time': stamp.isoformat() if stamp else None, 'record': row})
    items.sort(key=lambda row: (row['time'] is None, row['time'] or '', row['kind']))
    usable_notes = [row for row in items if row['kind'] == 'note' and row['time'] is not None]
    lifecycle = usable_notes[-1]['record'].get('state') if usable_notes else None
    return {'event_id': event_id, 'timeline': items, 'latest_recorded_lifecycle': lifecycle,
            'scope': 'exact retained event-ID match only; record ordering is not proof of causality or current workload health'}
