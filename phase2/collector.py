"""Read-only identity resolution using a full immutable container ID, never name alone.

This optional trusted-management step requires Kubernetes reads in an explicit
context. It cannot authenticate arbitrary input as genuine Falco output. The
operator must pipe the real collector stream, not workload/user-supplied JSON.
"""
import copy
import re

from phase2.events import normalize, parse_time, validate_fresh
from phase2.storage import utcnow

FULL_ID = re.compile(r'^(?:(?:containerd|docker|cri-o)://)?([a-f0-9]{64})$')


def full_id(value):
    if not isinstance(value, str):
        raise ValueError('full_immutable_container_id_required')
    match = FULL_ID.fullmatch(value)
    if not match:
        raise ValueError('full_immutable_container_id_required')
    return match.group(1)


def enrich(raw, policy, cluster):
    """Return enriched raw event plus separate evidence. Performs reads only."""
    event = normalize(raw)
    validate_fresh(event, max_age=policy.get('max_event_age_seconds', 120),
                   future_skew=policy.get('future_skew_seconds', 10))
    if not policy.get('kube_context'):
        raise ValueError('explicit kube_context required for enrichment')
    if getattr(cluster, 'context', None) != policy['kube_context']:
        raise ValueError('enrichment_context_mismatch')
    scopes = [w for w in policy.get('workloads', []) if w.get('namespace') == event['namespace']]
    if len(scopes) != 1:
        raise ValueError('namespace_not_uniquely_allowlisted')
    fields = raw.get('output_fields') or {}
    for key, field in (('namespace', 'k8s.ns.name'), ('pod', 'k8s.pod.name'), ('pod_uid', 'k8s.pod.uid')):
        if raw.get(key) and fields.get(field) and raw[key] != fields[field]:
            raise ValueError('conflicting_event_identity_fields')
    supplied = raw.get('container_id') or fields.get('container.full_id')
    identifier = full_id(supplied)
    short = fields.get('container.id')
    if short and (not isinstance(short, str) or not re.fullmatch('[a-f0-9]{12,64}', short)
                  or not identifier.startswith(short)):
        raise ValueError('conflicting_container_id_fields')
    if fields.get('container.full_id') and full_id(fields['container.full_id']) != identifier:
        raise ValueError('conflicting_full_container_id_fields')
    pod = cluster.get('pod', event['pod'], event['namespace'])
    metadata = pod.get('metadata', {})
    if (metadata.get('name') != event['pod'] or metadata.get('namespace') != event['namespace']
            or not isinstance(metadata.get('uid'), str) or not metadata['uid']
            or metadata.get('deletionTimestamp') is not None):
        raise ValueError('live_pod_identity_not_proven')
    if event.get('pod_uid') and event['pod_uid'] != metadata['uid']:
        raise ValueError('event_pod_uid_mismatch')
    if parse_time(event['time']) < parse_time(metadata.get('creationTimestamp')):
        raise ValueError('event_precedes_pod_creation')
    statuses = pod.get('status', {})
    containers = []
    for key in ('containerStatuses', 'initContainerStatuses', 'ephemeralContainerStatuses'):
        entries = statuses.get(key) or []
        if not isinstance(entries, list) or any(not isinstance(row, dict) for row in entries):
            raise ValueError('invalid_live_container_status')
        containers.extend(entries)
    matches = []
    for status in containers:
        value = status.get('containerID')
        if isinstance(value, str) and FULL_ID.fullmatch(value) and full_id(value) == identifier:
            matches.append(status)
    if len(matches) != 1:
        raise ValueError('full_container_id_not_uniquely_matched')
    status = matches[0]
    name = status.get('name')
    if name != scopes[0].get('container'):
        raise ValueError('container_not_allowlisted')
    if event.get('container') and event['container'] != name:
        raise ValueError('event_container_name_mismatch')
    started = status.get('state', {}).get('running', {}).get('startedAt')
    if not started or parse_time(event['time']) < parse_time(started):
        raise ValueError('container_not_running_at_event_time')
    # Names locate a candidate; only immutable ID + live status resolves its UID.
    enriched = copy.deepcopy(raw)
    enriched.update(pod_uid=metadata['uid'], container=name, container_id=identifier)
    evidence = {'method': 'read_only_full_container_id_match', 'observed_at': utcnow(),
                'context': policy['kube_context'], 'pod_uid': metadata['uid'],
                'container_id': identifier, 'container_started_at': started,
                'limitation': 'Live metadata correlation, not independent proof of Falco authenticity or safe enforcement.'}
    return enriched, evidence
