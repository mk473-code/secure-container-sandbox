"""Explainable local analytics. Missing measurements remain unknown."""
from collections import Counter
from datetime import datetime, timezone
import ipaddress
from phase2.events import parse_time, TECHNIQUES


def summarize(events, incidents, violations=None, vulnerabilities=None, evidence_sources=None):
    counts = Counter(e.get('severity', 'UNKNOWN') for e in events)
    results = Counter(i.get('result', 'unknown') for i in incidents)
    durations = [i['duration_seconds'] for i in incidents
                 if i.get('result') == 'response_complete' and isinstance(i.get('duration_seconds'), (float, int))]
    runtime = max(({'CRITICAL': 40, 'ERROR': 30, 'WARNING': 15}.get(e.get('severity'), 0)
                   for e in events), default=0)
    frequency = min(10, max(0, len(events)-1))
    policy = min(20, 5*len(violations or []))
    vuln = min(20, sum({'CRITICAL': 10, 'HIGH': 5}.get(v.get('Severity'), 0)
                      for v in (vulnerabilities or [])))
    unresolved = 10 if results.get('response_failed') else 0
    factors = {'runtime_severity': runtime, 'frequency': frequency, 'policy_violations': policy,
               'known_vulnerabilities': vuln, 'response_failure': unresolved}
    return {'evidence_sources': evidence_sources or {}, 'window': 'last retained records, not complete lifetime history',
            'event_count': len(events), 'incident_count': len(incidents),
            'severity_distribution': dict(counts), 'response_results': dict(results),
            'mean_response_seconds': sum(durations)/len(durations) if durations else None,
            'detection_latency_seconds': None, 'recovery_latency_seconds': None,
            'measurement_note': 'No detection/recovery latency is reported without paired measured timestamps.',
            'risk': {'score': min(100, sum(factors.values())) if (events or incidents or violations or vulnerabilities) else None,
                     'status': 'scored' if (events or incidents or violations or vulnerabilities) else 'insufficient_evidence', 'scale': '0-100 local prioritization heuristic',
                     'factors': factors, 'warning': 'Missing evidence is not zero risk. This is not a security guarantee.'},
            'coverage': [{'rule': r, **t, 'observed': any(e.get('rule') == r for e in events)}
                         for r, t in TECHNIQUES.items()],
            'gaps': ['Mappings do not establish detection effectiveness or complete ATT&CK coverage.',
                     'Network, escalation and image-integrity events require verified collectors.']}


def advisory(events, incidents, **inputs):
    stats = summarize(events, incidents, **inputs)
    recommendations = []
    if stats['response_results'].get('response_failed'):
        recommendations.append('Inspect failed recovery records before restoring replicas. Verify identity and image digest.')
    if stats['severity_distribution'].get('CRITICAL'):
        recommendations.append('Review shell and sensitive-file events with workload context; validate whether activity was authorized.')
    if not events:
        recommendations.append('No events retained. Verify the live collector rather than assume a clean environment.')
    return {'provider': 'deterministic-local', 'advisory_only': True,
            'event_count': len(events), 'recommendations': recommendations,
            'limitations': ['No automatic root-cause conclusion.', 'No commands are executed by this analysis.'],
            'analytics': stats}


def validate_indicators(payload):
    if not isinstance(payload, list) or len(payload) > 1000:
        raise ValueError('indicator import must be a list of at most 1000 records')
    result = []
    for item in payload:
        if not isinstance(item, dict) or item.get('type') not in ('ip', 'sha256'):
            raise ValueError('supported indicator types: ip, sha256')
        value = str(item.get('value', ''))
        if item['type'] == 'ip':
            value = str(ipaddress.ip_address(value))
        else:
            import re
            if not re.fullmatch(r'[0-9a-fA-F]{64}', value):
                raise ValueError('invalid SHA256 indicator')
            value = value.lower()
        source = item.get('source')
        if not isinstance(source, str) or not source.strip() or len(source) > 200:
            raise ValueError('source attribution is required')
        result.append({'type': item['type'], 'value': value, 'source': source,
                       'note': 'Operator-imported; source is not independently authenticated.'})
    return result


def match_indicators(events, indicators):
    # Match only structured indicator fields. Never substring-match the whole
    # untrusted output text and call it a confirmed threat.
    matches = []
    for event in events:
        for indicator in indicators:
            key = 'destination_ip' if indicator['type'] == 'ip' else 'image_sha256'
            if event.get(key) == indicator['value']:
                matches.append({'event_id': event.get('event_id'), 'indicator': indicator,
                                'assessment': 'indicator match; investigation required'})
    return matches


def retained_inputs(scans, postures):
    """Use latest identified report per target/mode, never count repeated scans twice.

    Historical reports without source identity remain visible but are not promoted
    into scored evidence. A static posture report is not live enforcement proof.
    """
    latest = {}
    for row in scans:
        if (row.get('mode') in ('source', 'image') and isinstance(row.get('target'), str)):
            latest[(row['mode'], row['target'])] = row
    vulnerabilities = []
    supply_violations = []
    assessed = 0
    unavailable = 0
    for row in latest.values():
        if row.get('available') is not True or row.get('result') not in ('PASS', 'BLOCK'):
            unavailable += 1
            continue
        findings = row.get('vulnerabilities')
        if not isinstance(findings, list):
            unavailable += 1
            continue
        assessed += 1
        for key in ('secret_count', 'misconfiguration_count'):
            if isinstance(row.get(key), int) and row[key] > 0:
                supply_violations.append({'source': 'retained_scan', 'target': row['target'], 'reason': key, 'count': row[key]})
        seen = set()
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            key = tuple(str(finding.get(k)) for k in ('VulnerabilityID', 'PkgName', 'InstalledVersion'))
            if key not in seen:
                seen.add(key)
                vulnerabilities.append(finding)
    posture = postures[-1] if postures else {}
    violations = posture.get('violations') if isinstance(posture.get('violations'), list) else []
    return {'vulnerabilities': vulnerabilities, 'violations': violations + supply_violations,
            'evidence_sources': {'assessed_scan_targets': assessed, 'unassessed_scan_targets': unavailable,
                                 'posture_report_available': isinstance(posture.get('violations'), list),
                                 'scope': 'latest retained identified scan per target/mode and latest supplied-object posture report; not live state'}}
