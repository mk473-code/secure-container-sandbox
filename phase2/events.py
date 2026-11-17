"""Strict normalized event contract. No commands are accepted from events."""
from datetime import datetime, timezone
import re
from phase2.storage import digest, utcnow
from monitoring.detector import SANDBOX_RULES

TECHNIQUES = {
    'Sandbox Shell Spawned': {'id': 'T1059.004', 'tactic': 'Execution', 'name': 'Unix Shell'},
    'Sandbox Sensitive File Access': {'id': 'T1552.001', 'tactic': 'Credential Access', 'name': 'Credentials In Files'},
    'Sandbox Package Manager Execution': {'id': 'T1105', 'tactic': 'Command and Control', 'name': 'Ingress Tool Transfer'},
    'Sandbox Unexpected Binary Execution': {'id': 'T1059', 'tactic': 'Execution', 'name': 'Command and Scripting Interpreter'},
}
NAME = re.compile(r'^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$')


def parse_time(value):
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError('missing or invalid event timestamp')
    try:
        # Falco may supply nanoseconds; datetime accepts and truncates them.
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise ValueError('invalid event timestamp') from None
    if stamp.tzinfo is None:
        raise ValueError('event timestamp must include timezone')
    return stamp.astimezone(timezone.utc)


def redact_output(value):
    text = str(value)[:4000]
    text = re.sub(r'(?i)(password|passwd|secret|token|api[_-]?key)([=:\s]+)[^\s,;]+',
                  r'\1\2[REDACTED]', text)
    text = re.sub(r'(?i)(bearer\s+)[a-z0-9._~+/=-]+', r'\1[REDACTED]', text)
    text = re.sub(r'(://)[^\s/@:]+:[^\s/@]+@', r'\1[REDACTED]@', text)
    return text


def normalize(event):
    if not isinstance(event, dict):
        raise ValueError('event must be an object')
    fields = event.get('output_fields') or {}
    if not isinstance(fields, dict):
        raise ValueError('output_fields must be an object')
    rule = event.get('rule')
    if rule not in SANDBOX_RULES:
        raise ValueError('unknown detection rule')
    severity = str(event.get('severity') or event.get('priority') or '').upper()
    if severity != SANDBOX_RULES[rule]:
        raise ValueError('severity does not match deterministic rule policy')
    row = {'time': parse_time(event.get('time')).isoformat(), 'rule': rule,
           'severity': severity,
           'namespace': event.get('namespace') or fields.get('k8s.ns.name'),
           'pod': event.get('pod') or fields.get('k8s.pod.name'),
           'pod_uid': event.get('pod_uid') or fields.get('k8s.pod.uid'),
           'container_id': event.get('container_id') or fields.get('container.full_id') or fields.get('container.id'),
           'container': event.get('container') if isinstance(event.get('container'), str) else fields.get('container.name'),
           'image': event.get('image') or fields.get('container.image.repository'),
           'output': redact_output(event.get('output', ''))}
    for key in ('namespace', 'pod'):
        if not isinstance(row[key], str) or not NAME.fullmatch(row[key]):
            raise ValueError('missing or invalid ' + key)
    # A stable digest is recomputed. Never trust a sender-selected event id.
    row['event_id'] = digest({k: row[k] for k in ('time', 'rule', 'namespace', 'pod', 'pod_uid', 'container_id', 'output')})
    row['mitre'] = TECHNIQUES[rule]
    row['mitre_note'] = 'Contextual mapping, not proof that an attack succeeded.'
    row['received_at'] = utcnow()
    return row


def validate_fresh(event, now=None, max_age=120, future_skew=10):
    age = ((now or datetime.now(timezone.utc)) - parse_time(event['time'])).total_seconds()
    if age > max_age:
        raise ValueError('stale_event')
    if age < -future_skew:
        raise ValueError('future_event')
    return age
