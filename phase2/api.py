"""Authenticated Phase 2 API, additive to the existing seven-module API.

Bearer tokens are configured in environment, held in memory by the browser only.
New reads accept analyst or admin; writes require admin and are audited.
No endpoint runs a shell command or accepts an arbitrary filesystem path.
"""
import csv
import hmac
import io
import json
import os
from pathlib import Path
import re
import time
import threading
from flask import Blueprint, Response, g, jsonify, request

from phase2 import cloud
from phase2.events import TECHNIQUES
from phase2.intelligence import advisory, match_indicators, summarize, validate_indicators, retained_inputs
from phase2.storage import Audit, append_jsonl, data_root, read_jsonl, utcnow

bp = Blueprint('phase2', __name__, url_prefix='/api/v2')
_RATE_BUCKETS = {}
_RATE_LOCK = threading.Lock()


def records(name):
    return read_jsonl(data_root() / name, 1000)


@bp.before_request
def authorize():
    if request.content_length and request.content_length > 262144:
        return jsonify(error='request_too_large'), 413
    header = request.headers.get('Authorization', '')
    supplied = header[7:] if header.startswith('Bearer ') else ''
    admin = os.environ.get('SCS_ADMIN_TOKEN', '')
    analyst = os.environ.get('SCS_ANALYST_TOKEN', '')
    if not admin and not analyst:
        return jsonify(error='auth_not_configured'), 503
    role = None
    if supplied and admin and hmac.compare_digest(supplied, admin):
        role = 'admin'
    elif supplied and analyst and hmac.compare_digest(supplied, analyst):
        role = 'analyst'
    if not role:
        return jsonify(error='unauthorized'), 401
    if request.method != 'GET' and role != 'admin':
        return jsonify(error='admin_required'), 403
    g.phase2_role = role
    if os.environ.get('SCS_RATE_LIMIT_ENABLED', '1').lower() not in ('0', 'false'):
        import hashlib
        key = (hashlib.sha256(supplied.encode()).hexdigest(), request.method != 'GET')
        now = time.monotonic()
        limit = 30 if request.method != 'GET' else 300
        with _RATE_LOCK:
            old = [k for k, v in _RATE_BUCKETS.items() if now - v[0] > 60]
            for k in old:
                del _RATE_BUCKETS[k]
            stamp, count = _RATE_BUCKETS.get(key, (now, 0))
            _RATE_BUCKETS[key] = (stamp, count + 1)
            if count >= limit:
                return jsonify(error='rate_limit_exceeded'), 429



@bp.after_request
def secure_response(response):
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-SCS-Record-Window'] = 'latest-1000-per-log'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


@bp.errorhandler(ValueError)
def invalid(exc):
    return jsonify(error=str(exc)[:180]), 400


@bp.errorhandler(OSError)
def storage_error(exc):
    return jsonify(error='storage_unavailable'), 503


@bp.get('/overview')
def overview():
    events, incidents = records('events.jsonl'), records('incidents.jsonl')
    return jsonify(analytics=summarize(events, incidents, **retained_inputs(records('supply-chain.jsonl'), records('posture.jsonl'))), cloud=cloud.status(),
                   role=g.phase2_role, enforcement_enabled=os.environ.get('SCS_ENABLE_ENFORCEMENT') == '1',
                   capabilities={'events': True, 'audit': True, 'analytics': True,
                                 'live_cluster_verified': False, 'network_enforcement_verified': False,
                                 'cloud_sync_verified': False}, time=utcnow())


@bp.get('/events')
def events():
    rows = records('events.jsonl')
    severity = request.args.get('severity')
    query = request.args.get('q', '').lower()[:100]
    if severity:
        rows = [r for r in rows if r.get('severity') == severity.upper()]
    if query:
        rows = [r for r in rows if query in json.dumps(r).lower()]
    return jsonify(records=rows[-200:], historical=True, time=utcnow())


@bp.get('/incidents')
def incidents():
    return jsonify(records=records('incidents.jsonl')[-200:], historical=True)


@bp.get('/incidents/<event_id>')
def incident(event_id):
    rows = [r for r in records('incidents.jsonl') if r.get('event_id') == event_id]
    if not rows:
        return jsonify(error='not_found'), 404
    related = [r for r in records('events.jsonl') if r.get('event_id') == event_id]
    notes = [r for r in records('notes.jsonl') if r.get('event_id') == event_id]
    from phase2.investigation import timeline
    return jsonify(incidents=rows, evidence=related, notes=notes,
                   investigation=timeline(event_id, related, rows, notes, records('audit.jsonl')))


@bp.post('/incidents/<event_id>/notes')
def add_note(event_id):
    if not re.fullmatch(r'[a-f0-9]{64}', event_id):
        return jsonify(error='invalid_event_id'), 400
    if not any(r.get('event_id') == event_id for r in records('incidents.jsonl')):
        return jsonify(error='not_found'), 404
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not isinstance(payload.get('note'), str) or not 1 <= len(payload['note']) <= 2000:
        return jsonify(error='note_must_be_1_to_2000_characters'), 400
    state = payload.get('state', 'investigating')
    if state not in ('open', 'investigating', 'resolved', 'false_positive'):
        return jsonify(error='invalid_state'), 400
    # Store as data. Never treat note content as a command or render as HTML.
    row = {'event_id': event_id, 'time': utcnow(), 'note': payload['note'], 'state': state, 'actor': 'admin'}
    audit = Audit(data_root())
    audit.append('incident_note', 'admin', {}, 'add_note', state, event_id)
    append_jsonl(data_root() / 'notes.jsonl', row)
    return jsonify(saved=True), 201


@bp.get('/audit')
def audit():
    return jsonify(records=records('audit.jsonl')[-200:], verification=Audit(data_root()).verify(request.args.get('head')))


@bp.get('/analysis')
def analysis():
    return jsonify(advisory(records('events.jsonl'), records('incidents.jsonl'),
                            **retained_inputs(records('supply-chain.jsonl'), records('posture.jsonl'))))


@bp.get('/coverage')
def coverage():
    return jsonify(mappings=TECHNIQUES, note='Proposed contextual mappings. Not proof of coverage or successful attacks.')


@bp.get('/threat-intelligence')
def threat_intelligence():
    indicators = records('indicators.jsonl')
    return jsonify(indicators=indicators, matches=match_indicators(records('events.jsonl'), indicators))


@bp.post('/threat-intelligence')
def import_indicators():
    indicators = validate_indicators(request.get_json(silent=True))
    Audit(data_root()).append('indicator_import', 'admin', {}, 'import', 'accepted:'+str(len(indicators)))
    for row in indicators:
        append_jsonl(data_root() / 'indicators.jsonl', row)
    return jsonify(imported=len(indicators)), 201


@bp.get('/export/<kind>')
def export(kind):
    if kind not in ('events', 'incidents', 'audit'):
        return jsonify(error='unknown_export'), 404
    rows = records(kind+'.jsonl')
    if request.args.get('format') == 'pdf':
        from phase2.reports import pdf_report
        return Response(pdf_report(kind.title()+' evidence report', rows), mimetype='application/pdf',
                        headers={'Content-Disposition': 'attachment; filename='+kind+'.pdf'})
    if request.args.get('format', 'json') == 'csv':
        output = io.StringIO()
        fields = sorted({k for row in rows for k in row})
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            values = {}
            for key, value in row.items():
                text = json.dumps(value) if isinstance(value, (dict, list)) else str(value or '')
                # Prevent spreadsheet formula execution on exported untrusted data.
                values[key] = "'"+text if text.lstrip().startswith(('=', '+', '-', '@')) else text
            writer.writerow(values)
        return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename='+kind+'.csv'})
    return Response(json.dumps(rows, indent=2), mimetype='application/json', headers={'Content-Disposition': 'attachment; filename='+kind+'.json'})


@bp.get('/supply-chain')
def supply_chain():
    rows = records('supply-chain.jsonl')
    return jsonify(available=bool(rows), records=rows[-20:], historical=True,
                   fetched_at=utcnow(), record_window='latest 20 reports from latest 1000 retained records',
                   source_scope='Operator-retained scanner output; no current target identity or freshness guarantee',
                   scan_triggered=False,
                   note='Only retained operator-generated scan reports. No scan is triggered by this read.')


@bp.get('/posture')
def posture():
    rows = records('posture.jsonl')
    return jsonify(available=bool(rows), records=rows[-20:], historical=True,
                   fetched_at=utcnow(), record_window='latest 20 reports from latest 1000 retained records',
                   source_scope='Operator-supplied Kubernetes objects; collection context/age not independently verified',
                   scan_triggered=False, network_enforcement_verified=False,
                   note='Static supplied-object checks only; no cluster mutation or live packet test.')


@bp.get('/reconciliation')
def reconciliation():
    from phase2.reconcile import inspect
    return jsonify(inspect(data_root()))


@bp.get('/notifications')
def notifications():
    from phase2.notifications import inspect
    return jsonify(inspect(data_root()))


@bp.get('/analytics')
def historical_analytics():
    from phase2.investigation import analytics
    return jsonify(analytics(records('events.jsonl'), records('incidents.jsonl')))
