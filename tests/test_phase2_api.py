import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.app import create_app
from phase2.storage import append_jsonl
from phase2.worker import consume
from phase2.response import Engine
from phase2 import cloud
from phase2.supply import trivy_scan, dockerfile_checks, verify_signature
from phase2.posture import audit_objects
from phase2.intelligence import summarize, validate_indicators, match_indicators
from test_phase2_runtime import event, deployment


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {'SCS_DATA_DIR': self.tmp.name, 'SCS_ADMIN_TOKEN': 'test-admin',
                                          'SCS_ANALYST_TOKEN': 'test-analyst', 'SCS_RATE_LIMIT_ENABLED': '0'})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = create_app().test_client()
        self.admin = {'Authorization': 'Bearer test-admin'}
        self.analyst = {'Authorization': 'Bearer test-analyst'}

    def test_auth_required(self):
        self.assertEqual(self.client.get('/api/v2/overview').status_code, 401)

    def test_reads_and_unknown_metrics(self):
        r = self.client.get('/api/v2/overview', headers=self.analyst)
        self.assertEqual(r.status_code, 200)
        self.assertIsNone(r.json['analytics']['mean_response_seconds'])
        self.assertIsNone(r.json['analytics']['risk']['score'])
        self.assertEqual(r.json['analytics']['risk']['status'], 'insufficient_evidence')
        self.assertFalse(r.json['capabilities']['live_cluster_verified'])
        self.assertEqual(r.headers['Cache-Control'], 'no-store')

    def test_reconciliation_requires_auth_and_is_read_only(self):
        self.assertEqual(self.client.get('/api/v2/reconciliation').status_code, 401)
        result = self.client.get('/api/v2/reconciliation', headers=self.analyst)
        self.assertEqual(result.status_code, 200)
        self.assertTrue(result.json['read_only'])
        self.assertFalse(result.json['automatic_retry'])

    def test_storage_cap_returns_unavailable_not_zero(self):
        append_jsonl(self.root / 'events.jsonl', {'output': 'test'})
        with patch('phase2.storage.MAX_LOG_BYTES', 1):
            result = self.client.get('/api/v2/overview', headers=self.analyst)
        self.assertEqual(result.status_code, 503)
        self.assertNotIn('analytics', result.json)

    def test_export_window_disclosed(self):
        result = self.client.get('/api/v2/export/events', headers=self.analyst)
        self.assertEqual(result.headers['X-SCS-Record-Window'], 'latest-1000-per-log')

    def test_retained_supply_and_posture_feed_risk(self):
        append_jsonl(self.root / 'supply-chain.jsonl', {'mode': 'image', 'target': 'fixture', 'available': True,
                    'result': 'BLOCK', 'vulnerabilities': [{'VulnerabilityID': 'fixture', 'Severity': 'HIGH'}]})
        append_jsonl(self.root / 'posture.jsonl', {'violations': [{'reason': 'fixture'}]})
        result = self.client.get('/api/v2/overview', headers=self.analyst).json['analytics']
        self.assertEqual(result['risk']['factors']['known_vulnerabilities'], 5)
        self.assertEqual(result['risk']['factors']['policy_violations'], 5)
        self.assertEqual(result['evidence_sources']['assessed_scan_targets'], 1)

    def test_local_notification_read_requires_auth_and_never_sends(self):
        self.assertEqual(self.client.get('/api/v2/notifications').status_code, 401)
        result = self.client.get('/api/v2/notifications', headers=self.analyst)
        self.assertEqual(result.status_code, 200)
        self.assertFalse(result.json['transport_implemented'])
        self.assertEqual(result.json['external_sends'], 0)

    def test_historical_analytics_auth_and_unknown_metrics(self):
        self.assertEqual(self.client.get('/api/v2/analytics').status_code, 401)
        result = self.client.get('/api/v2/analytics', headers=self.analyst)
        self.assertEqual(result.status_code, 200)
        self.assertIsNone(result.json['response_measurements']['success_fraction'])
        self.assertIsNone(result.json['accuracy']['false_negative_rate'])

    def test_incident_timeline_includes_matching_evidence_only(self):
        eid = 'a' * 64
        append_jsonl(self.root / 'events.jsonl', {'event_id': eid, 'time': '2026-11-17T00:00:00Z'})
        append_jsonl(self.root / 'incidents.jsonl', {'event_id': eid, 'time': '2026-11-17T00:00:01Z'})
        append_jsonl(self.root / 'notes.jsonl', {'event_id': eid, 'time': '2026-11-17T00:00:02Z', 'state': 'investigating'})
        result = self.client.get('/api/v2/incidents/' + eid, headers=self.analyst)
        self.assertEqual([r['kind'] for r in result.json['investigation']['timeline']], ['event', 'incident', 'note'])
        self.assertEqual(result.json['investigation']['latest_recorded_lifecycle'], 'investigating')

    def test_report_reads_disclose_window_and_never_scan(self):
        append_jsonl(self.root / 'supply-chain.jsonl', {'result': 'unassessed', 'target': 'fixture'})
        append_jsonl(self.root / 'posture.jsonl', {'violations': [], 'time': 'fixture-unknown'})
        with patch('phase2.supply.trivy_scan') as scan, patch('phase2.response.Kubectl.run') as cluster:
            for endpoint in ('supply-chain', 'posture'):
                result = self.client.get('/api/v2/' + endpoint, headers=self.analyst)
                self.assertEqual(result.status_code, 200)
                self.assertFalse(result.json['scan_triggered'])
                self.assertIn('latest 20', result.json['record_window'])
                self.assertTrue(result.json['historical'])
                self.assertIn('fetched_at', result.json)
            scan.assert_not_called()
            cluster.assert_not_called()

    def test_admin_writes_only(self):
        r = self.client.post('/api/v2/threat-intelligence', headers=self.analyst, json=[])
        self.assertEqual(r.status_code, 403)

    def test_indicator_import(self):
        payload = [{'type': 'ip', 'value': '192.0.2.1', 'source': 'operator test fixture'}]
        self.assertEqual(self.client.post('/api/v2/threat-intelligence', headers=self.admin, json=payload).status_code, 201)
        r = self.client.get('/api/v2/threat-intelligence', headers=self.analyst)
        self.assertEqual(len(r.json['indicators']), 1)

    def test_indicator_invalid(self):
        self.assertEqual(self.client.post('/api/v2/threat-intelligence', headers=self.admin, json=[{'type': 'command'}]).status_code, 400)

    def test_notes_and_details(self):
        eid = 'a'*64
        append_jsonl(self.root/'incidents.jsonl', {'event_id': eid})
        r = self.client.post('/api/v2/incidents/'+eid+'/notes', headers=self.admin,
                             json={'note': '<script>never execute</script>', 'state': 'resolved'})
        self.assertEqual(r.status_code, 201)
        detail = self.client.get('/api/v2/incidents/'+eid, headers=self.analyst)
        self.assertEqual(detail.json['notes'][0]['state'], 'resolved')

    def test_csv_injection_escaped(self):
        append_jsonl(self.root/'events.jsonl', {'output': '=1+1'})
        r = self.client.get('/api/v2/export/events?format=csv', headers=self.analyst)
        self.assertIn("'=1+1", r.text)

    def test_no_arbitrary_export(self):
        self.assertEqual(self.client.get('/api/v2/export/secrets', headers=self.analyst).status_code, 404)

    def test_filter(self):
        append_jsonl(self.root/'events.jsonl', {'rule': 'shell', 'severity': 'CRITICAL'})
        self.assertEqual(len(self.client.get('/api/v2/events?severity=warning', headers=self.analyst).json['records']), 0)

    def test_audit_api(self):
        self.assertTrue(self.client.get('/api/v2/audit', headers=self.analyst).json['verification']['valid'])

    def test_analysis_advisory(self):
        self.assertTrue(self.client.get('/api/v2/analysis', headers=self.analyst).json['advisory_only'])

    def test_worker_end_to_end_dry_run(self):
        e = event()
        engine = Engine(self.root, json.load(open('policies/phase2.json')))
        with patch('sys.stdout', io.StringIO()):
            totals = consume(io.StringIO(json.dumps(e)+'\n'+json.dumps(e)+'\n'), engine)
        self.assertEqual(totals, {'processed': 1, 'rejected': 0, 'duplicates': 1})
        r = self.client.get('/api/v2/incidents', headers=self.analyst)
        self.assertEqual(r.json['records'][0]['result'], 'dry_run_planned')

    def test_worker_rejects_historical(self):
        engine = Engine(self.root, json.load(open('policies/phase2.json')))
        totals = consume(io.StringIO(json.dumps(event(time='2020-01-01T00:00:00Z'))+'\n'), engine)
        self.assertEqual(totals['rejected'], 1)
        self.assertFalse((self.root/'incidents.jsonl').exists())

    def test_scanner_unavailable_not_pass(self):
        with patch('phase2.supply.shutil.which', return_value=None):
            self.assertEqual(trivy_scan('.')['result'], 'unavailable')
            self.assertFalse(verify_signature('repo@sha256:'+'a'*64, 'pub')['verified'])

    def test_sbom_rejects_wrong_format(self):
        with patch('phase2.supply.shutil.which', return_value='/trivy'), patch('phase2.supply.subprocess.run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = '{}'
            self.assertEqual(trivy_scan('.', 'sbom')['result'], 'error')

    def test_secret_not_returned(self):
        with patch('phase2.supply.shutil.which', return_value='/trivy'), patch('phase2.supply.subprocess.run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'fixture', 'Results': [{'Target': 'fixture', 'Class': 'secret', 'Secrets': [{'Match': 'DO-NOT-EXPOSE'}]}]})
            report = trivy_scan('.')
            self.assertNotIn('DO-NOT-EXPOSE', json.dumps(report))
            self.assertEqual(report['result'], 'BLOCK')

    def test_aws_disabled_no_calls(self):
        with patch.dict(os.environ, {'SCS_AWS_BUCKET': '', 'AWS_REGION': ''}), patch('phase2.cloud.aws') as invoke:
            self.assertFalse(cloud.health()['connected'])
            invoke.assert_not_called()

    def test_posture(self):
        self.assertTrue(audit_objects([deployment()])['violations'])
        self.assertFalse(dockerfile_checks('FROM python:3.11\nUSER root')['pass'])

    def test_explainable_risk(self):
        result = summarize([event()], [])
        self.assertEqual(result['risk']['score'], sum(result['risk']['factors'].values()))

    def test_structured_indicator_match_only(self):
        indicators = validate_indicators([{'type': 'ip', 'value': '192.0.2.1', 'source': 'test'}])
        self.assertFalse(match_indicators([{'output': '192.0.2.1'}], indicators))
        self.assertEqual(len(match_indicators([{'destination_ip': '192.0.2.1'}], indicators)), 1)

class RecoveryTests(unittest.TestCase):
    def test_backup_and_staged_restore(self):
        from phase2.recovery import backup, verify, restore_to_staging
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'policies').mkdir()
            (root/'policies/phase2.json').write_text('{}')
            (root/'policies/private.env').write_text('should-not-be-backed-up')
            destination = root/'config.zip'
            result = backup(root, destination)
            self.assertEqual(result['files'], 1)
            self.assertTrue(verify(destination, result['archive_sha256']))
            restore_to_staging(destination, root/'staged', result['archive_sha256'])
            self.assertTrue((root/'staged/policies/phase2.json').exists())
            with self.assertRaises(ValueError):
                restore_to_staging(destination, root/'staged', result['archive_sha256'])

    def test_output_redaction(self):
        from phase2.events import normalize
        e = normalize(event(output='token=private password:abc Bearer xyz'))
        self.assertNotIn('private', e['output'])
        self.assertNotIn('abc', e['output'])
        self.assertNotIn('xyz', e['output'])

class ExtendedApiTests(unittest.TestCase):
    setUp = ApiTests.setUp
    def test_pdf_report_export(self):
        response = self.client.get('/api/v2/export/incidents?format=pdf', headers=self.analyst)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b'%PDF-1.4'))
        self.assertIn(b'No live environment', response.data)

    def test_no_evidence_unassessed(self):
        for path in ('supply-chain', 'posture'):
            response = self.client.get('/api/v2/'+path, headers=self.analyst)
            self.assertEqual(response.status_code, 200)
            self.assertFalse(response.json['available'])

class ApiHardeningTests(unittest.TestCase):
    setUp = ApiTests.setUp

    def test_write_rate_limit(self):
        import phase2.api as api
        api._RATE_BUCKETS.clear()
        with patch.dict(os.environ, {'SCS_RATE_LIMIT_ENABLED': '1'}):
            for _ in range(30):
                self.assertEqual(self.client.post('/api/v2/threat-intelligence', headers=self.admin, json=[]).status_code, 201)
            self.assertEqual(self.client.post('/api/v2/threat-intelligence', headers=self.admin, json=[]).status_code, 429)
        api._RATE_BUCKETS.clear()

    def test_unconfigured_auth_fails_closed(self):
        with patch.dict(os.environ, {'SCS_ADMIN_TOKEN': '', 'SCS_ANALYST_TOKEN': ''}):
            self.assertEqual(self.client.get('/api/v2/overview').status_code, 503)

    def test_oversized_body(self):
        response = self.client.post('/api/v2/threat-intelligence', headers=self.admin,
                                    data='x'*262145, content_type='application/json')
        self.assertEqual(response.status_code, 413)

    def test_unknown_state_rejected(self):
        eid = 'a'*64
        append_jsonl(self.root/'incidents.jsonl', {'event_id': eid})
        response = self.client.post('/api/v2/incidents/'+eid+'/notes', headers=self.admin,
                                    json={'note': 'test', 'state': 'execute'})
        self.assertEqual(response.status_code, 400)

    def test_analyst_cannot_add_notes(self):
        response = self.client.post('/api/v2/incidents/'+'a'*64+'/notes', headers=self.analyst,
                                    json={'note': 'test'})
        self.assertEqual(response.status_code, 403)
