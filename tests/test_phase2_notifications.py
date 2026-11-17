import concurrent.futures
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from phase2.notifications import plan, enqueue, inspect
from phase2.storage import read_jsonl
from phase2.worker import consume
from phase2.response import Engine
from test_phase2_runtime import event


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.policy = {'enabled': True, 'rules': ['critical_detection', 'response_failed', 'recovery_complete']}
        self.incident = {'event_id': 'a' * 64, 'severity': 'CRITICAL', 'dry_run': False,
                         'result': 'response_complete', 'output': 'secret fixture never copied'}

    def test_disabled_default_has_no_files(self):
        result = enqueue(self.root / 'missing', self.incident, {})
        self.assertEqual(result['queued'], 0)
        self.assertFalse((self.root / 'missing').exists())

    def test_enabled_recovery_is_pending_not_sent(self):
        result = enqueue(self.root, self.incident, self.policy)
        self.assertEqual(result['queued'], 2)
        self.assertEqual(result['external_sends'], 0)
        for row in read_jsonl(self.root / 'notifications.jsonl'):
            self.assertEqual(row['state'], 'pending_local_review')
            self.assertFalse(row['delivered'])
            self.assertNotIn('secret fixture', json.dumps(row))

    def test_dry_run_never_claims_recovery_complete(self):
        self.incident.update(dry_run=True, result='dry_run_planned')
        rows = plan(self.incident, self.policy)
        self.assertEqual([row['kind'] for row in rows], ['critical_detection'])
        self.assertTrue(rows[0]['dry_run_evidence'])

    def test_failure_plan_requires_non_dry_run(self):
        self.incident.update(severity='WARNING', result='response_failed', dry_run=True)
        self.assertEqual(plan(self.incident, self.policy), [])
        self.incident['dry_run'] = False
        self.assertEqual(plan(self.incident, self.policy)[0]['kind'], 'response_failed')

    def test_repeated_incident_not_queued_twice(self):
        enqueue(self.root, self.incident, self.policy)
        self.assertEqual(enqueue(self.root, self.incident, self.policy)['queued'], 0)
        self.assertEqual(len(inspect(self.root)['records']), 2)

    def test_simultaneous_enqueue_deduplicated(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: enqueue(self.root, self.incident, self.policy), range(2)))
        self.assertEqual(sum(r['queued'] for r in results), 2)

    def test_interrupted_write_not_automatically_retried(self):
        with patch('phase2.notifications.append_jsonl', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                enqueue(self.root, self.incident, self.policy)
        report = inspect(self.root)
        self.assertEqual(len(report['unresolved_claims']), 1)
        self.assertEqual(enqueue(self.root, self.incident, self.policy)['queued'], 1)
        self.assertEqual(len(inspect(self.root)['unresolved_claims']), 1)

    def test_policy_never_accepts_destination_or_transport(self):
        for key in ('url', 'email', 'webhook', 'password', 'transport'):
            with self.assertRaises(ValueError):
                plan(self.incident, dict(self.policy, **{key: 'fixture'}))

    def test_invalid_rule_and_boolean_rejected(self):
        for policy in ({'enabled': 'yes'}, {'enabled': True, 'rules': ['unknown']},
                       {'enabled': True, 'rules': ['critical_detection', 'critical_detection']}):
            with self.assertRaises(ValueError):
                plan(self.incident, policy)

    def test_invalid_incident_id_rejected(self):
        self.incident['event_id'] = '../fixture'
        with self.assertRaises(ValueError):
            plan(self.incident, self.policy)

    def test_read_only_empty_inspect_creates_nothing(self):
        root = self.root / 'missing'
        result = inspect(root)
        self.assertFalse(root.exists())
        self.assertFalse(result['transport_implemented'])
        self.assertEqual(result['external_sends'], 0)

    def test_worker_outbox_error_does_not_fail_completed_dry_run(self):
        policy = json.loads(Path('policies/phase2.json').read_text())
        policy['notifications'] = self.policy
        with patch('phase2.notifications.enqueue', side_effect=OSError('disk full')), patch('sys.stdout', io.StringIO()):
            result = consume(io.StringIO(json.dumps(event()) + '\n'), Engine(self.root, policy))
        self.assertEqual(result['processed'], 1)
        self.assertEqual(result['rejected'], 0)
        self.assertEqual(len(read_jsonl(self.root / 'incidents.jsonl')), 1)
