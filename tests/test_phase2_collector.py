import copy
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from phase2.collector import enrich, full_id
from phase2.response import Engine
from phase2.storage import read_jsonl
from phase2.worker import consume
from test_phase2_runtime import event


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads(Path('policies/phase2.json').read_text())
        self.policy['kube_context'] = 'kind-existing'
        self.id = 'a' * 64
        self.raw = event(pod_uid=None, container_id=self.id)
        now = datetime.now(timezone.utc)
        self.pod = {'metadata': {'name': self.raw['pod'], 'namespace': self.raw['namespace'], 'uid': 'verified-uid',
                                'creationTimestamp': (now - timedelta(minutes=5)).isoformat()},
                    'status': {'containerStatuses': [{'name': 'sandbox-app', 'containerID': 'containerd://' + self.id,
                               'state': {'running': {'startedAt': (now - timedelta(minutes=4)).isoformat()}}}]}}
        self.cluster = Mock(context='kind-existing')
        self.cluster.get.return_value = self.pod

    def call(self):
        return enrich(self.raw, self.policy, self.cluster)

    def test_full_immutable_identity_enriched_without_writes(self):
        value, evidence = self.call()
        self.assertEqual(value['pod_uid'], 'verified-uid')
        self.assertEqual(value['container_id'], self.id)
        self.assertEqual(evidence['method'], 'read_only_full_container_id_match')
        self.cluster.get.assert_called_once_with('pod', self.raw['pod'], self.raw['namespace'])
        self.assertEqual(self.cluster.method_calls, [unittest.mock.call.get('pod', self.raw['pod'], self.raw['namespace'])])
        self.assertIsNone(self.raw['pod_uid'])

    def test_short_or_missing_id_never_proves_identity(self):
        for value in (None, 'a' * 12, 'containerd://short', 'x' * 64):
            self.raw['container_id'] = value
            with self.assertRaisesRegex(ValueError, 'full_immutable'):
                self.call()
        self.cluster.get.assert_not_called()

    def test_foreign_namespace_has_no_cluster_read(self):
        self.raw['namespace'] = 'kube-system'
        with self.assertRaisesRegex(ValueError, 'allowlisted'):
            self.call()
        self.cluster.get.assert_not_called()

    def test_context_mismatch_blocks_read(self):
        self.cluster.context = 'other'
        with self.assertRaisesRegex(ValueError, 'context_mismatch'):
            self.call()
        self.cluster.get.assert_not_called()

    def test_missing_context_blocks_read(self):
        self.policy['kube_context'] = None
        with self.assertRaisesRegex(ValueError, 'kube_context'):
            self.call()
        self.cluster.get.assert_not_called()

    def test_stale_event_blocks_read(self):
        self.raw['time'] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        with self.assertRaisesRegex(ValueError, 'stale'):
            self.call()
        self.cluster.get.assert_not_called()

    def test_pod_name_without_container_match_rejected(self):
        self.pod['status']['containerStatuses'][0]['containerID'] = 'containerd://' + 'b' * 64
        with self.assertRaisesRegex(ValueError, 'not_uniquely_matched'):
            self.call()

    def test_supplied_uid_is_not_overwritten_on_mismatch(self):
        self.raw['pod_uid'] = 'foreign-uid'
        with self.assertRaisesRegex(ValueError, 'pod_uid_mismatch'):
            self.call()

    def test_event_before_container_start_rejected(self):
        self.pod['status']['containerStatuses'][0]['state']['running']['startedAt'] = (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat()
        with self.assertRaisesRegex(ValueError, 'not_running'):
            self.call()

    def test_terminating_pod_rejected(self):
        self.pod['metadata']['deletionTimestamp'] = datetime.now(timezone.utc).isoformat()
        with self.assertRaisesRegex(ValueError, 'not_proven'):
            self.call()

    def test_conflicting_fields_rejected(self):
        self.raw['output_fields'] = {'k8s.ns.name': 'foreign'}
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            self.call()
        self.cluster.get.assert_not_called()

    def test_falco_shaped_full_id_and_short_consistency(self):
        del self.raw['container_id']
        self.raw['output_fields'] = {'container.full_id': self.id, 'container.id': self.id[:12]}
        self.assertEqual(self.call()[0]['container_id'], self.id)
        self.raw['output_fields']['container.id'] = 'b' * 12
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            self.call()

    def test_ambiguous_runtime_id_rejected(self):
        self.pod['status']['containerStatuses'].append(copy.deepcopy(self.pod['status']['containerStatuses'][0]))
        with self.assertRaisesRegex(ValueError, 'not_uniquely'):
            self.call()

    def test_worker_retains_separate_resolution_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = Engine(directory, self.policy)
            with patch('sys.stdout', io.StringIO()):
                result = consume(io.StringIO(json.dumps(self.raw) + '\n'), engine,
                                 enricher=lambda raw: enrich(raw, self.policy, self.cluster))
            self.assertEqual(result['processed'], 1)
            stored = read_jsonl(Path(directory) / 'events.jsonl')[0]
            self.assertEqual(stored['pod_uid'], 'verified-uid')
            self.assertEqual(stored['identity_evidence']['method'], 'read_only_full_container_id_match')
            self.assertEqual(read_jsonl(Path(directory) / 'incidents.jsonl')[0]['result'], 'dry_run_planned')
