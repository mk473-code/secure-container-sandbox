import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from phase2.events import normalize, validate_fresh
from phase2.response import Engine, verify_controls
from phase2.storage import Audit, Claims


def event(**changes):
    raw = {'time': datetime.now(timezone.utc).isoformat(), 'rule': 'Sandbox Shell Spawned',
           'severity': 'CRITICAL', 'namespace': 'secure-container-sandbox',
           'pod': 'sandbox-abc-123', 'pod_uid': 'old-uid', 'container_id': 'a' * 64, 'container': 'sandbox-app', 'output': 'shell'}
    raw.update(changes)
    return raw


def deployment():
    return {'metadata': {'uid': 'dep-uid', 'resourceVersion': '17'}, 'spec': {'replicas': 1, 'template': {'spec': {
        'securityContext': {'runAsNonRoot': True, 'seccompProfile': {'type': 'RuntimeDefault'}},
        'containers': [{'name': 'sandbox-app', 'image': 'sandbox@sha256:'+'a'*64,
                        'securityContext': {'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True,
                                            'capabilities': {'drop': ['ALL']}},
                        'resources': {'limits': {'cpu': '500m', 'memory': '256Mi'}}}]}}}}


def pod(uid='old-uid'):
    return {'metadata': {'uid': uid, 'name': 'sandbox-abc-123' if uid == 'old-uid' else 'sandbox-abc-456',
                         'ownerReferences': [{'controller': True, 'kind': 'ReplicaSet', 'name': 'sandbox-rs', 'uid': 'rs-uid'}]},
            'spec': copy.deepcopy(deployment()['spec']['template']['spec']),
            'status': {'conditions': [{'type': 'Ready', 'status': 'True'}],
                       'containerStatuses': [{'name': 'sandbox-app', 'containerID': 'containerd://' + ('a' if uid == 'old-uid' else 'b') * 64,
                         'state': {'running': {'startedAt': (datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat()}}}]}}


class FakeCluster:
    def __init__(self):
        self.dep = deployment()
        self.scales = []
        self.deleted = False
        self.bad_health = False

    def get(self, kind, name, namespace):
        if kind == 'pod':
            return pod()
        if kind == 'replicaset':
            return {'metadata': {'uid': 'rs-uid', 'ownerReferences': [{'controller': True, 'kind': 'Deployment',
                    'name': 'secure-container-sandbox', 'uid': 'dep-uid'}]}}
        return copy.deepcopy(self.dep)

    def pods(self, namespace):
        return [] if self.scales[-1] == 0 else [pod('new-uid')]

    def scale(self, namespace, name, replicas, resource_version, current_replicas):
        if resource_version != self.dep['metadata']['resourceVersion'] or current_replicas != self.dep['spec']['replicas']:
            raise RuntimeError('scale precondition failed')
        self.dep['metadata']['resourceVersion'] = str(int(resource_version) + 1)
        self.scales.append(replicas)
        self.dep['spec']['replicas'] = replicas

    def run(self, args, timeout=30):
        return json.dumps({'status': 'broken' if self.bad_health else 'healthy'}) if '--raw' in args else 'ready'


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.policy = json.load(open('policies/phase2.json'))
        self.cluster = FakeCluster()
        self.engine = Engine(self.root, self.policy, self.cluster)

    def test_normalization_is_deterministic(self):
        e = event()
        self.assertEqual(normalize(e)['event_id'], normalize(dict(e, event_id='forged'))['event_id'])
        self.assertEqual(normalize(e)['mitre']['id'], 'T1059.004')

    def test_reject_stale(self):
        with self.assertRaisesRegex(ValueError, 'stale'):
            validate_fresh(event(time=(datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat()))

    def test_reject_future(self):
        with self.assertRaisesRegex(ValueError, 'future'):
            validate_fresh(event(time=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat()))

    def test_reject_naive(self):
        with self.assertRaises(ValueError):
            normalize(event(time='2026-11-17T10:00:00'))

    def test_reject_unknown_rule(self):
        with self.assertRaises(ValueError):
            normalize(event(rule='forged'))

    def test_reject_severity_override(self):
        with self.assertRaises(ValueError):
            normalize(event(rule='Sandbox Package Manager Execution', severity='CRITICAL'))

    def test_missing_namespace(self):
        with self.assertRaises(ValueError):
            self.engine.process(event(namespace=None))

    def test_foreign_namespace(self):
        with self.assertRaisesRegex(ValueError, 'namespace'):
            self.engine.process(event(namespace='kube-system'))

    def test_dry_run_has_no_cluster_effects(self):
        self.assertEqual(self.engine.process(event())['result'], 'dry_run_planned')
        self.assertEqual(self.cluster.scales, [])

    def test_warning_observational(self):
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}):
            result = self.engine.process(event(rule='Sandbox Package Manager Execution', severity='WARNING'), True)
        self.assertEqual(result['result'], 'observed_only')
        self.assertFalse(self.cluster.scales)

    def test_enforcement_disabled(self):
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '0'}), self.assertRaises(ValueError):
            self.engine.process(event(), True)

    def test_uid_required(self):
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'pod_uid'):
            self.engine.process(event(pod_uid=None), True)
        self.assertFalse(self.cluster.scales)

    def test_digest_required(self):
        self.cluster.dep['spec']['template']['spec']['containers'][0]['image'] = 'sandbox:v5'
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'digest'):
            self.engine.process(event(), True)
        self.assertFalse(self.cluster.scales)

    def test_owner_verified(self):
        self.policy['workloads'][0]['deployment'] = 'other'
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'allowlisted'):
            self.engine.process(event(), True)

    def test_replacement_and_replay(self):
        e = event()
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}):
            result = self.engine.process(e, True)
            replay = self.engine.process(e, True)
        self.assertEqual(result['result'], 'response_complete')
        self.assertNotEqual(result['old_pod_uid'], result['new_pod_uid'])
        self.assertEqual(replay['result'], 'duplicate_ignored')
        self.assertEqual(self.cluster.scales, [0, 1])

    def test_failed_recovery_recorded(self):
        self.cluster.bad_health = True
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}):
            result = self.engine.process(event(), True)
        self.assertEqual(result['result'], 'response_failed')

    def test_security_expected_values(self):
        self.assertTrue(verify_controls(deployment()))
        broken = deployment()
        broken['spec']['template']['spec']['containers'][0]['securityContext']['allowPrivilegeEscalation'] = True
        with self.assertRaises(ValueError):
            verify_controls(broken)

    def test_actual_pod_controls_checked(self):
        original = self.cluster.get
        def changed(kind, name, namespace):
            result = original(kind, name, namespace)
            if kind == 'pod':
                result['spec']['containers'][0]['securityContext']['privileged'] = True
            return result
        self.cluster.get = changed
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'security_controls'):
            self.engine.process(event(), True)
        self.assertEqual(self.cluster.scales, [])

    def test_actual_pod_image_checked(self):
        original = self.cluster.get
        def changed(kind, name, namespace):
            result = original(kind, name, namespace)
            if kind == 'pod':
                result['spec']['containers'][0]['image'] = 'foreign:latest'
            return result
        self.cluster.get = changed
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'image_mismatch'):
            self.engine.process(event(), True)
        self.assertFalse(self.cluster.scales)

    def test_container_root_override_rejected(self):
        for override in ({'runAsUser': 0}, {'runAsNonRoot': False}):
            broken = deployment()
            broken['spec']['template']['spec']['containers'][0]['securityContext'].update(override)
            with self.assertRaisesRegex(ValueError, 'root_override'):
                verify_controls(broken)

    def test_ephemeral_privilege_rejected(self):
        broken = deployment()
        broken['spec']['template']['spec']['ephemeralContainers'] = [{'name': 'debug', 'securityContext': {'privileged': True}}]
        with self.assertRaises(ValueError):
            verify_controls(broken)

    def test_missing_resource_version_blocks_effect(self):
        del self.cluster.dep['metadata']['resourceVersion']
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'resource_version'):
            self.engine.process(event(), True)
        self.assertFalse(self.cluster.scales)

    def test_scale_conflict_records_failure_without_retry(self):
        def conflict(*args):
            raise RuntimeError('scale precondition failed')
        self.cluster.scale = conflict
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}):
            result = self.engine.process(event(), True)
        self.assertEqual(result['result'], 'response_failed')
        self.assertFalse(self.cluster.scales)

    def test_response_serialized_by_namespace(self):
        from contextlib import contextmanager
        acquired = []
        @contextmanager
        def locked(path, timeout):
            acquired.append(str(path))
            yield
        with patch('phase2.response.file_lock', locked), patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}):
            self.engine.process(event(), True)
        self.assertEqual(len(acquired), 1)
        self.assertIn('response-', acquired[0])

    def test_concurrent_responses_do_not_overlap(self):
        import concurrent.futures
        import threading
        import time
        active = [0, 0]
        counter = threading.Lock()
        def operation(raw, enforce):
            with counter:
                active[0] += 1
                active[1] = max(active)
            time.sleep(.05)
            with counter:
                active[0] -= 1
            return {'result': 'test_only'}
        self.engine._process = operation
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.engine.process, event(), True) for _ in range(2)]
            for future in futures:
                self.assertEqual(future.result()['result'], 'test_only')
        self.assertEqual(active[1], 1)

    def test_replacement_actual_controls_checked(self):
        original = self.cluster.pods
        def changed(namespace):
            result = original(namespace)
            if result:
                result[0]['spec']['containers'][0]['securityContext']['privileged'] = True
            return result
        self.cluster.pods = changed
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}):
            result = self.engine.process(event(), True)
        self.assertEqual(result['result'], 'response_failed')
        self.assertNotIn('new_pod_uid', result)

    def test_kubectl_scale_uses_preconditions(self):
        from phase2.response import Kubectl
        cluster = Kubectl('kind-existing')
        with patch.object(cluster, 'run') as run:
            cluster.scale('secure-container-sandbox', 'secure-container-sandbox', 0, '17', 1)
        args = run.call_args.args[0]
        self.assertIn('--resource-version=17', args)
        self.assertIn('--current-replicas=1', args)

    def test_claim_not_finished_when_incident_persistence_fails(self):
        import sqlite3
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), patch('phase2.response.append_jsonl', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.engine.process(event(), True)
        with sqlite3.connect(self.engine.claims.path) as db:
            self.assertEqual(db.execute('SELECT state FROM claims').fetchone()[0], 'processing')
        self.assertEqual(self.cluster.scales, [0, 1])

    def test_claim_finished_only_after_final_audit(self):
        import sqlite3
        original = self.engine.audit.append
        def fail_final(*args, **kwargs):
            if args[3] == 'enforce':
                raise OSError('disk full')
            return original(*args, **kwargs)
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), patch.object(self.engine.audit, 'append', side_effect=fail_final):
            with self.assertRaises(OSError):
                self.engine.process(event(), True)
        with sqlite3.connect(self.engine.claims.path) as db:
            self.assertEqual(db.execute('SELECT state FROM claims').fetchone()[0], 'processing')
        self.assertTrue((self.root / 'incidents.jsonl').exists())

    def test_full_container_id_required_for_enforcement(self):
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'full_immutable'):
            self.engine.process(event(container_id=None), True)
        self.assertFalse(self.cluster.scales)

    def test_restarted_container_identity_blocks_enforcement(self):
        with patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}), self.assertRaisesRegex(ValueError, 'container_id_mismatch'):
            self.engine.process(event(container_id='b' * 64), True)
        self.assertFalse(self.cluster.scales)

    def test_audit_edit_detected(self):
        audit = Audit(self.root)
        audit.append('test', 'tester', {}, 'verify', 'ok')
        self.assertTrue(audit.verify()['valid'])
        audit.path.write_text(audit.path.read_text().replace('"ok"', '"bad"'))
        self.assertFalse(audit.verify()['valid'])
        with self.assertRaises(ValueError):
            audit.append('test', 'tester', {}, 'verify', 'ok')

    def test_audit_deletion_detected_with_checkpoint(self):
        audit = Audit(self.root)
        audit.append('test', 'tester', {}, 'verify', 'one')
        audit.append('test', 'tester', {}, 'verify', 'two')
        head = audit.verify()['head']
        audit.path.write_text(audit.path.read_text().splitlines()[0]+'\n')
        self.assertFalse(audit.verify(head)['valid'])

    def test_claims_persist(self):
        self.assertTrue(Claims(self.root).claim('a'))
        self.assertFalse(Claims(self.root).claim('a'))
