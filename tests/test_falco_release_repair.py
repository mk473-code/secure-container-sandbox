import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('repair_release', Path(__file__).parents[1] / 'scripts' / 'repair-falco-release.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class RepairTests(unittest.TestCase):
    def test_count_rejects_unparseable(self):
        with patch.object(m.p, 'read', return_value='error'):
            with self.assertRaises(ValueError): m.windows_helm_count()

    def test_failed_snapshot_no_mutation(self):
        with tempfile.TemporaryDirectory() as td, patch.object(sys, 'argv', ['repair', '--snapshot-directory', td]), patch.object(m.p, 'read') as read, patch('builtins.print'):
            self.assertEqual(m.main(), 1)
            read.assert_not_called()

    def run_flow(self, drift=False, client=0, fail_rollback=False):
        release = {'name': 'falco', 'namespace': 'monitoring', 'chart': 'falco-9.2.2', 'app_version': '0.45.2', 'revision': '1', 'status': 'pending-install'}
        live = [{'kind': k, 'metadata': {'name': n, 'uid': k+n, 'annotations': {'meta.helm.sh/release-name': 'falco', 'meta.helm.sh/release-namespace': 'monitoring'}}, 'status': {'desiredNumberScheduled': 2, 'numberReady': 2, 'updatedNumberScheduled': 2}} for k,n in m.r.EXPECTED]
        manifest = 'saved manifest\n'
        commands = []
        def read(argv, **kwargs):
            commands.append(argv)
            if 'rollback' in argv:
                if fail_rollback: raise ValueError()
                return ''
            if 'manifest' in argv: return manifest
            if 'get' in argv and '-f' in argv: return json.dumps({'kind': 'List', 'items': live})
            return ''
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / 'revision1-manifest.yaml').write_text(manifest)
            (work / 'state.json').write_text(json.dumps({'precheck_only': True, 'release': release, 'manifest_sha256': m.hashlib.sha256(manifest.encode()).hexdigest(), 'resource_uids': {x['kind']+'/'+x['metadata']['name']: x['metadata']['uid'] for x in live}}))
            deployed = dict(release, revision='2', status='deployed')
            with patch.object(sys, 'argv', ['repair', '--snapshot-directory', td]), patch.object(m, 'windows_helm_count', return_value=client), patch.object(m, 'release_identity', side_effect=[release, release, deployed]), patch.object(m.p, 'read', side_effect=read), patch.object(m.r, 'safe_diff', return_value=not drift), patch.object(m, 'pod_identities', return_value=[]), patch('builtins.print'):
                result = m.main()
        return result, commands

    def test_no_drift_reapply_exact_target_once(self):
        result, commands = self.run_flow()
        self.assertEqual(result, 0)
        writes = [c for c in commands if 'rollback' in c]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][-7:], ['rollback', 'falco', '1', '--no-hooks', '--wait', '--timeout', '3m'])
        self.assertFalse(any('--force-replace' in c or '--cleanup-on-fail' in c for c in commands))

    def test_drift_no_write(self):
        result, commands = self.run_flow(drift=True)
        self.assertEqual(result, 1)
        self.assertFalse(any('rollback' in c for c in commands))

    def test_running_client_no_write(self):
        result, commands = self.run_flow(client=1)
        self.assertEqual(result, 1)
        self.assertEqual(commands, [])

    def test_failed_repair_not_retried(self):
        result, commands = self.run_flow(fail_rollback=True)
        self.assertEqual(result, 1)
        self.assertEqual(sum('rollback' in c for c in commands), 1)


if __name__ == '__main__': unittest.main()
