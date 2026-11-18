"""Synthetic safety tests, not live cluster acceptance."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import yaml

spec = importlib.util.spec_from_file_location('diag', Path(__file__).parents[1] / 'scripts/clean-falco-counters.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
ORIGINAL = 'priority: warning\nwatch_config_files: false\nwebserver:\n  enabled: true\n  listen_port: 8765\nrules_files: [/rules]\nload_plugins: [container]\n'
TEMPLATE = {'metadata': {'annotations': {'checksum/config': 'before'}}, 'spec': {'containers': [{'name': 'falco'}]}}


class CountersTest(unittest.TestCase):
    def test_only_metrics_web_changed(self):
        c = yaml.safe_load(d.config(ORIGINAL))
        old = yaml.safe_load(ORIGINAL)
        self.assertFalse(c['metrics']['output_rule'])
        self.assertTrue(c['metrics']['kernel_event_counters_enabled'])
        for k in ('metrics', 'webserver'):
            old.pop(k, None)
            c.pop(k, None)
        self.assertEqual(c, old)

    def test_baseline_refuses_debug(self):
        with self.assertRaises(ValueError):
            d.config(ORIGINAL.replace('warning', 'debug'))

    def test_config_patch_cas(self):
        obj = {'metadata': {'resourceVersion': '4'}, 'data': {'falco.yaml': ORIGINAL}}
        with patch.object(d, 'get', return_value=obj), patch.object(d, 'command') as cmd:
            d.patch_config(ORIGINAL, 'changed')
        ops = json.loads(cmd.call_args.args[1])
        self.assertEqual(ops[0]['path'], '/metadata/resourceVersion')
        self.assertEqual(ops[1]['value'], ORIGINAL)
        self.assertEqual(ops[2]['value'], 'changed')

    def test_concurrent_template_refused(self):
        with patch.object(d, 'get', return_value={'spec': {'template': {}}}), patch.object(d, 'command') as cmd:
            with self.assertRaises(RuntimeError):
                d.replace_checksum(TEMPLATE, 'after')
            cmd.assert_not_called()

    def test_restore_config_before_sensor_checks(self):
        modified = copy.deepcopy(TEMPLATE)
        modified['metadata']['annotations']['checksum/config'] = 'after'
        j = {'original': ORIGINAL, 'changed': 'changed', 'original_template': TEMPLATE,
             'instrumented_template': modified, 'original_checksum': 'before'}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/'journal.json').write_text(json.dumps(j))
            calls = []
            with patch.object(d, 'get', side_effect=[{'data': {'falco.yaml': 'changed'}}, {'spec': {'template': modified}}]), patch.object(d, 'patch_config', side_effect=lambda *x:calls.append('config')), patch.object(d, 'sensor', side_effect=RuntimeError('unreachable')):
                with self.assertRaises(RuntimeError):
                    d.restore(p)
            self.assertEqual(calls, ['config'])

    def test_restore_exact_template_and_uid(self):
        modified = copy.deepcopy(TEMPLATE)
        modified['metadata']['annotations']['checksum/config'] = 'after'
        j = {'original': ORIGINAL, 'changed': 'changed', 'original_template': TEMPLATE,
             'instrumented_template': modified, 'original_checksum': 'before'}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/'journal.json').write_text(json.dumps(j))
            with patch.object(d, 'get', side_effect=[{'data': {'falco.yaml': 'changed'}}, {'spec': {'template': modified}}]), patch.object(d, 'patch_config') as config, patch.object(d, 'sensor', return_value={'metadata': {'uid': 'instrumented'}}), patch.object(d, 'replace_checksum') as checksum, patch.object(d, 'rollout') as rollout:
                d.restore(p)
                config.assert_called_once_with('changed', ORIGINAL)
                checksum.assert_called_once_with(modified, 'before')
                rollout.assert_called_once_with(ORIGINAL, 'instrumented')
            self.assertTrue(json.loads((p/'journal.json').read_text())['restored'])

    def test_wrong_projection_does_not_pass_rollout(self):
        pod = {'metadata': {'uid': 'new', 'name': 'falco-x'}, 'status': {'containerStatuses': [{'ready': True}]}}
        with patch.object(d, 'sensor', return_value=pod), patch.object(d, 'command', side_effect=['rolled', 'stale']):
            with self.assertRaisesRegex(RuntimeError, 'mounted'):
                d.rollout(ORIGINAL, 'old')

    def test_run_finally_restore_after_patch_failure(self):
        states = [{'Name': '/'+n, 'Config': {'Labels': {'io.x-k8s.kind.cluster': 'scs-clean' if n=='scs-clean-control-plane' else 'scs'}}, 'State': {'Running': n=='scs-clean-control-plane'}} for n in ('scs-worker', 'scs-control-plane', 'scs-clean-control-plane')]
        pod = {'status': {'phase': 'Running', 'containerStatuses': [{'ready': True}]}}
        with tempfile.TemporaryDirectory() as tmp, patch.object(d.subprocess, 'run', return_value=type('R', (), {'stdout':json.dumps(states)})()), patch.object(d, 'command', side_effect=[json.dumps({'items':[pod]}), 'logs']), patch.object(d, 'get', side_effect=[{'data': {'falco.yaml': ORIGINAL}}, {'spec': {'template': TEMPLATE}}]), patch.object(d, 'sensor', return_value={'metadata': {'uid': 'original','name':'falco-x'}}), patch.object(d, 'patch_config', side_effect=RuntimeError('failed')), patch.object(d, 'restore') as restore:
            with self.assertRaisesRegex(RuntimeError, 'failed'):
                d.run(Path(tmp))
            restore.assert_called_once()
            self.assertTrue((Path(tmp)/'temporary-metrics/journal.json').is_file())


if __name__ == '__main__':
    unittest.main()
