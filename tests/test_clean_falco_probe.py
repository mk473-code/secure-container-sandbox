"""Synthetic safety tests, not live cluster acceptance."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import yaml

spec = importlib.util.spec_from_file_location('probe', Path(__file__).parents[1] / 'scripts/clean-falco-probe.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
ORIG = {'sandbox-rules.yaml': '- rule: Existing\n'}


class Fake:
    def __init__(self, fail_after_patch=False, concurrent=False, never_ready=False):
        self.cm = {'metadata': {'resourceVersion': '1'}, 'data': copy.deepcopy(ORIG)}
        self.rv = 1
        self.n = 1
        self.pod = self.new_pod()
        self.execs = []
        self.deletes = 0
        self.fail_after_patch = fail_after_patch
        self.concurrent = concurrent
        self.never_ready = never_ready

    def new_pod(self):
        self.n += 1
        return {'metadata': {'name': 'falco-' + str(self.n), 'uid': 'uid' + str(self.n)},
                'spec': {'nodeName': 'scs-clean-control-plane'},
                'status': {'containerStatuses': [{'ready': True}]},
                'mount': sorted(self.cm['data']), 'log': ['/etc/falco/rules.d/' + k for k in sorted(self.cm['data'])]}

    def __call__(self, args, payload=None, timeout=30):
        if args[:2] == ['get', 'configmap']:
            return json.dumps(self.cm)
        if args[:2] == ['patch', 'configmap']:
            if self.concurrent:
                self.cm['data']['other'] = 'edit'
                self.concurrent = False
                raise RuntimeError('patch test failed')
            for op in json.loads(payload):
                if op['op'] == 'test':
                    cur = self.cm['data'] if op['path'] == '/data' else self.cm['metadata']['resourceVersion']
                    assert cur == op['value'], 'CAS failed'
                elif op['op'] == 'add':
                    self.cm['data'][op['path'].split('/')[-1]] = op['value']
                elif op['op'] == 'remove':
                    del self.cm['data'][op['path'].split('/')[-1]]
            self.rv += 1
            self.cm['metadata']['resourceVersion'] = str(self.rv)
            return ''
        if args[:2] == ['get', 'pods'] and '-A' in args:
            return json.dumps({'items': [{'status': {'phase': 'Running', 'containerStatuses': [{'ready': True}]}}]})
        if args[:2] == ['get', 'pods']:
            return json.dumps({'items': [self.pod]})
        if args[:2] == ['delete', 'pod']:
            self.deletes += 1
            self.pod = self.new_pod()
            if self.never_ready:
                self.pod['status']['containerStatuses'] = [{'ready': False}]
            return ''
        if args[0] == 'exec' and 'ls' in args:
            return '\n'.join(self.pod['mount'] + ['..data'])
        if args[0] == 'exec' and 'deployment/secure-container-sandbox' in args:
            self.execs.append(args)
            if self.fail_after_patch:
                raise RuntimeError('exec failed')
            return 'uid=100(appuser)\n'
        if args[0] == 'get' and '--raw' in args:
            return json.dumps({'ready': True})
        if args[0] == 'logs':
            return '\n'.join(self.pod['log'] + ['11:00 SCS_PROBE cmdline=sh -c id # ' + 'x'] * 0)
        raise AssertionError(args)


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.sleep = patch.object(d.time, 'sleep', lambda s: None)
        self.sleep.start()
        self.addCleanup(self.sleep.stop)
        self.pre = patch.object(d, 'preflight', lambda: None)
        self.pre.start()
        self.addCleanup(self.pre.stop)

    def test_rule_is_yaml_with_marker_and_fields(self):
        r = yaml.safe_load(d.rule('scs-probe-abcd1234'))[0]
        self.assertIn('"scs-probe-abcd1234"', r['condition'])
        self.assertEqual(r['priority'], 'WARNING')
        for f in ('container.id', 'container.image.repository', 'k8s.pod.name', 'proc.pname'):
            self.assertIn(f, r['output'])

    def test_run_adds_one_key_and_restores_exactly(self):
        f = Fake()
        with patch.object(d, 'command', f):
            d.run(self.tmp, nonce='scs-probe-abcd1234')
        self.assertEqual(f.cm['data'], ORIG)
        self.assertEqual(f.deletes, 2)
        self.assertTrue(f.execs[0][-1].endswith('scs-probe-abcd1234'))
        j = json.loads((self.tmp / 'temporary-probe/journal.json').read_text())
        self.assertTrue(j['restored'])
        self.assertEqual(j['original'], ORIG)

    def test_exec_failure_still_restores(self):
        f = Fake(fail_after_patch=True)
        with patch.object(d, 'command', f), self.assertRaises(RuntimeError):
            d.run(self.tmp)
        self.assertEqual(f.cm['data'], ORIG)
        self.assertEqual(f.deletes, 2)

    def test_concurrent_edit_refused_and_not_overwritten(self):
        f = Fake(concurrent=True)
        with patch.object(d, 'command', f), self.assertRaises(RuntimeError):
            d.run(self.tmp)
        self.assertEqual(f.cm['data'].get('other'), 'edit')
        self.assertNotIn(d.KEY, f.cm['data'])

    def test_unexpected_keys_refused_before_journal(self):
        f = Fake()
        f.cm['data']['extra'] = 'x'
        with patch.object(d, 'command', f), self.assertRaises(RuntimeError):
            d.run(self.tmp)
        self.assertFalse((self.tmp / 'temporary-probe/journal.json').exists())
        self.assertEqual(f.deletes, 0)

    def test_restore_mode_after_interruption(self):
        f = Fake()
        with patch.object(d, 'command', f):
            directory = self.tmp / 'temporary-probe'
            directory.mkdir()
            j = {'original': ORIG, 'changed': dict(ORIG, **{d.KEY: d.rule('scs-probe-1')}),
                 'before_uid': f.pod['metadata']['uid']}
            d.durable(directory / 'journal.json', j)
            d.cas_data(ORIG, [{'op': 'add', 'path': '/data/' + d.KEY, 'value': j['changed'][d.KEY]}])
            f.pod = f.new_pod()  # replaced sensor with probe loaded
            d.restore(directory)
            self.assertEqual(f.cm['data'], ORIG)
            self.assertEqual(f.deletes, 1)
            d.restore(directory)  # repeatable
            self.assertEqual(f.deletes, 1)

    def test_restore_refuses_concurrent_edit(self):
        f = Fake()
        f.cm['data']['other'] = 'user edit'
        directory = self.tmp / 'temporary-probe'
        directory.mkdir()
        d.durable(directory / 'journal.json', {'original': ORIG, 'changed': dict(ORIG, **{d.KEY: 'x'}),
                                                'before_uid': 'uid2'})
        with patch.object(d, 'command', f), self.assertRaises(RuntimeError):
            d.restore(directory)
        self.assertEqual(f.cm['data'].get('other'), 'user edit')

    def test_unready_replacement_fails_and_restores_config(self):
        f = Fake(never_ready=True)
        with patch.object(d, 'command', f), patch.object(d, 'wait_new_sensor',
                side_effect=RuntimeError('replacement Falco not ready in time')), self.assertRaises(RuntimeError):
            d.run(self.tmp)
        self.assertEqual(f.cm['data'], ORIG)

    @unittest.skipUnless(os.environ.get('FALCO_BIN'), 'set FALCO_BIN, FALCO_RULES, FALCO_CFG for real loader check')
    def test_real_falco_loader_accepts_rule(self):
        probe = self.tmp / 'probe.yaml'
        probe.write_text(d.rule('scs-probe-abcd1234'), encoding='utf-8')
        out = subprocess.run([os.environ['FALCO_BIN'], '-c', os.environ['FALCO_CFG'], '-V',
                              os.environ['FALCO_RULES'], '-V', str(probe)], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        self.assertIn('probe.yaml: Ok', out.stdout)


if __name__ == '__main__':
    unittest.main()
