"""Temporary clean-cluster Falco counters. Synthetic tests are not live evidence."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import yaml

ROOT = Path('C:/secure-container-clean-20261118/falco-setup')
BASE = ['docker', 'exec', '-i', 'scs-clean-control-plane', 'kubectl',
        '--kubeconfig=/etc/kubernetes/admin.conf', '--request-timeout=15s']
ANNOTATION = 'checksum/config'


def command(args, payload=None, timeout=30):
    p = subprocess.run(BASE + args, input=payload, stdout=subprocess.PIPE,
                       text=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError('kubectl exit ' + str(p.returncode))
    return p.stdout


def get(kind, name):
    return json.loads(command(['get', kind, name, '-n', 'monitoring', '-o', 'json']))


def durable(path, value):
    tmp = path.with_suffix('.tmp')
    with tmp.open('w', encoding='utf-8') as f:
        json.dump(value, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def config(original):
    c = yaml.safe_load(original)
    if c['priority'] != 'warning' or c['watch_config_files'] is not False:
        raise ValueError('unexpected sensor baseline')
    web = c.setdefault('webserver', {})
    if web.get('enabled') is not True or web.get('listen_port') != 8765:
        raise ValueError('expected existing webserver8765')
    c.setdefault('metrics', {}).update(enabled=True, interval='5s', output_rule=False,
        output_file='', kernel_event_counters_enabled=True, rules_counters_enabled=True,
        resource_utilization_enabled=False, state_counters_enabled=False,
        libbpf_stats_enabled=False, plugins_metrics_enabled=False,
        kernel_event_counters_per_cpu_enabled=False)
    web['prometheus_metrics_enabled'] = True
    old = yaml.safe_load(original)
    assert all(c.get(k) == old.get(k) for k in set(c) | set(old)
               if k not in ('metrics', 'webserver'))
    return yaml.safe_dump(c, sort_keys=False)


def patch_config(before, after):
    obj = get('configmap', 'falco')
    if obj['data']['falco.yaml'] != before:
        raise RuntimeError('concurrent Falco config edit; refusing overwrite')
    ops = [{'op': 'test', 'path': '/metadata/resourceVersion', 'value': obj['metadata']['resourceVersion']},
           {'op': 'test', 'path': '/data/falco.yaml', 'value': before},
           {'op': 'replace', 'path': '/data/falco.yaml', 'value': after}]
    command(['patch', 'configmap', 'falco', '-n', 'monitoring', '--type=json',
             '--patch-file=/dev/stdin'], json.dumps(ops))


def replace_checksum(expected_template, checksum):
    ds = get('daemonset', 'falco')
    if ds['spec']['template'] != expected_template:
        raise RuntimeError('concurrent Falco pod-template edit; refusing overwrite')
    ops = [{'op': 'test', 'path': '/metadata/resourceVersion', 'value': ds['metadata']['resourceVersion']},
           {'op': 'test', 'path': '/spec/template', 'value': expected_template},
           {'op': 'replace', 'path': '/spec/template/metadata/annotations/checksum~1config', 'value': checksum}]
    command(['patch', 'daemonset', 'falco', '-n', 'monitoring', '--type=json',
             '--patch-file=/dev/stdin'], json.dumps(ops))


def sensor():
    pods = json.loads(command(['get', 'pods', '-n', 'monitoring', '-l',
         'app.kubernetes.io/name=falco', '-o', 'json']))['items']
    pods = [p for p in pods if not p['metadata'].get('deletionTimestamp')]
    if len(pods) != 1 or pods[0]['spec']['nodeName'] != 'scs-clean-control-plane':
        raise RuntimeError('expected one clean-node Falco')
    return pods[0]


def rollout(expected, previous_uid):
    command(['rollout', 'status', 'daemonset/falco', '-n', 'monitoring', '--timeout=150s'], timeout=170)
    p = sensor()
    if p['metadata']['uid'] == previous_uid:
        raise RuntimeError('sensor was not replaced')
    status = p['status'].get('containerStatuses', [])
    if not status or not all(x['ready'] for x in status):
        raise RuntimeError('sensor container not ready')
    mounted = command(['exec', '-n', 'monitoring', p['metadata']['name'], '-c',
                       'falco', '--', 'cat', '/etc/falco/falco.yaml'])
    if mounted != expected:
        raise RuntimeError('mounted Falco config mismatch')
    ready = json.loads(command(['get', '--raw',
        '/api/v1/namespaces/monitoring/pods/' + p['metadata']['name'] + ':8765/proxy/reload']))
    if ready.get('ready') is not True:
        raise RuntimeError('Falco capture startup not ready')
    return p


def restore(directory):
    path = directory / 'journal.json'
    j = json.loads(path.read_text(encoding='utf-8'))
    cm = get('configmap', 'falco')['data']['falco.yaml']
    if cm == j['changed']:
        patch_config(j['changed'], j['original'])
    elif cm != j['original']:
        raise RuntimeError('concurrent config edit; restore refused')
    template = get('daemonset', 'falco')['spec']['template']
    if template == j['instrumented_template']:
        # Save restore baseline before requesting replacement, so recovery is repeatable.
        j.setdefault('restore_uid', sensor()['metadata']['uid'])
        durable(path, j)
        replace_checksum(template, j['original_checksum'])
    elif template != j['original_template']:
        raise RuntimeError('concurrent pod-template edit; restore refused')
    if j.get('restore_uid'):
        rollout(j['original'], j['restore_uid'])
    else:
        # Apply never rolled the sensor: confirm its original projection/source.
        p = sensor()
        mounted = command(['exec', '-n', 'monitoring', p['metadata']['name'], '-c',
                           'falco', '--', 'cat', '/etc/falco/falco.yaml'])
        ready = json.loads(command(['get', '--raw', '/api/v1/namespaces/monitoring/pods/' +
            p['metadata']['name'] + ':8765/proxy/reload']))
        if mounted != j['original'] or ready.get('ready') is not True:
            raise RuntimeError('original projection/source readiness unverified')
    j['restored'] = True
    durable(path, j)
    print('RESTORED: original ConfigMap and pod template verified; source ready.', flush=True)


def snapshot(directory, label, pod):
    raw = command(['get', '--raw', '/api/v1/namespaces/monitoring/pods/' + pod + ':8765/proxy/metrics'])
    (directory / (label + '.prom')).write_text(raw, encoding='utf-8')
    lines = [x for x in raw.splitlines() if not x.startswith('#') and
             any(t in x.lower() for t in ('evts', 'drop', 'rule', 'event'))]
    print(label + ':\n' + '\n'.join(lines[:65]), flush=True)
    if not lines:
        raise RuntimeError('expected counters absent; full response saved')


def run(root):
    states = json.loads(subprocess.run(['docker', 'inspect', 'scs-worker',
        'scs-control-plane', 'scs-clean-control-plane'], stdout=subprocess.PIPE,
        text=True, timeout=20, check=True).stdout)
    if {x['Name']: x['Config']['Labels'].get('io.x-k8s.kind.cluster') for x in states} != {
        '/scs-worker': 'scs', '/scs-control-plane': 'scs', '/scs-clean-control-plane': 'scs-clean'}:
        raise RuntimeError('unexpected node identities')
    if not all(x['State']['Running'] == (x['Name'] == '/scs-clean-control-plane') for x in states):
        raise RuntimeError('unexpected node running states')
    pods = json.loads(command(['get', 'pods', '-A', '-o', 'json']))['items']
    if not pods or not all(p['status'].get('phase') == 'Running' and
        p['status'].get('containerStatuses') and all(c['ready'] for c in p['status']['containerStatuses'])
        for p in pods):
        raise RuntimeError('pods not all ready before instrumentation')
    directory = root / 'temporary-metrics'
    directory.mkdir(exist_ok=False)
    original = get('configmap', 'falco')['data']['falco.yaml']
    ds = get('daemonset', 'falco')
    template = ds['spec']['template']
    checksum = template['metadata']['annotations'][ANNOTATION]
    changed = config(original)
    modified = copy.deepcopy(template)
    modified['metadata']['annotations'][ANNOTATION] = hashlib.sha256(changed.encode()).hexdigest()
    p = sensor()
    j = {'original': original, 'changed': changed, 'original_template': template,
         'instrumented_template': modified, 'original_checksum': checksum,
         'before_uid': p['metadata']['uid']}
    durable(directory / 'journal.json', j)
    (directory / 'before-falco.log').write_text(command(['logs', '-n', 'monitoring',
        p['metadata']['name'], '-c', 'falco', '--tail=200']), encoding='utf-8')
    try:
        patch_config(original, changed)
        replace_checksum(template, modified['metadata']['annotations'][ANNOTATION])
        p = rollout(changed, j['before_uid'])
        time.sleep(7)
        snapshot(directory, 'baseline', p['metadata']['name'])
        print('REAL TEST: sh -c id, automatic responses off.', flush=True)
        print(command(['exec', '-n', 'secure-container-sandbox',
              'deployment/secure-container-sandbox', '--', 'sh', '-c', 'id']), flush=True)
        time.sleep(12)
        snapshot(directory, 'after-test', p['metadata']['name'])
        (directory / 'after-falco.log').write_text(command(['logs', '-n', 'monitoring',
            p['metadata']['name'], '-c', 'falco', '--tail=200']), encoding='utf-8')
    finally:
        try:
            restore(directory)
        except BaseException:
            print('RESTORE NOT VERIFIED. Run restore mode with same root. Keep journal.', flush=True)
            raise
    print('Raw evidence saved: ' + str(directory), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['run', 'restore'])
    parser.add_argument('--root', type=Path, default=ROOT)
    a = parser.parse_args()
    try:
        if a.mode == 'run':
            run(a.root)
        else:
            restore(a.root / 'temporary-metrics')
    except (Exception, KeyboardInterrupt) as e:
        print(type(e).__name__ + ': ' + str(e), flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
