"""Temporary clean-cluster Falco exec probe. Synthetic tests are not live evidence."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

ROOT = Path('C:/secure-container-clean-20261118/falco-setup')
BASE = ['docker', 'exec', '-i', 'scs-clean-control-plane', 'kubectl',
        '--kubeconfig=/etc/kubernetes/admin.conf', '--request-timeout=15s']
KEY = 'zz-scs-probe.yaml'
ORIGINAL_KEYS = ['sandbox-rules.yaml']
NODE = 'scs-clean-control-plane'


def command(args, payload=None, timeout=30):
    """Run kubectl inside the clean node. Retries transient API timeouts.

    Reads (get/logs/exec ls/--raw) retry on any failure. Writes (patch/delete,
    and the marked exec) retry only when the server was never reached, so a
    retry can never apply a change twice.
    """
    safe_read = args[0] in ('get', 'logs') or args[:1] == ['exec'] and 'ls' in args
    last = ''
    for attempt in range(8):
        try:
            p = subprocess.run(BASE + args, input=payload, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, timeout=timeout + 30)
        except subprocess.TimeoutExpired:
            if not safe_read:
                raise RuntimeError('kubectl timed out for ' + ' '.join(args[:3]))
            last = 'timeout'
            time.sleep(4)
            continue
        if not p.returncode:
            return p.stdout
        last = (p.stderr or '').strip().splitlines()[-1:] or ['']
        last = last[0]
        never_reached = ('TLS handshake timeout' in last or 'Unable to connect' in last
                         or 'connection refused' in last)
        if safe_read or never_reached:
            time.sleep(4)
            continue
        break
    raise RuntimeError('kubectl exit 1 for ' + ' '.join(args[:3]) + ': ' + last)


def get(kind, name, namespace='monitoring'):
    return json.loads(command(['get', kind, name, '-n', namespace, '-o', 'json']))


def durable(path, value):
    tmp = path.with_suffix('.tmp')
    with tmp.open('w', encoding='utf-8') as f:
        json.dump(value, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def rule(nonce):
    return ('- rule: SCS Temporary Exec Probe\n'
            '  desc: Temporary diagnostic that reports the fields Falco computes for one marked harmless exec.\n'
            '  condition: spawned_process and proc.cmdline contains "' + nonce + '"\n'
            '  output: SCS_PROBE cmdline=%proc.cmdline pid=%proc.pid vpid=%proc.vpid pname=%proc.pname'
            ' container_id=%container.id container_name=%container.name image=%container.image.repository'
            ' tag=%container.image.tag pod=%k8s.pod.name ns=%k8s.ns.name\n'
            '  priority: WARNING\n'
            '  tags: [scs-temporary-probe]\n')


def sensor():
    pods = json.loads(command(['get', 'pods', '-n', 'monitoring', '-l',
         'app.kubernetes.io/name=falco', '-o', 'json']))['items']
    pods = [p for p in pods if not p['metadata'].get('deletionTimestamp')]
    if len(pods) != 1 or pods[0]['spec']['nodeName'] != NODE:
        raise RuntimeError('expected exactly one clean-node Falco')
    return pods[0]


def ready(p):
    status = p['status'].get('containerStatuses', [])
    return bool(status) and all(x['ready'] for x in status)


def wait_new_sensor(old_uid, seconds=150):
    end = time.monotonic() + seconds
    last = 'no replacement yet'
    while time.monotonic() < end:
        try:
            p = sensor()
            if p['metadata']['uid'] != old_uid and ready(p):
                return p
            last = 'sensor not ready or not replaced'
        except RuntimeError as e:
            last = str(e)
        time.sleep(3)
    raise RuntimeError('replacement Falco not ready in time: ' + last)


def replace_sensor(old):
    command(['delete', 'pod', old['metadata']['name'], '-n', 'monitoring', '--wait=false'])
    return wait_new_sensor(old['metadata']['uid'])


def mounted_rules(p):
    out = command(['exec', '-n', 'monitoring', p['metadata']['name'], '-c', 'falco',
                   '--', 'ls', '-A', '/etc/falco/rules.d'])
    return sorted(x for x in out.split() if not x.startswith('..'))


def source_ready(p):
    r = json.loads(command(['get', '--raw', '/api/v1/namespaces/monitoring/pods/' +
                            p['metadata']['name'] + ':8765/proxy/reload']))
    return r.get('ready') is True


def cas_data(expected, ops_after):
    obj = get('configmap', 'falco-rules')
    if obj.get('data') != expected:
        raise RuntimeError('concurrent falco-rules edit; refusing overwrite')
    if obj.get('binaryData'):
        raise RuntimeError('unexpected binaryData in falco-rules')
    ops = [{'op': 'test', 'path': '/metadata/resourceVersion', 'value': obj['metadata']['resourceVersion']},
           {'op': 'test', 'path': '/data', 'value': expected}] + ops_after
    command(['patch', 'configmap', 'falco-rules', '-n', 'monitoring', '--type=json',
             '--patch-file=/dev/stdin'], json.dumps(ops))


def restore(directory):
    path = directory / 'journal.json'
    j = json.loads(path.read_text(encoding='utf-8'))
    data = get('configmap', 'falco-rules').get('data')
    if data == j['changed']:
        cas_data(j['changed'], [{'op': 'remove', 'path': '/data/' + KEY}])
    elif data != j['original']:
        raise RuntimeError('concurrent falco-rules edit; restore refused')
    if get('configmap', 'falco-rules').get('data') != j['original']:
        raise RuntimeError('original ConfigMap readback mismatch')
    p = sensor()
    uid = p['metadata']['uid']
    if uid != j['before_uid'] and uid != j.get('cleaned_uid'):
        # a replacement sensor may have loaded the probe rule: replace it again
        p = replace_sensor(p)
    elif not ready(p):
        raise RuntimeError('sensor not ready')
    end = time.monotonic() + 100
    while mounted_rules(p) != ORIGINAL_KEYS and time.monotonic() < end:
        time.sleep(5)  # kubelet may still be removing the probe file from an unreplaced pod
    log = command(['logs', '-n', 'monitoring', p['metadata']['name'], '-c', 'falco', '--tail=300'])
    if mounted_rules(p) != ORIGINAL_KEYS or not source_ready(p) or '/etc/falco/rules.d/' + KEY in log:
        raise RuntimeError('original rule projection or source readiness unverified')
    j['cleaned_uid'] = p['metadata']['uid']
    j['restored'] = True
    durable(path, j)
    print('RESTORED: original falco-rules ConfigMap verified; Falco replaced/clean, source ready.', flush=True)


def preflight():
    states = json.loads(subprocess.run(['docker', 'inspect', 'scs-worker',
        'scs-control-plane', NODE], stdout=subprocess.PIPE, text=True, timeout=20, check=True).stdout)
    if {x['Name']: x['Config']['Labels'].get('io.x-k8s.kind.cluster') for x in states} != {
        '/scs-worker': 'scs', '/scs-control-plane': 'scs', '/' + NODE: 'scs-clean'}:
        raise RuntimeError('unexpected node identities')
    if not all(x['State']['Running'] == (x['Name'] == '/' + NODE) for x in states):
        raise RuntimeError('unexpected node running states')
    # Wait up to 180 s for 3 consecutive all-ready reads (laptop may be flapping).
    end = time.monotonic() + 180
    good = 0
    while True:
        pods = json.loads(command(['get', 'pods', '-A', '-o', 'json']))['items']
        ok = bool(pods) and all(p['status'].get('phase') == 'Running' and p['status'].get('containerStatuses')
                                and all(c['ready'] for c in p['status']['containerStatuses']) for p in pods)
        good = good + 1 if ok else 0
        if good >= 3:
            return
        if time.monotonic() > end:
            bad = [p['metadata']['name'] for p in pods if not (p['status'].get('phase') == 'Running'
                   and p['status'].get('containerStatuses')
                   and all(c['ready'] for c in p['status']['containerStatuses']))]
            raise RuntimeError('pods not all ready before probe: ' + ', '.join(bad))
        time.sleep(5)


def run(root, nonce=None):
    preflight()
    directory = root / 'temporary-probe'
    directory.mkdir(exist_ok=False)
    cm = get('configmap', 'falco-rules')
    if sorted(cm.get('data', {})) != ORIGINAL_KEYS or cm.get('binaryData'):
        raise RuntimeError('unexpected falco-rules keys')
    original = cm['data']
    nonce = nonce or 'scs-probe-' + secrets.token_hex(4)
    changed = dict(original)
    changed[KEY] = rule(nonce)
    p = sensor()
    if not ready(p) or mounted_rules(p) != ORIGINAL_KEYS:
        raise RuntimeError('sensor baseline unexpected')
    j = {'original': original, 'changed': changed, 'nonce': nonce, 'before_uid': p['metadata']['uid'],
         'original_sha256': hashlib.sha256(original['sandbox-rules.yaml'].encode()).hexdigest()}
    durable(directory / 'journal.json', j)
    try:
        cas_data(original, [{'op': 'add', 'path': '/data/' + KEY, 'value': changed[KEY]}])
        p = replace_sensor(p)
        if mounted_rules(p) != sorted(ORIGINAL_KEYS + [KEY]) or not source_ready(p):
            raise RuntimeError('probe rule projection or source readiness unverified')
        log = command(['logs', '-n', 'monitoring', p['metadata']['name'], '-c', 'falco', '--tail=300'])
        (directory / 'startup-falco.log').write_text(log, encoding='utf-8')
        if '/etc/falco/rules.d/' + KEY not in log:
            raise RuntimeError('probe rule not listed as loaded; stopping before test')
        time.sleep(7)
        print('PROBE MARKER ' + nonce + ': harmless sh -c id with marker, automatic responses off.', flush=True)
        print(command(['exec', '-n', 'secure-container-sandbox', 'deployment/secure-container-sandbox',
                       '--', 'sh', '-c', 'id # ' + nonce]), flush=True)
        time.sleep(15)
        log = command(['logs', '-n', 'monitoring', p['metadata']['name'], '-c', 'falco', '--tail=300'])
        (directory / 'after-falco.log').write_text(log, encoding='utf-8')
        hits = [x for x in log.splitlines() if 'SCS_PROBE' in x or nonce in x]
        print('PROBE LINES:', len(hits), flush=True)
        print('\n'.join(hits[:10]) if hits else 'No probe line in Falco log after the marked exec.', flush=True)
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
            restore(a.root / 'temporary-probe')
    except (Exception, KeyboardInterrupt) as e:
        print(type(e).__name__ + ': ' + str(e), flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
