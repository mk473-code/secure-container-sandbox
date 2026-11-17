"""Reapply the exact saved Falco revision after separate repair approval.

No secret editing/deletion, rule/permission change, force replacement or hooks.
If a check fails, stop. Do not loop or retry repair automatically.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

spec = importlib.util.spec_from_file_location('recovery_check', Path(__file__).with_name('check-falco-recovery.py'))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
p = r.p


def windows_helm_count():
    # Fixed query, no command lines/environment or process termination.
    script = '$ErrorActionPreference="Stop"; $p = @(Get-Process -Name helm -ErrorAction SilentlyContinue); [int]$p.Count'
    text = p.read(['powershell.exe', '-NoProfile', '-Command', script]).strip()
    if not text.isdecimal():
        raise ValueError('Windows process check unavailable')
    return int(text)


def pod_identities(namespace):
    argv = p.KUBE + ['-n', namespace, 'get', 'pods', '-o', 'json']
    if namespace == 'monitoring':
        argv += ['-l', 'app.kubernetes.io/name=falco']
    data = json.loads(p.read(argv))
    return sorted((x['metadata']['uid'], tuple(sorted((s['name'], s.get('containerID'), s.get('restartCount'))
                   for s in x.get('status', {}).get('containerStatuses', [])))) for x in data['items'])


def release_identity():
    items = json.loads(p.read(p.HELM + ['list', '--filter', '^falco$', '-o', 'json']))
    if len(items) != 1:
        raise ValueError('release missing or ambiguous')
    return items[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot-directory', required=True, type=Path)
    args = parser.parse_args()
    work = args.snapshot_directory.resolve()
    stage, attempted = 'snapshot_identity', False
    result = {'repair_attempted': False, 'repair_verified': False, 'app_mutation_requested': False}
    try:
        state = json.loads((work / 'state.json').read_text())
        manifest = (work / 'revision1-manifest.yaml').read_text(encoding='utf-8')
        if not state.get('precheck_only') or hashlib.sha256(manifest.encode()).hexdigest() != state['manifest_sha256']:
            raise ValueError('snapshot mismatch')
        expected = {'name': 'falco', 'namespace': 'monitoring', 'chart': 'falco-9.2.2',
                    'app_version': '0.45.2', 'revision': '1', 'status': 'pending-install'}
        if any(str(state['release'].get(k)) != v for k, v in expected.items()):
            raise ValueError('snapshot release unexpected')
        stage = 'no_local_helm_client'
        if windows_helm_count() != 0:
            raise ValueError('another local Windows Helm client exists')
        stage = 'fresh_release_identity'
        if release_identity() != state['release']:
            raise ValueError('release changed')
        original = p.read(p.HELM + ['get', 'manifest', 'falco', '--revision', '1'])
        if original != manifest:
            raise ValueError('stored revision changed')
        live = r.decode_objects(p.read(p.KUBE + ['-n', 'monitoring', 'get', '-f', str(work / 'revision1-manifest.yaml'), '-o', 'json']))
        uids = {x['kind'] + '/' + x['metadata']['name']: x['metadata']['uid'] for x in live}
        if uids != state['resource_uids'] or {r.identity(x) for x in live} != r.EXPECTED:
            raise ValueError('owned resource identity changed')
        for x in live:
            a = x['metadata'].get('annotations', {})
            if a.get('meta.helm.sh/release-name') != 'falco' or a.get('meta.helm.sh/release-namespace') != 'monitoring' or x['metadata'].get('deletionTimestamp'):
                raise ValueError('resource ownership or lifecycle changed')
        ds = next(x for x in live if x['kind'] == 'DaemonSet')
        if any(ds.get('status', {}).get(k) != 2 for k in ('desiredNumberScheduled', 'numberReady', 'updatedNumberScheduled')):
            raise ValueError('two ready sensors required')
        stage = 'fresh_no_drift'
        if not r.safe_diff(p.KUBE + ['-n', 'monitoring', 'diff', '-f', str(work / 'revision1-manifest.yaml')]):
            raise ValueError('live drift appeared')
        app, sensors = pod_identities('secure-container-sandbox'), pod_identities('monitoring')
        if windows_helm_count() != 0 or release_identity() != state['release']:
            raise ValueError('another operation appeared')
        print('Reapplying the exact saved revision once. No app commands, hooks, deletion or force.', flush=True)
        stage = 'same_revision_reapply'
        attempted = True
        # Explicit target1 creates new revision2 from the existing revision1.
        # Do not use omitted revision/0, which would target nonexistent revision0.
        p.read(p.HELM + ['rollback', 'falco', '1', '--no-hooks', '--wait', '--timeout', '3m'], timeout=210)
        stage = 'postchecks'
        current = release_identity()
        if current.get('status') != 'deployed' or str(current.get('revision')) != '2' or any(current.get(k) != expected[k] for k in ('name', 'namespace', 'chart', 'app_version')):
            raise ValueError('new release state unverified')
        if p.read(p.HELM + ['get', 'manifest', 'falco']).strip() != manifest.strip():
            raise ValueError('new manifest differs')
        p.read(p.KUBE + ['-n', 'monitoring', 'rollout', 'status', 'daemonset/falco', '--timeout=30s'], timeout=45)
        if not r.safe_diff(p.KUBE + ['-n', 'monitoring', 'diff', '-f', str(work / 'revision1-manifest.yaml')]):
            raise ValueError('post-repair drift')
        result.update({'repair_verified': True, 'release_status': 'deployed', 'release_revision': 2,
                       'same_stored_manifest': True, 'live_dry_run_no_drift': True,
                       'app_identities_and_restart_counts_unchanged': pod_identities('secure-container-sandbox') == app,
                       'sensor_identities_and_restart_counts_unchanged': pod_identities('monitoring') == sensors,
                       'next': 'Send summary. Detection remains unproven; do not repeat a test.'})
        code = 0
    except (ValueError, KeyError, OSError, StopIteration, subprocess.TimeoutExpired, KeyboardInterrupt):
        result.update({'unverified_stage': stage, 'next': 'Stop. Do not retry or repair further. Send summary for handoff.'})
        code = 1
    result['repair_attempted'] = attempted
    print(json.dumps(result, indent=2), flush=True)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
