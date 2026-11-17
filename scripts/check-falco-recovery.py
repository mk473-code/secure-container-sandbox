"""Private pending-install recovery precheck. Never repairs or applies resources.

Reads exact revision1, saves private recovery inputs outside Git, and runs
kubectl diff (server dry-run, no persistent changes). Admission webhooks may run.
Only booleans, counts and fixed resource identities are printed, never settings.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location('metrics_prepare', Path(__file__).with_name('prepare-falco-metrics.py'))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
EXPECTED = {('ServiceAccount', 'falco'), ('ConfigMap', 'falco'),
            ('ConfigMap', 'falco-falcoctl'), ('ConfigMap', 'falco-rules'), ('DaemonSet', 'falco')}


def objects(payload):
    if payload.get('kind') == 'List':
        return payload.get('items', [])
    return [payload]


def decode_objects(text):
    decoder = json.JSONDecoder()
    items = []
    while text.strip():
        value, consumed = decoder.raw_decode(text.lstrip())
        items.extend(objects(value))
        text = text.lstrip()[consumed:]
    return items


def identity(o):
    return o.get('kind'), o.get('metadata', {}).get('name')


def safe_diff(argv):
    # Prevent a configured arbitrary diff command from being launched.
    env = dict(os.environ, MSYS_NO_PATHCONV='1')
    env.pop('KUBECTL_EXTERNAL_DIFF', None)
    r = subprocess.run(argv, capture_output=True, timeout=90, env=env)
    if len(r.stdout) > 8 * 1024 * 1024 or r.returncode not in (0, 1):
        raise ValueError('diff unavailable')
    return r.returncode == 0


def main():
    work = Path(tempfile.mkdtemp(prefix='scs-falco-recovery-'))
    stage = 'release_identity'
    outcome = {'cluster_changed': False, 'repair_performed': False,
               'snapshot_directory': str(work)}
    try:
        releases = json.loads(p.read(p.HELM + ['list', '--filter', '^falco$', '-o', 'json']))
        if len(releases) != 1:
            raise ValueError('release missing or ambiguous')
        release = releases[0]
        if any(str(release.get(k)) != v for k, v in {'name': 'falco', 'namespace': 'monitoring',
               'chart': 'falco-9.2.2', 'app_version': '0.45.2', 'revision': '1', 'status': 'pending-install'}.items()):
            raise ValueError('release identity changed')
        stage = 'private_revision_snapshot'
        manifest = p.read(p.HELM + ['get', 'manifest', 'falco', '--revision', '1'])
        values = json.loads(p.read(p.HELM + ['get', 'values', 'falco', '--revision', '1', '-o', 'json']))
        if not isinstance(values, dict):
            raise ValueError('values not an object')
        target = work / 'revision1-manifest.yaml'
        target.write_text(manifest, encoding='utf-8')
        (work / 'revision1-values.json').write_text(json.dumps(values, indent=2) + '\n', encoding='utf-8')
        stage = 'resource_identity'
        # kubectl parses YAML with client dry-run and no schema validation;
        # this does not create an object, even though the verb is create.
        desired = decode_objects(p.read(p.KUBE + ['-n', 'monitoring', 'create', '--dry-run=client',
                   '--validate=false', '-f', str(target), '-o', 'json']))
        if len(desired) != 5 or {identity(o) for o in desired} != EXPECTED:
            raise ValueError('unexpected stored resource set')
        live = decode_objects(p.read(p.KUBE + ['-n', 'monitoring', 'get', '-f', str(target), '-o', 'json']))
        if len(live) != 5 or {identity(o) for o in live} != EXPECTED:
            raise ValueError('unexpected live resource set')
        for o in live:
            meta = o.get('metadata', {})
            if meta.get('namespace') != 'monitoring' or meta.get('deletionTimestamp'):
                raise ValueError('resource namespace or lifecycle changed')
            annotations = meta.get('annotations', {})
            if annotations.get('meta.helm.sh/release-name') != 'falco' or annotations.get('meta.helm.sh/release-namespace') != 'monitoring':
                raise ValueError('resource ownership changed')
        stage = 'sensor_readiness'
        ds = next(o for o in live if o['kind'] == 'DaemonSet')
        status = ds.get('status', {})
        if status.get('desiredNumberScheduled') != 2 or status.get('numberReady') != 2 or status.get('updatedNumberScheduled') != 2:
            raise ValueError('two ready sensors required')
        stage = 'private_dry_run_comparison'
        no_drift = safe_diff(p.KUBE + ['-n', 'monitoring', 'diff', '-f', str(target)])
        if not no_drift:
            outcome.update({'stored_live_drift_detected': True,
                            'next': 'Stop. Drift needs private review before any repair.'})
        else:
            # Re-read revision after comparison so an intervening Helm operation
            # cannot be silently mistaken for the snapshot we checked.
            again = json.loads(p.read(p.HELM + ['list', '--filter', '^falco$', '-o', 'json']))
            if again != releases:
                raise ValueError('release changed during comparison')
            state = {'release': release, 'resource_uids': {o['kind'] + '/' + o['metadata']['name']: o['metadata']['uid'] for o in live},
                     'manifest_sha256': hashlib.sha256(manifest.encode()).hexdigest(),
                     'precheck_only': True}
            (work / 'state.json').write_text(json.dumps(state, indent=2) + '\n', encoding='utf-8')
            outcome.update({'stored_live_dry_run_no_drift': True, 'expected_owned_resources': 5,
                            'ready_sensors': 2, 'pending_revision': 1,
                            'next': 'Send this summary only. Reapply/rollback still needs separate approval.'})
        print(json.dumps(outcome, indent=2))
        return 0 if no_drift else 1
    except (ValueError, KeyError, StopIteration, OSError, subprocess.TimeoutExpired):
        outcome.update({'unverified_stage': stage, 'next': 'Stop. Send only this summary; nothing was repaired.'})
        print(json.dumps(outcome, indent=2))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
