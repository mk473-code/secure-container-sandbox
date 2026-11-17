"""Prepare (read-only) a private Falco diagnostics snapshot and strict render diff.

Does not enable metrics, restart pods, run a shell test, or apply any manifest.
The saved snapshot stays under the OS temp directory, not in the repository.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

CHART_SHA256 = 'b8a1aa984c3d513ab1639be760e6a07a9eb203d4da77a45a1512d382b6d3687d'
HELM = ['helm', '--kube-context', 'kind-scs', '-n', 'monitoring']
KUBE = ['kubectl', '--context', 'kind-scs', '--request-timeout=15s']
OVERLAY = {
    'metrics': {
        'enabled': True, 'interval': '30s', 'outputRule': False,
        'rulesCountersEnabled': True, 'resourceUtilizationEnabled': True,
        'stateCountersEnabled': True, 'kernelEventCountersEnabled': True,
        'kernelEventCountersPerCPUEnabled': False, 'libbpfStatsEnabled': False,
        'pluginsMetricsEnabled': True, 'kernelIterEventCountersEnabled': False,
        'jemallocStatsEnabled': False, 'includeEmptyValues': True,
        'service': {'create': False}, 'serviceMonitor': {'create': False}},
    'falco': {'webserver': {'prometheus_metrics_enabled': True},
              'metrics': {'output_file': ''}}}


def read(argv, timeout=45):
    r = subprocess.run(argv, capture_output=True, timeout=timeout,
                       env=dict(os.environ, MSYS_NO_PATHCONV='1'))
    if r.returncode or len(r.stdout) > 8 * 1024 * 1024:
        raise ValueError('command failed or returned too much data')
    return r.stdout.decode('utf-8').replace('\r\n', '\n')


def config_text(manifest):
    chunks = re.findall(r'^  falco\.yaml: \|[-+]?\n((?:    .*\n|\n)*)', manifest + '\n', re.M)
    if len(chunks) != 1:
        raise ValueError('expected exactly one literal Falco config')
    return ''.join(line[4:] if line.startswith('    ') else line
                   for line in chunks[0].splitlines(keepends=True))


def scrub(manifest):
    # The only allowed changed data is this exact Falco config metrics block,
    # the existing webserver flag and the corresponding rollout checksum.
    x = re.sub(r'^    metrics:\n(?:      .*\n|\n)*', '', manifest + '\n', flags=re.M)
    x = re.sub(r'^(      prometheus_metrics_enabled:) (?:true|false)$', r'\1 CHECKED', x, flags=re.M)
    x = re.sub(r'^(        checksum/config:) [0-9a-f]{64}$', r'\1 CHECKED', x, flags=re.M)
    return x.strip()


def validate_diff(before, after):
    b, a = config_text(before), config_text(after)
    if re.search(r'^metrics:', b, re.M) or '  prometheus_metrics_enabled: false\n' not in b:
        raise ValueError('baseline metrics state differs from reviewed metrics-off state')
    expected = {
        'enabled': 'true', 'interval': '30s', 'output_rule': 'false',
        'output_file': '\"\"', 'rules_counters_enabled': 'true',
        'resource_utilization_enabled': 'true', 'state_counters_enabled': 'true',
        'kernel_event_counters_enabled': 'true', 'kernel_event_counters_per_cpu_enabled': 'false',
        'libbpf_stats_enabled': 'false', 'plugins_metrics_enabled': 'true',
        'kernel_iter_event_counters_enabled': 'false', 'jemalloc_stats_enabled': 'false',
        'convert_memory_to_mb': 'true', 'include_empty_values': 'true'}
    m = re.search(r'^metrics:\n((?:  .*\n|\n)*)', a, re.M)
    if not m:
        raise ValueError('metrics block missing')
    observed = dict(re.findall(r'^  ([a-z_]+): (.*)$', m[1], re.M))
    if observed != expected or '  prometheus_metrics_enabled: true\n' not in a:
        raise ValueError('diagnostic metrics settings differ from reviewed settings')
    if scrub(before) != scrub(after):
        raise ValueError('render changes something outside metrics and checksum')


def prepare():
    work = Path(tempfile.mkdtemp(prefix='scs-falco-diagnostics-'))
    stage = 'release_identity'
    try:
        releases = json.loads(read(HELM + ['list', '--all', '--filter', '^falco$', '-o', 'json']))
        if len(releases) != 1 or releases[0]['chart'] != 'falco-9.2.2' or releases[0]['app_version'] != '0.45.2':
            raise ValueError('release version mismatch')
        release = releases[0]
        if release['status'] not in ('deployed', 'failed'):
            raise ValueError('release has an in-progress or unexpected state')
        stage = 'snapshot'
        original = read(HELM + ['get', 'values', 'falco', '-o', 'json'])
        if not isinstance(json.loads(original), dict):
            raise ValueError('original values unavailable')
        (work / 'original-values.json').write_text(original, encoding='utf-8')
        (work / 'metrics-overlay.json').write_text(json.dumps(OVERLAY, indent=2) + '\n', encoding='utf-8')
        manifest = read(HELM + ['get', 'manifest', 'falco'])
        (work / 'original-manifest.yaml').write_text(manifest, encoding='utf-8')
        live = json.loads(read(KUBE + ['-n', 'monitoring', 'get', 'configmap', 'falco', '-o', 'json']))
        if live.get('data', {}).get('falco.yaml', '').strip() != config_text(manifest).strip():
            raise ValueError('live Falco config differs from recorded Helm manifest')
        ds = json.loads(read(KUBE + ['-n', 'monitoring', 'get', 'daemonset', 'falco', '-o', 'json']))
        s = ds.get('status', {})
        if s.get('desiredNumberScheduled') != 2 or s.get('numberReady') != 2 or s.get('updatedNumberScheduled') != 2:
            raise ValueError('two healthy sensors required')
        pods = json.loads(read(KUBE + ['-n', 'monitoring', 'get', 'pods', '-l', 'app.kubernetes.io/name=falco', '-o', 'json']))
        sensors = []
        for pod in pods.get('items', []):
            cs = [c for c in pod.get('status', {}).get('containerStatuses', []) if c.get('name') == 'falco']
            if len(cs) != 1 or not cs[0].get('ready') or pod['metadata'].get('deletionTimestamp'):
                raise ValueError('sensor identity not stable')
            sensors.append({'uid': pod['metadata']['uid'], 'name': pod['metadata']['name'],
                            'node': pod['spec']['nodeName'], 'restarts': cs[0]['restartCount']})
        if len(sensors) != 2 or {p['node'] for p in sensors} != {'scs-worker', 'scs-control-plane'}:
            raise ValueError('unexpected sensor placement')
        stage = 'pinned_chart'
        read(HELM + ['pull', 'falco', '--repo', 'https://falcosecurity.github.io/charts',
                     '--version', '9.2.2', '--destination', str(work)], timeout=120)
        chart = work / 'falco-9.2.2.tgz'
        if hashlib.sha256(chart.read_bytes()).hexdigest() != CHART_SHA256:
            raise ValueError('chart checksum mismatch')
        version = json.loads(read(KUBE + ['version', '-o', 'json']))['serverVersion']['gitVersion']
        stage = 'strict_render_diff'
        command = HELM + ['template', 'falco', str(chart), '--kube-version', version,
                          '-f', str(work / 'original-values.json')]
        before = read(command)
        after = read(command + ['-f', str(work / 'metrics-overlay.json')])
        if before.strip() != manifest.strip():
            raise ValueError('saved release cannot be reproduced exactly by pinned chart')
        validate_diff(before, after)
        (work / 'diagnostic-manifest.yaml').write_text(after, encoding='utf-8')
        state = {'release': release, 'sensors': sensors, 'kube_version': version,
                 'chart_sha256': CHART_SHA256, 'prepared_only': True}
        (work / 'state.json').write_text(json.dumps(state, indent=2) + '\n', encoding='utf-8')
        print(json.dumps({'prepared_only': True, 'cluster_changed': False,
                          'chart_checksum_verified': True, 'live_config_matches_snapshot': True,
                          'exact_baseline_render': True, 'strict_metrics_only_diff': True,
                          'healthy_sensors': 2, 'snapshot_directory': str(work),
                          'next': 'Send this summary for review. Do not apply anything yet.'}, indent=2))
        return 0
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        print(json.dumps({'prepared_only': True, 'cluster_changed': False,
                          'unverified_stage': stage, 'snapshot_directory': str(work),
                          'next': 'Stop and send this summary. Nothing was applied.'}, indent=2))
        return 1


if __name__ == '__main__':
    raise SystemExit(prepare())
