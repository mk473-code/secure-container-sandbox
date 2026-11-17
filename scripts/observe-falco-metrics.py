"""Approved, bounded numeric observation with exact-snapshot restore.

Use only after prepare-falco-metrics.py succeeded and its summary was reviewed.
No workload test, rule change, privilege change, or external metrics service.
Keep this terminal open. Abrupt terminal loss can require --restore-only.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import signal
import shlex
import sys
import subprocess
import time

spec = importlib.util.spec_from_file_location('metrics_prepare', Path(__file__).with_name('prepare-falco-metrics.py'))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

NUMERIC = {
    'falcosecurity_scap_n_evts_total', 'falcosecurity_scap_n_drops_total',
    'falcosecurity_scap_n_added_threads_total', 'falcosecurity_scap_n_removed_threads_total',
    'falcosecurity_scap_n_cached_thread_lookups_total', 'falcosecurity_scap_n_failed_thread_lookups_total',
    'falcosecurity_scap_n_stored_evts_total', 'falcosecurity_scap_n_retrieved_evts_total',
    'falcosecurity_scap_n_store_evts_drops_total', 'falcosecurity_scap_n_retrieve_evts_drops_total',
    'falcosecurity_falco_outputs_queue_num_drops_total',
    'falcosecurity_falco_cpu_usage_ratio', 'falcosecurity_falco_memory_rss_bytes',
    'falcosecurity_falco_container_memory_used_bytes'}
RULES = {'Sandbox Shell Spawned', 'Sandbox Sensitive File Access',
         'Sandbox Package Manager Execution', 'Sandbox Unexpected Binary Execution'}


def parse_metrics(text):
    selected = {}
    for line in text.splitlines():
        match = re.fullmatch(r'([a-zA-Z_:][a-zA-Z0-9_:]*)(\{.*\})?\s+([^\s]+)(?:\s+\d+)?', line)
        if not match:
            continue
        name, labels, raw = match.groups()
        if name in NUMERIC and not labels:
            key = name
        elif name == 'falcosecurity_falco_rules_matches_total' and labels:
            rule = re.search(r'(?:\{|,)rule_name="([^"\\]+)"(?:,|\})', labels)
            if not rule or rule[1] not in RULES:
                continue
            key = 'rule:' + rule[1]
        else:
            continue
        try:
            value = float(raw)
        except ValueError:
            continue
        if not math.isfinite(value) or value < 0 or key in selected:
            raise ValueError('invalid or duplicate selected metric')
        selected[key] = value
    return selected


def bounded_read(argv, deadline=None):
    timeout = 45 if deadline is None else min(20, deadline - time.monotonic())
    if timeout <= 0:
        raise ValueError('observation deadline reached')
    return p.read(argv, timeout=timeout)


def sensors(deadline=None):
    data = json.loads(bounded_read(p.KUBE + ['-n', 'monitoring', 'get', 'pods', '-l', 'app.kubernetes.io/name=falco', '-o', 'json'], deadline))
    result = {}
    for x in data.get('items', []):
        cs = [s for s in x.get('status', {}).get('containerStatuses', []) if s.get('name') == 'falco']
        if len(cs) != 1 or not cs[0].get('ready') or x['metadata'].get('deletionTimestamp'):
            raise ValueError('sensor not stable')
        name = x['metadata']['name']
        if not re.fullmatch(r'falco-[a-z0-9]+', name):
            raise ValueError('unexpected sensor name')
        result[x['spec']['nodeName']] = {'name': name, 'uid': x['metadata']['uid'], 'restarts': cs[0]['restartCount']}
    if set(result) != {'scs-worker', 'scs-control-plane'}:
        raise ValueError('expected exactly two node sensors')
    return result


def app_identity():
    items = json.loads(p.read(p.KUBE + ['-n', 'secure-container-sandbox', 'get', 'pods', '-o', 'json']))['items']
    return sorted((x['metadata']['uid'], tuple(sorted((s['name'], s.get('containerID'), s.get('restartCount'))
                   for s in x.get('status', {}).get('containerStatuses', [])))) for x in items)


def rollout():
    p.read(p.KUBE + ['-n', 'monitoring', 'rollout', 'status', 'daemonset/falco', '--timeout=5m'], timeout=330)
    return sensors()


def render(work, diagnostic=False):
    argv = p.HELM + ['template', 'falco', str(work / 'falco-9.2.2.tgz'), '--kube-version',
                     json.loads((work / 'state.json').read_text())['kube_version'], '-f', str(work / 'original-values.json')]
    if diagnostic:
        argv += ['-f', str(work / 'metrics-overlay.json')]
    return p.read(argv)


def verify_files(work):
    if hashlib.sha256((work / 'falco-9.2.2.tgz').read_bytes()).hexdigest() != p.CHART_SHA256:
        raise ValueError('chart checksum mismatch')
    if json.loads((work / 'metrics-overlay.json').read_text()) != p.OVERLAY:
        raise ValueError('overlay mismatch')
    before, after = render(work), render(work, True)
    if before.strip() != (work / 'original-manifest.yaml').read_text().strip():
        raise ValueError('restore values no longer reproduce original manifest')
    if after.strip() != (work / 'diagnostic-manifest.yaml').read_text().strip():
        raise ValueError('diagnostic render changed')
    p.validate_diff(before, after)
    return before, after


def current_manifest():
    return p.read(p.HELM + ['get', 'manifest', 'falco']).strip()


def upgrade(work, diagnostic=False):
    # No automatic rollback to the initially failed release. Helm submits only;
    # Kubernetes readiness is awaited separately so failed rollout can restore.
    argv = p.HELM + ['upgrade', 'falco', str(work / 'falco-9.2.2.tgz'), '--reset-values',
                     '-f', str(work / 'original-values.json'), '--timeout', '60s', '--wait=hookOnly']
    if diagnostic:
        argv += ['-f', str(work / 'metrics-overlay.json')]
    p.read(argv, timeout=90)


def restore(work, before, after):
    if current_manifest() not in {before.strip(), after.strip()}:
        raise ValueError('another change occurred; refusing to overwrite it')
    existing = json.loads(p.read(p.KUBE + ['-n', 'monitoring', 'get', 'configmap', 'falco', '-o', 'json']))
    if existing['data']['falco.yaml'].strip() not in {p.config_text(before).strip(), p.config_text(after).strip()}:
        raise ValueError('live config changed independently; refusing to overwrite it')
    upgrade(work)
    rollout()
    live = json.loads(p.read(p.KUBE + ['-n', 'monitoring', 'get', 'configmap', 'falco', '-o', 'json']))
    if current_manifest() != before.strip() or live['data']['falco.yaml'].strip() != p.config_text(before).strip():
        raise ValueError('restore cannot be verified')
    return True


def summarize(samples):
    result = {}
    for node in ('scs-worker', 'scs-control-plane'):
        rows = [s['nodes'][node]['metrics'] for s in samples]
        first, last = (rows[0], rows[-1]) if rows else ({}, {})
        deltas = {}
        for key in sorted(set(first) & set(last)):
            if key.endswith('_total') or key.startswith('rule:'):
                deltas[key] = last[key] - first[key] if last[key] >= first[key] else None
        result[node] = {'samples': len(rows), 'counter_deltas': deltas,
                        'last_numeric_sample': last,
                        'missing_numeric_metrics': sorted(NUMERIC - set(last)),
                        'sandbox_rule_series': 'Only positive rule matches are exported; missing is not a measured zero.'}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot-directory', required=True, type=Path)
    parser.add_argument('--restore-only', action='store_true')
    args = parser.parse_args()
    work = args.snapshot_directory.resolve()
    stage = 'preflight'
    attempted, restored, samples, app = False, False, [], None
    outcome = {}
    try:
        before, after = verify_files(work)
        if args.restore_only:
            attempted = True
            return_code = 0
        else:
            state = json.loads((work / 'state.json').read_text())
            releases = json.loads(p.read(p.HELM + ['list', '--all', '--filter', '^falco$', '-o', 'json']))
            if len(releases) != 1 or any(str(releases[0].get(k)) != str(state['release'].get(k)) for k in ('revision', 'chart', 'app_version', 'status')):
                raise ValueError('release changed after preparation')
            if current_manifest() != before.strip():
                raise ValueError('release manifest changed')
            expected = {x['node']: {k: x[k] for k in ('name', 'uid', 'restarts')} for x in state['sensors']}
            if sensors() != expected:
                raise ValueError('sensor identity changed after preparation')
            live = json.loads(p.read(p.KUBE + ['-n', 'monitoring', 'get', 'configmap', 'falco', '-o', 'json']))
            if live['data']['falco.yaml'].strip() != p.config_text(before).strip():
                raise ValueError('live config changed after preparation')
            # Verify existing pod health through the same API proxy route before
            # enabling metrics, so a missing proxy route causes no rollout.
            for sensor in expected.values():
                path = '/api/v1/namespaces/monitoring/pods/http:' + sensor['name'] + ':8765/proxy/healthz'
                p.read(p.KUBE + ['get', '--raw', path], timeout=20)
            app = app_identity()
            if not p.read(['helm', 'version', '--short']).startswith('v4.'):
                raise ValueError('reviewed Helm4 wait mode required')
            # Printed before the first mutation. This is the manual recovery route
            # even if the terminal is closed and Python's finally cannot run.
            print('Keep this terminal open. Recovery if interrupted:', flush=True)
            print(shlex.join([Path(sys.executable).as_posix(), Path(__file__).resolve().as_posix(),
                  '--snapshot-directory', work.as_posix(), '--restore-only']), flush=True)
            stage = 'enable_metrics'
            attempted = True
            upgrade(work, True)
            stage = 'sensor_rollout'
            active = rollout()
            print('Sensors ready. Observing ordinary activity for three minutes; no shell test.', flush=True)
            stage = 'numeric_observation'
            started = time.monotonic()
            for i in range(6):
                time.sleep(max(0, started + i * 30 - time.monotonic()))
                if sensors(started + 180) != active:
                    raise ValueError('sensor reset during observation')
                row = {'at_utc': datetime.now(timezone.utc).isoformat(), 'nodes': {}}
                for node, sensor in active.items():
                    path = '/api/v1/namespaces/monitoring/pods/http:' + sensor['name'] + ':8765/proxy/metrics'
                    text = bounded_read(p.KUBE + ['get', '--raw', path], started + 180)
                    row['nodes'][node] = {'uid': sensor['uid'], 'metrics': parse_metrics(text)}
                samples.append(row)
            time.sleep(max(0, started + 180 - time.monotonic()))
            return_code = 0
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired, KeyboardInterrupt):
        outcome['unverified_stage'] = stage
        return_code = 1
    finally:
        if attempted:
            print('Restoring original metrics-off settings now. Keep terminal open.', flush=True)
            previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                restored = restore(work, before, after)
            except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
                outcome['cleanup_needs_attention'] = True
                return_code = 1
            finally:
                signal.signal(signal.SIGINT, previous)
        outcome.update({'sensor_change_attempted': attempted, 'original_config_restored_and_sensors_ready': restored,
                        'observation': summarize(samples), 'snapshot_directory': str(work),
                        'detection_proven': False, 'shell_test_repeated': False})
        if app is not None:
            try:
                outcome['app_pod_container_ids_and_restart_counts_unchanged'] = app_identity() == app
            except (ValueError, KeyError, OSError, subprocess.TimeoutExpired):
                outcome['app_identity_check_unverified'] = True
        # This file contains only selected numeric samples/identifiers, never raw metrics.
        try:
            (work / 'numeric-summary.json').write_text(json.dumps(outcome, indent=2) + '\n', encoding='utf-8')
        except OSError:
            outcome['summary_file_not_saved'] = True
        print(json.dumps(outcome, indent=2), flush=True)
    return return_code


if __name__ == '__main__':
    raise SystemExit(main())
