"""Read-only checks of existing app process/cgroup visibility through Falco's proc mount.

No raw CRI status, process contents, cgroup paths, env or stderr is printed/saved.
No shell simulation, workload mutation, sensor configuration change or restart.
"""
import argparse
import json
import os
import re
import subprocess

HEX = re.compile(r'[a-f0-9]{64}')


def read(argv, limit=2 * 1024 * 1024):
    r = subprocess.run(argv, capture_output=True, timeout=20,
                       env=dict(os.environ, MSYS_NO_PATHCONV='1'))
    if r.returncode or len(r.stdout) > limit:
        raise ValueError('read failed or too large')
    return r.stdout


def app_pid(payload, expected_id):
    if payload.get('status', {}).get('id') != expected_id:
        raise ValueError('CRI identity changed')
    info = payload.get('info') or {}
    if isinstance(info, str):
        info = json.loads(info)
    pid = info.get('pid')
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1:
        raise ValueError('exact process ID unavailable')
    return pid


def cgroup_summary(node, sensor, identifier):
    if len(node) > 65536 or len(sensor) > 65536:
        raise ValueError('oversized cgroup data')
    marker = identifier.encode()
    return {'node_process_cgroup_readable': bool(node.strip()),
            'sensor_host_proc_cgroup_readable': bool(sensor.strip()),
            'node_cgroup_contains_exact_container_id': marker in node,
            'sensor_cgroup_contains_exact_container_id': marker in sensor,
            'same_cgroup_bytes': node == sensor,
            'limitation': 'Process/cgroup visibility only. Does not prove Falco event capture, plugin cache or rule detection.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--app-pod', required=True)
    p.add_argument('--sensor-pod', required=True)
    p.add_argument('--container-id', required=True)
    args = p.parse_args()
    if not HEX.fullmatch(args.container_id) or any(not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', v) for v in (args.app_pod, args.sensor_pod)):
        p.error('valid pod names and full 64-hex container ID required')
    base = ['kubectl', '--context', 'kind-scs', '--request-timeout=10s']
    stage = 'app_identity'
    try:
        app = json.loads(read(base + ['-n', 'secure-container-sandbox', 'get', 'pod', args.app_pod, '-o', 'json']))
        node = app.get('spec', {}).get('nodeName')
        status = [s for s in app.get('status', {}).get('containerStatuses', []) if s.get('name') == 'sandbox-app']
        if node not in ('scs-worker', 'scs-control-plane') or len(status) != 1 or status[0].get('containerID') != 'containerd://' + args.container_id or not status[0].get('ready'):
            raise ValueError('app identity unavailable')
        stage = 'sensor_identity'
        sensor = json.loads(read(base + ['-n', 'monitoring', 'get', 'pod', args.sensor_pod, '-o', 'json']))
        statuses = [s for s in sensor.get('status', {}).get('containerStatuses', []) if s.get('name') == 'falco']
        if sensor.get('spec', {}).get('nodeName') != node or len(statuses) != 1 or not statuses[0].get('ready'):
            raise ValueError('sensor not ready on app node')
        stage = 'private_cri_pid_read'
        pid = app_pid(json.loads(read(['docker', 'exec', node, 'crictl', 'inspect', args.container_id])), args.container_id)
        path = '/proc/' + str(pid) + '/cgroup'
        stage = 'node_process_cgroup_read'
        node_data = read(['docker', 'exec', node, 'cat', path], 65536)
        stage = 'sensor_proc_mount_read'
        sensor_data = read(base + ['-n', 'monitoring', 'exec', args.sensor_pod, '-c', 'falco', '--', 'cat', '/host' + path], 65536)
        result = cgroup_summary(node_data, sensor_data, args.container_id)
        result['current_app_and_sensor_same_node'] = True
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, AttributeError, KeyError):
        print(json.dumps({'error': 'read_unverifiable', 'stage': stage, 'raw_details': 'omitted; no identity or capture inference'}))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
