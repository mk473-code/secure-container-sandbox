import hashlib
import importlib.util
import io
import json
from pathlib import Path


def load_mod():
    spec = importlib.util.spec_from_file_location('docker_response_helper_task10a', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def make_old_tracee(old_scope_id, image_id='sha256:' + 't' * 64):
    return {
        'Id': 'oldtracee123',
        'Name': '/scs-phase2-tracee',
        'Image': image_id,
        'Config': {
            'Image': 'aquasec/tracee:0.24.1',
            'Cmd': ['--scope', f'container={old_scope_id}', '--events', 'sched_process_exec', '--healthz'],
            'Entrypoint': ['/tracee/tracee'],
            'Env': ['TZ=UTC', 'LIBBPFGO_OSRELEASE_FILE=/etc/os-release-host'],
            'Labels': {'scs': 'tracee'},
        },
        'HostConfig': {
            'Binds': ['/var/run/docker.sock:/var/run/docker.sock:ro'],
            'Mounts': [],
            'NetworkMode': 'none',
            'PidMode': 'host',
            'CgroupnsMode': 'host',
            'Privileged': True,
            'CapAdd': [],
            'CapDrop': [],
            'SecurityOpt': [],
            'ReadonlyRootfs': False,
            'LogConfig': {'Type': 'json-file', 'Config': {'max-size': '5m', 'max-file': '5'}},
            'Memory': 256000000,
            'NanoCpus': 500000000,
            'PidsLimit': 256,
            'UsernsMode': '',
        },
        'State': {'Running': True},
    }


class FakeProc:
    def __init__(self, stdout_bytes=b'log1\nlog2\n', stderr_bytes=b'', rc=0):
        self._stdout = stdout_bytes
        self._stderr = stderr_bytes
        self.returncode = rc
    def communicate(self, timeout=None):
        return None, self._stderr
    def kill(self):
        pass


def test_evidence_preservation_streams_all_logs_and_writes_sha256_manifest(monkeypatch, tmp_path):
    mod = load_mod()
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    # create dummy paths for secure dir check bypass in tests? no, _secure_ensure_dir uses os.lstat; tmp is fine.
    log_bytes = b"2026-01-01T00:00:00Z line1\n2026-01-01T00:00:01Z line2\n" * 10
    class P(FakeProc):
        def __init__(self, *a, **k):
            super().__init__(rc=0)
            self._stderr = b''
        def communicate(self, timeout=None):
            # write to stdout file handle passed via Popen; emulate by writing directly in monkeypatch below
            return None, b''
    # Monkeypatch Popen to write all logs to the file argument
    def fake_popen(cmd, stdout=None, stderr=None):
        assert cmd[:3] == ['docker', 'logs', '--timestamps']
        assert '--tail' not in cmd  # criterion 7
        stdout.write(log_bytes)
        stdout.flush()
        return P()
    monkeypatch.setattr(mod.subprocess, 'Popen', fake_popen)

    ok, info = mod._save_tracee_evidence(make_old_tracee('a'*64))
    assert ok is True
    logs_path = Path(info['path'])
    manifest_path = Path(info['manifest_path'])
    assert logs_path.exists()
    assert manifest_path.exists()
    assert logs_path.read_bytes() == log_bytes  # no truncation
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    assert manifest['sha256'] == hashlib.sha256(log_bytes).hexdigest()
    assert manifest['logs_bytes'] == len(log_bytes)
    assert manifest['rc'] == 0


def test_evidence_capture_failure_aborts_and_no_success(monkeypatch, tmp_path):
    mod = load_mod()
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    def fake_popen(cmd, stdout=None, stderr=None):
        stdout.write(b'partial')
        return FakeProc(rc=2, stderr_bytes=b'boom')
    monkeypatch.setattr(mod.subprocess, 'Popen', fake_popen)
    ok, info = mod._save_tracee_evidence(make_old_tracee('a'*64))
    assert ok is False
    assert info['detail'] == 'tracee_log_capture_command_failed'


def test_recreate_tracee_happy_path_satisfies_criteria(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    image_id = 'sha256:' + 't' * 64
    old = make_old_tracee(old_id, image_id=image_id)
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_REPO', 'aquasec/tracee')
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_ID', image_id)
    monkeypatch.setattr(mod, 'TRACEE_HEALTH_URL', 'http://127.0.0.1:3366/healthz')

    calls = []
    def fake_run(cmd, timeout=30):
        calls.append((list(cmd), timeout))
        if cmd[:2] == ['docker', 'rename']:
            return 0, '', ''
        if cmd[:3] == ['docker', 'stop', '-t']:
            return 0, '', ''
        if cmd[:2] == ['docker', 'create']:
            return 0, 'newcid', ''
        if cmd[:2] == ['docker', 'start'] and cmd[2] == mod.TRACE_CONTAINER:
            return 0, '', ''
        if cmd[:2] == ['docker', 'rm']:
            return 0, '', ''
        if cmd[:3] == ['curl', '-fsS', '--max-time']:
            return 0, '{"status":"healthy"}', ''
        return 1, '', 'unexpected'

    # inspect: first old, second new verified
    inspect_calls = {'n': 0}
    def fake_inspect(name):
        assert name == mod.TRACE_CONTAINER
        inspect_calls['n'] += 1
        if inspect_calls['n'] == 1:
            return old
        new = make_old_tracee(new_id, image_id=image_id)
        new['Id'] = 'newtracee456'
        new['State'] = {'Running': True}
        return new
    monkeypatch.setattr(mod, '_inspect_container_raw', fake_inspect)
    monkeypatch.setattr(mod, 'run', fake_run)

    # evidence streaming
    def fake_popen(cmd, stdout=None, stderr=None):
        stdout.write(b'evidence\n')
        return FakeProc(rc=0)
    monkeypatch.setattr(mod.subprocess, 'Popen', fake_popen)

    res = mod._recreate_tracee_for_new_container(new_id, expected_old_container_id=old_id)
    assert res['ok'] is True
    assert res['new_scope'] == f'container={new_id}'

    # criterion 2,3,1: create command contains --pull never, pinned image id, --cgroupns host, preserves settings
    create_cmd = next(cmd for cmd, _ in calls if cmd[:2] == ['docker', 'create'])
    assert '--pull' in create_cmd
    assert 'never' in create_cmd[create_cmd.index('--pull')+1:create_cmd.index('--pull')+2]
    assert image_id in create_cmd
    assert create_cmd[create_cmd.index('--cgroupns')+1] == 'host'  # criterion 3
    assert create_cmd[create_cmd.index('--pid')+1] == 'host'
    assert create_cmd[create_cmd.index('--network')+1] == 'none'
    assert '--privileged' in create_cmd
    assert 'json-file' in create_cmd
    assert 'max-size=5m' in ' '.join(create_cmd)
    assert 'max-file=5' in ' '.join(create_cmd)
    assert any(v.endswith(':/var/run/docker.sock:ro') or v == '/var/run/docker.sock:/var/run/docker.sock:ro' for v in create_cmd)

    # criterion 5: old sensor stopped before create/start of replacement
    stop_idx = next(i for i,(cmd,_) in enumerate(calls) if cmd[:3] == ['docker','stop','-t'] and cmd[-1].startswith('scs-phase2-tracee-prev-'))
    create_idx = next(i for i,(cmd,_) in enumerate(calls) if cmd[:2] == ['docker','create'])
    start_new_idx = next(i for i,(cmd,_) in enumerate(calls) if cmd[:2] == ['docker','start'] and cmd[-1] == mod.TRACE_CONTAINER)
    assert stop_idx < create_idx < start_new_idx

    # criterion 9: old backup removed only after verification (rm -f backup after start and readiness)
    rm_idx = next(i for i,(cmd,_) in enumerate(calls) if cmd[:3] == ['docker','rm','-f'])
    assert rm_idx > start_new_idx

    # criterion 10/11/12: readiness checked via curl healthz and result includes readiness
    assert any(cmd[0] == 'curl' and '3366/healthz' in ' '.join(cmd) for cmd,_ in calls)
    assert res['readiness']['ok'] is True
    assert res['evidence']['sha256'] == hashlib.sha256(b'evidence\n').hexdigest()


def test_recreate_fails_when_scope_does_not_match_expected_old_container(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    image_id = 'sha256:' + 't' * 64
    old = make_old_tracee('c' * 64, image_id=image_id)  # wrong scope
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_ID', image_id)
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda name: old)
    monkeypatch.setattr(mod.subprocess, 'Popen', lambda *a, **k: (_ for _ in ()).throw(AssertionError('must not capture logs before scope validation fails?')))
    # scope validation happens before evidence capture in implementation; should fail early
    res = mod._recreate_tracee_for_new_container(new_id, expected_old_container_id=old_id)
    assert res['ok'] is False
    assert res['detail'] == 'tracee_existing_scope_mismatch'


def test_recreate_fails_when_readiness_fails_and_preserves_old_sensor(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    image_id = 'sha256:' + 't' * 64
    old = make_old_tracee(old_id, image_id=image_id)
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_ID', image_id)
    monkeypatch.setattr(mod, 'TRACEE_HEALTH_URL', 'http://127.0.0.1:3366/healthz')
    monkeypatch.setattr(mod, 'TRACEE_READINESS_TIMEOUT', 1)
    monkeypatch.setattr(mod, 'TRACEE_READINESS_DELAY', 0)

    calls = []
    def fake_run(cmd, timeout=30):
        calls.append(list(cmd))
        if cmd[:2] == ['docker', 'rename']:
            return 0, '', ''
        if cmd[:3] == ['docker', 'stop', '-t']:
            return 0, '', ''
        if cmd[:2] == ['docker', 'create']:
            return 0, 'newcid', ''
        if cmd[:2] == ['docker', 'start'] and cmd[-1] == mod.TRACE_CONTAINER:
            return 0, '', ''
        if cmd[:3] == ['curl', '-fsS', '--max-time']:
            return 1, '', 'connection refused'
        if cmd[:2] == ['docker', 'inspect']:
            return 0, '', ''  # not used; inspect_raw is mocked
        return 0, '', ''
    inspect_calls = {'n': 0}
    def fake_inspect(name):
        inspect_calls['n'] += 1
        if inspect_calls['n'] == 1:
            return old
        new = make_old_tracee(new_id, image_id=image_id)
        new['Id'] = 'newtracee456'
        new['State'] = {'Running': True}
        return new
    monkeypatch.setattr(mod, '_inspect_container_raw', fake_inspect)
    monkeypatch.setattr(mod, 'run', fake_run)
    def _fake_popen(cmd, stdout=None, stderr=None):
        stdout.write(b'evidence\n')
        return FakeProc(rc=0)
    monkeypatch.setattr(mod.subprocess, 'Popen', _fake_popen)

    res = mod._recreate_tracee_for_new_container(new_id, expected_old_container_id=old_id)
    assert res['ok'] is False
    assert res['detail'] == 'tracee_post_verify_failed'
    assert res['readiness']['ok'] is False
    # old backup not removed
    assert not any(cmd[:3] == ['docker', 'rm', '-f'] and cmd[-1].startswith('scs-phase2-tracee-prev-') for cmd in calls)
    # evidence preserved
    assert res['evidence']['sha256'] == hashlib.sha256(b'evidence\n').hexdigest()


def test_recreate_fails_when_new_scope_or_image_mismatch(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    image_id = 'sha256:' + 't' * 64
    old = make_old_tracee(old_id, image_id=image_id)
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_ID', image_id)
    monkeypatch.setattr(mod, 'TRACEE_READINESS_TIMEOUT', 1)
    monkeypatch.setattr(mod, 'TRACEE_READINESS_DELAY', 0)

    def fake_run(cmd, timeout=30):
        if cmd[:3] == ['curl', '-fsS', '--max-time']:
            return 0, '{"status":"healthy"}', ''
        return 0, '', ''
    inspect_calls = {'n': 0}
    def fake_inspect(name):
        inspect_calls['n'] += 1
        if inspect_calls['n'] == 1:
            return old
        bad = make_old_tracee(old_id, image_id=image_id)  # wrong scope, wrong for test
        bad['Id'] = 'newtracee456'
        bad['State'] = {'Running': True}
        return bad
    monkeypatch.setattr(mod, '_inspect_container_raw', fake_inspect)
    monkeypatch.setattr(mod, 'run', fake_run)
    def _fake_popen(cmd, stdout=None, stderr=None):
        stdout.write(b'evidence\n')
        return FakeProc(rc=0)
    monkeypatch.setattr(mod.subprocess, 'Popen', _fake_popen)

    res = mod._recreate_tracee_for_new_container(new_id, expected_old_container_id=old_id)
    assert res['ok'] is False
    assert res['detail'] == 'tracee_post_verify_failed'
    assert res['has_new_scope'] is False


def test_recreate_fails_when_tracee_image_id_not_configured(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    old = make_old_tracee(old_id, image_id='sha256:' + 't' * 64)
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_ID', '')
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda name: old)
    res = mod._recreate_tracee_for_new_container(new_id, expected_old_container_id=old_id)
    assert res['ok'] is False
    assert res['detail'] == 'tracee_image_id_not_configured'


def test_recreate_fails_when_tracee_image_id_mismatch(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    old = make_old_tracee(old_id, image_id='sha256:' + 't' * 64)
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_ID', 'sha256:' + 'd' * 64)
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda name: old)
    res = mod._recreate_tracee_for_new_container(new_id, expected_old_container_id=old_id)
    assert res['ok'] is False
    assert res['detail'] == 'tracee_image_id_mismatch'
