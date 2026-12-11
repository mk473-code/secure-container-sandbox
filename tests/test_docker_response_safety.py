import json
from pathlib import Path
import importlib.util

spec = importlib.util.spec_from_file_location('docker_response_helper', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
mod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(mod)


def _base_alert(container_id=None, fingerprint='fp-1'):
    return {
        'rule': 'x',
        'container': 'scs-phase2-sandbox',
        'container_id': container_id or ('a' * 64),
        'fingerprint': fingerprint,
        'time': '2026-01-01T00:00:00Z',
    }


def test_firewall_verification_requires_input_hook_scoped_bridge_drop(monkeypatch):
    def fake_run(cmd, timeout=30):
        if cmd[:4] == ['nft', 'list', 'table', 'inet']:
            # forward-only drop must NOT be accepted as host-input isolation proof
            return 0, 'table inet scs_phase2_guard { chain forward { type filter hook forward priority 0; policy accept; iifname "br-abc123456789" drop } }', ''
        if cmd[:3] == ['docker', 'network', 'inspect']:
            return 0, 'abc123456789abc', ''
        return 1, '', 'no'
    monkeypatch.setattr(mod, 'run', fake_run)
    ok, detail = mod._verify_firewall()
    assert ok is False
    assert 'input_hook' in detail or 'scoped_input_drop' in detail

    def fake_run_ok(cmd, timeout=30):
        if cmd[:4] == ['nft', 'list', 'table', 'inet']:
            return 0, ('table inet scs_phase2_guard { '
                       'chain forward { type filter hook forward priority 0; policy accept; iifname "br-abc123456789" oifname != "br-abc123456789" drop } '
                       'chain input { type filter hook input priority 0; policy accept; iifname "br-abc123456789" counter drop comment "scs sandbox host-input blocked" } }'), ''
        if cmd[:3] == ['docker', 'network', 'inspect']:
            return 0, 'abc123456789abc', ''
        return 1, '', 'no'
    monkeypatch.setattr(mod, 'run', fake_run_ok)
    ok, detail = mod._verify_firewall()
    assert ok is True
    assert 'br-abc123456789' in detail


def test_tracee_recreate_requires_scope_reconfiguration(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(mod, 'EXPECTED_TRACE_IMAGE_REPO', 'aquasec/tracee')
    old_id = '1' * 64
    new_id = '2' * 64
    old_tracee = {
        'Id': 'oldtracee',
        'Config': {'Image': 'aquasec/tracee:0.24.1', 'Cmd': ['--scope', f'container={old_id}', '--events', 'sched_process_exec'], 'Entrypoint': ['/tracee/tracee'], 'Env': [], 'Labels': {}},
        'HostConfig': {'Binds': [], 'Mounts': [], 'NetworkMode': 'host', 'PidMode': 'host', 'Privileged': True, 'CapAdd': [], 'CapDrop': [], 'SecurityOpt': [], 'ReadonlyRootfs': False, 'LogConfig': {'Type': 'json-file', 'Config': {}}, 'Memory': 0, 'NanoCpus': 0, 'PidsLimit': 0},
        'State': {'Running': True},
    }
    inspect_calls = {'n': 0}

    def fake_inspect_raw(name):
        if name == mod.TRACE_CONTAINER:
            inspect_calls['n'] += 1
            # first call old, later call new
            if inspect_calls['n'] == 1:
                return old_tracee
            return {
                'Id': 'newtracee',
                'Config': {'Cmd': ['--scope', f'container={new_id}', '--events', 'sched_process_exec']},
                'State': {'Running': True},
            }
        return None

    def fake_run(cmd, timeout=30):
        if cmd[:2] == ['docker', 'logs']:
            return 0, 'logs', ''
        if cmd[:2] == ['docker', 'rename']:
            return 0, 'ok', ''
        if cmd[:2] == ['docker', 'create']:
            # ensure new scope is present
            assert f'container={new_id}' in ' '.join(cmd)
            assert f'container={old_id}' not in ' '.join(cmd)
            return 0, 'cid', ''
        if cmd[:2] == ['docker', 'start']:
            return 0, 'ok', ''
        if cmd[:2] == ['docker', 'rm']:
            return 0, 'ok', ''
        return 1, '', 'unexpected'

    monkeypatch.setattr(mod, '_inspect_container_raw', fake_inspect_raw)
    monkeypatch.setattr(mod, 'run', fake_run)
    res = mod._recreate_tracee_for_new_container(new_id)
    assert res['ok'] is True
    assert res['new_scope'] == f'container={new_id}'


def test_execute_recovery_blocks_when_digest_or_engine_missing(monkeypatch, tmp_path):
    alert = _base_alert()
    monkeypatch.setattr(mod, 'planned_response', lambda a: {'validation_ok': True, 'target_validation': {'ok': True}})
    monkeypatch.setattr(mod, 'inspect_container', lambda: {'available': True,'name':'scs-phase2-sandbox','id':'a'*64,'image':'secure-container-sandbox:phase2-sandbox-rc4','image_id':'sha256:old','running':True,'status':'running','health':'healthy','user':'100:101','readonly_rootfs':True,'privileged':False,'cap_drop':['ALL'],'cap_add':[],'security_opt':['no-new-privileges:true'],'networks':['scs-phase2_sandbox_internal'],'labels':{'com.docker.compose.project':'scs-phase2','com.docker.compose.service':'sandbox'},'memory':1,'nano_cpus':1,'pids_limit':1,'binds':[]})
    monkeypatch.setattr(mod, 'docker_engine_identity', lambda: {'available': True,'context':'default','engine_id':'ENG1','server_name':'docker-desktop','server_address':'local-unix/default'})
    monkeypatch.setattr(mod, 'verify_engine_identity', lambda ident: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_alert_freshness', lambda a: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_target', lambda *a, **k: (True,'ok'))
    monkeypatch.setattr(mod, '_verify_firewall', lambda: (True,'firewall_present_verified'))
    monkeypatch.setattr(mod, 'verify_execution_paths', lambda: (True,'trusted_paths_ok'))
    monkeypatch.setattr(mod, '_verify_approved_local_image', lambda: (False,'replacement_image_digest_not_configured',{}))
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', '')
    monkeypatch.setattr(mod, 'EXPECTED_ENGINE_ID', '')
    monkeypatch.setattr(mod, 'TX_DIR', tmp_path / 'tx')
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    res = mod.execute_recovery(alert, dry_run=False)
    assert res['result'] == 'blocked_validation_failed'
    assert res['validation']['engine']['ok'] is False
    assert res['validation']['approved_local_image']['ok'] is False


def test_verify_execution_paths_rejects_windows_writable(monkeypatch):
    monkeypatch.setattr(mod, 'COMPOSE_FILE', '/mnt/c/Final Year Project/docker-compose.phase2.yml')
    monkeypatch.setattr(mod, 'ALLOW_WINDOWS_WRITABLE', False)
    monkeypatch.setattr(mod, 'shutil_which', lambda name: '/usr/bin/' + name)
    monkeypatch.setattr(mod, '_trusted_path', lambda path, label, **k: (False, f'{label}_windows_writable_rejected') if str(path).startswith('/mnt/') else (True,'ok'))
    ok, detail = mod.verify_execution_paths()
    assert ok is False
    assert 'windows_writable' in detail
