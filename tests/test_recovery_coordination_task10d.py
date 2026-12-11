import importlib.util
import json
import os
from pathlib import Path


def load_mod():
    spec = importlib.util.spec_from_file_location('docker_response_helper_task10d', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def base_container(cid='a'*64):
    return {
        'available': True,'id': cid,'name': 'scs-phase2-sandbox','image': 'scs-phase2-sandbox:local',
        'image_id': 'sha256:' + '1'*64,'image_digest': 'sha256:' + '1'*64,'repo_digests': ['scs-phase2-sandbox@sha256:' + '1'*64],
        'running': True,'status': 'running','health': 'healthy','networks': ['scs_internal'],
        'labels': {'com.docker.compose.project': 'phase2','com.docker.compose.service': 'sandbox'},
        'user': '100:101','readonly_rootfs': True,'cap_drop': ['ALL'],'cap_add': [],
        'security_opt': ['no-new-privileges:true'],'memory': 268435456,'nano_cpus': 500000000,'pids_limit': 128,'mounts': [],'binds': [],'log_config': {'Type':'json-file','Config':{}}
    }


def patch_common(monkeypatch, mod, tmp_path, cid='a'*64):
    container = base_container(cid)
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path / 'state')
    monkeypatch.setattr(mod, 'TX_DIR', tmp_path / 'state' / 'tx')
    monkeypatch.setattr(mod, 'INCIDENT_LOG', tmp_path / 'incidents' / 'incident-log.jsonl')
    monkeypatch.setattr(mod, 'LOCK_PATH', tmp_path / 'state' / 'response.lock')
    monkeypatch.setattr(mod, 'COMPOSE_FILE', tmp_path / 'docker-compose.yml')
    (tmp_path / 'docker-compose.yml').write_text('services: {}', encoding='utf-8')
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:'+'1'*64)
    monkeypatch.setattr(mod, 'EXPECTED_ENGINE_ID', 'engine-1')
    monkeypatch.setattr(mod, 'ALLOWED_COMPOSE_PROJECT', 'phase2')
    monkeypatch.setattr(mod, 'ALLOWED_COMPOSE_SERVICE', 'sandbox')
    monkeypatch.setattr(mod, 'HEALTH_DELAY', 0)
    monkeypatch.setattr(mod, 'HEALTH_RETRIES', 1)
    monkeypatch.setattr(mod, 'planned_response', lambda a: {'validation_ok': True, 'target_validation': {'ok': True}})
    monkeypatch.setattr(mod, 'inspect_container', lambda: dict(container))
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda _cid: None)
    monkeypatch.setattr(mod, 'docker_engine_identity', lambda: {'available': True,'context':'default','engine_id':'engine-1'})
    monkeypatch.setattr(mod, 'verify_engine_identity', lambda ident: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_alert_freshness', lambda a: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_target', lambda *a, **k: (True,'ok'))
    monkeypatch.setattr(mod, 'verify_execution_paths', lambda: (True,'trusted_paths_ok'))
    monkeypatch.setattr(mod, '_verify_approved_local_image', lambda: (True,'approved_local_image_verified',{'image_id':container.get('image_id'),'repo_digests':container.get('repo_digests',[])}))
    monkeypatch.setattr(mod, '_verify_firewall', lambda: (True,'firewall_present_verified_json bridge=br-abc123456789'))
    return container


def test_wait_for_monitor_idle_rejects_unknown_service_state(monkeypatch, tmp_path):
    mod = load_mod()
    monkeypatch.setattr(mod, 'TRACE_MONITOR_SERVICE', 'scs-phase2-tracee-monitor.service')
    monkeypatch.setattr(mod, 'TRACE_MONITOR_LOCK_FILE', tmp_path / 'lock')
    monkeypatch.setattr(mod, 'run', lambda cmd, timeout=30: (1, 'activating', ''))
    ok, detail = mod._wait_for_monitor_idle(1)
    assert ok is False
    assert detail.startswith('monitor_state_unknown:')


def test_wait_for_monitor_idle_waits_for_active_then_succeeds(monkeypatch, tmp_path):
    mod = load_mod()
    monkeypatch.setattr(mod, 'TRACE_MONITOR_SERVICE', 'scs-phase2-tracee-monitor.service')
    monkeypatch.setattr(mod, 'TRACE_MONITOR_LOCK_FILE', tmp_path / 'lock')
    calls = {'n': 0}
    def fake_run(cmd, timeout=30):
        calls['n'] += 1
        if calls['n'] == 1:
            return 0, 'active', ''
        return 0, 'inactive', ''
    monkeypatch.setattr(mod, 'run', fake_run)
    monkeypatch.setattr(mod, 'time', __import__('time'))
    ok, detail = mod._wait_for_monitor_idle(2)
    assert ok is True
    assert detail.startswith('monitor_idle:')


def test_stop_monitor_uses_operational_lock_and_records_env(monkeypatch, tmp_path):
    mod = load_mod()
    env_path = tmp_path / 'tracee-operational-v2.env'
    env_path.write_text(
        'SCS_DOCKER_EXPECTED_CONTEXT=default\n'
        'SCS_DOCKER_EXPECTED_ENGINE_ID=d67d5ec0-4ce9-4db6-8517-a54668619f9f\n'
        'SCS_DOCKER_SANDBOX_CONTAINER=scs-phase2-sandbox\n'
        'TRACEE_STATE_DIR=/var/lib/scs-phase2/tracee/operational-v2/state\n'
        'TRACEE_LOG_DIR=/var/lib/scs-phase2/tracee/operational-v2/logs\n'
        'TRACEE_STATE_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor-state.json\n'
        'TRACEE_CUTOVER_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-cutover.json\n'
        'TRACEE_LOCK_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor.lock\n'
        'TRACEE_DEDUP_DB=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-dedup.sqlite3\n'
        'TRACEE_ALERT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/alerts/alert-log.jsonl\n'
        'TRACEE_INCIDENT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/incidents/incident-log.jsonl\n',
        encoding='utf-8')
    monkeypatch.setattr(mod, 'TRACE_ENV_FILE', env_path)
    monkeypatch.setattr(mod, 'TRACE_MONITOR_LOCK_FILE', tmp_path / 'collector.lock')
    monkeypatch.setattr(mod, 'MONITOR_COORD_TIMEOUT', 2)
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': True, 'timer_active': 'active'})
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0, 'ok', ''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout: (True, 'monitor_idle:inactive'))
    monkeypatch.setattr(mod, '_acquire_file_lock', lambda path, timeout_seconds=0: (object(), 'locked'))
    ok, detail, state, lock_fh = mod._stop_monitor_for_recovery()
    assert ok is True
    assert detail == 'monitor_paused_lock_held'
    assert state['operational_env_loaded'] is True
    assert state['operational_env_valid'] is True
    assert str(env_path) == state['operational_env_path']
    assert state['collector_lock_held'] is True
    assert lock_fh is not None


def test_stop_monitor_fails_on_lock_contention(monkeypatch, tmp_path):
    mod = load_mod()
    env_path = tmp_path / 'tracee-operational-v2.env'
    env_path.write_text(
        'SCS_DOCKER_EXPECTED_CONTEXT=default\n'
        'SCS_DOCKER_EXPECTED_ENGINE_ID=d67d5ec0-4ce9-4db6-8517-a54668619f9f\n'
        'SCS_DOCKER_SANDBOX_CONTAINER=scs-phase2-sandbox\n'
        'TRACEE_STATE_DIR=/var/lib/scs-phase2/tracee/operational-v2/state\n'
        'TRACEE_LOG_DIR=/var/lib/scs-phase2/tracee/operational-v2/logs\n'
        'TRACEE_STATE_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor-state.json\n'
        'TRACEE_CUTOVER_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-cutover.json\n'
        'TRACEE_LOCK_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor.lock\n'
        'TRACEE_DEDUP_DB=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-dedup.sqlite3\n'
        'TRACEE_ALERT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/alerts/alert-log.jsonl\n'
        'TRACEE_INCIDENT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/incidents/incident-log.jsonl\n',
        encoding='utf-8')
    monkeypatch.setattr(mod, 'TRACE_ENV_FILE', env_path)
    monkeypatch.setattr(mod, 'TRACE_MONITOR_LOCK_FILE', tmp_path / 'collector.lock')
    monkeypatch.setattr(mod, 'MONITOR_COORD_TIMEOUT', 2)
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': False, 'timer_active': 'inactive'})
    calls = []
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: calls.append(a) or (0, 'ok', ''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout: (True, 'monitor_idle:inactive'))
    monkeypatch.setattr(mod, '_acquire_file_lock', lambda path, timeout_seconds=0: (None, 'lock_timeout'))
    ok, detail, state, lock_fh = mod._stop_monitor_for_recovery()
    assert ok is False
    assert detail.startswith('collector_lock_acquire_failed:')
    assert lock_fh is None


def test_restore_monitor_failure_is_explicit(monkeypatch, tmp_path):
    mod = load_mod()
    env_path = tmp_path / 'tracee-operational-v2.env'
    env_path.write_text(
        'SCS_DOCKER_EXPECTED_CONTEXT=default\n'
        'SCS_DOCKER_EXPECTED_ENGINE_ID=d67d5ec0-4ce9-4db6-8517-a54668619f9f\n'
        'SCS_DOCKER_SANDBOX_CONTAINER=scs-phase2-sandbox\n'
        'TRACEE_STATE_DIR=/var/lib/scs-phase2/tracee/operational-v2/state\n'
        'TRACEE_LOG_DIR=/var/lib/scs-phase2/tracee/operational-v2/logs\n'
        'TRACEE_STATE_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor-state.json\n'
        'TRACEE_CUTOVER_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-cutover.json\n'
        'TRACEE_LOCK_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor.lock\n'
        'TRACEE_DEDUP_DB=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-dedup.sqlite3\n'
        'TRACEE_ALERT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/alerts/alert-log.jsonl\n'
        'TRACEE_INCIDENT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/incidents/incident-log.jsonl\n',
        encoding='utf-8')
    monkeypatch.setattr(mod, 'TRACE_ENV_FILE', env_path)
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (1, '', 'failed') if a[:2] == ('start', mod.TRACE_MONITOR_TIMER) else (0, 'inactive', ''))
    ok, detail = mod._restore_monitor_after_recovery({'was_active': True})
    assert ok is False
    assert detail.startswith('timer_restore_failed:')


def test_tracee_readiness_uses_nsenter_for_network_none(monkeypatch):
    mod = load_mod()
    old = {'Id': 'old', 'Config': {'Image': 'aquasec/tracee:0.24.1'}, 'State': {'Pid': 4321, 'Running': True}}
    seen = {}
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda name: old)
    def fake_run(cmd, timeout=30):
        seen['cmd'] = cmd
        return 0, '{"status":"healthy"}', ''
    monkeypatch.setattr(mod, 'run', fake_run)
    monkeypatch.setattr(mod, 'TRACEE_HEALTH_URL', 'http://127.0.0.1:3366/healthz')
    ok, detail, meta = mod._tracee_readiness_check(container_name='scs-phase2-tracee')
    assert ok is True
    assert meta['mode'] == 'nsenter-netns'
    assert seen['cmd'][:4] == ['nsenter', '-t', '4321', '-n']
    assert 'curl' in seen['cmd']
    assert 'http://127.0.0.1:3366/healthz' in seen['cmd']


def test_tracee_readiness_fails_closed_when_probe_unavailable(monkeypatch):
    mod = load_mod()
    old = {'Id': 'old', 'Config': {'Image': 'aquasec/tracee:0.24.1'}, 'State': {'Pid': 0, 'Running': False}}
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda name: old)
    monkeypatch.setattr(mod, 'TRACEE_READINESS_TIMEOUT', 1)
    monkeypatch.setattr(mod, 'TRACEE_READINESS_DELAY', 0)
    ok, detail, meta = mod._tracee_readiness_check(container_name='scs-phase2-tracee')
    assert ok is False
    assert detail == 'tracee_readiness_timeout'


def test_save_tracee_evidence_captures_stdout_and_stderr(monkeypatch, tmp_path):
    mod = load_mod()
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path / 'state')
    old = {'Id':'oldid','Name':'/scs-phase2-tracee-prev','Config':{'Image':'aquasec/tracee:0.24.1'}, 'Image':'sha256:abc'}
    class P:
        returncode = 0
        def communicate(self, timeout=None):
            return None
        def kill(self):
            pass
    def fake_popen(cmd, stdout=None, stderr=None):
        stdout.write(b'OUT1\nOUT2\n')
        stderr.write(b'ERR1\n')
        return P()
    monkeypatch.setattr(mod.subprocess, 'Popen', fake_popen)
    ok, info = mod._save_tracee_evidence(old, container_name='scs-phase2-tracee-prev-1')
    assert ok is True
    assert Path(info['path']).read_bytes() == b'OUT1\nOUT2\n'
    assert Path(info['stderr_path']).read_bytes() == b'ERR1\n'
    manifest = json.loads(Path(info['manifest_path']).read_text(encoding='utf-8'))
    assert manifest['sha256'] == __import__('hashlib').sha256(b'OUT1\nOUT2\n').hexdigest()
    assert manifest['sha256_stderr'] == __import__('hashlib').sha256(b'ERR1\n').hexdigest()


def test_save_tracee_evidence_failure_blocks_removal(monkeypatch, tmp_path):
    mod = load_mod()
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path / 'state')
    old = {'Id':'oldid','Config':{'Image':'aquasec/tracee:0.24.1'}}
    class P:
        returncode = 0
        def communicate(self, timeout=None):
            raise RuntimeError('boom')
        def kill(self):
            pass
    monkeypatch.setattr(mod.subprocess, 'Popen', lambda *a, **k: P())
    ok, info = mod._save_tracee_evidence(old, container_name='scs-phase2-tracee-prev-1')
    assert ok is False
    assert info['detail'].startswith('tracee_log_capture_failed:')


def test_verify_firewall_accepts_exact_json_rule(monkeypatch):
    mod = load_mod()
    monkeypatch.setattr(mod, 'SANDBOX_NETWORK', 'scs-phase2_sandbox_internal')
    nft_obj = {
        'nftables': [
            {'table': {'family':'inet','name':'scs_phase2_guard'}},
            {'chain': {'family':'inet','table':'scs_phase2_guard','name':'sandbox_host_input','type':'filter','hook':'input','prio':-10,'policy':'accept'}},
            {'rule': {'family':'inet','table':'scs_phase2_guard','chain':'sandbox_host_input','expr':[{'match':{'op':'==','left':{'meta':{'key':'iifname'}},'right':'br-abc123def456'}},{'drop':None}]}},
        ]
    }
    def fake_run(cmd, timeout=30):
        if cmd[:4] == ['docker','network','inspect','scs-phase2_sandbox_internal']:
            return 0, 'abc123def456\n', ''
        if cmd[:5] == ['nft','-j','list','table','inet']:
            return 0, json.dumps(nft_obj), ''
        return 1, '', 'unexpected'
    monkeypatch.setattr(mod, 'run', fake_run)
    ok, detail = mod._verify_firewall()
    assert ok is True
    assert 'bridge=br-abc123def456' in detail


def test_verify_firewall_rejects_wrong_hook_or_bridge(monkeypatch):
    mod = load_mod()
    monkeypatch.setattr(mod, 'SANDBOX_NETWORK', 'scs-phase2_sandbox_internal')
    nft_obj = {
        'nftables': [
            {'table': {'family':'inet','name':'scs_phase2_guard'}},
            {'chain': {'family':'inet','table':'scs_phase2_guard','name':'sandbox_host_input','type':'filter','hook':'forward','prio':-10,'policy':'accept'}},
            {'rule': {'family':'inet','table':'scs_phase2_guard','chain':'sandbox_host_input','expr':[{'match':{'op':'==','left':{'meta':{'key':'iifname'}},'right':'br-wrong'}},{'drop':None}]}},
        ]
    }
    def fake_run(cmd, timeout=30):
        if cmd[:4] == ['docker','network','inspect','scs-phase2_sandbox_internal']:
            return 0, 'abc123def456\n', ''
        if cmd[:5] == ['nft','-j','list','table','inet']:
            return 0, json.dumps(nft_obj), ''
        return 1, '', 'unexpected'
    monkeypatch.setattr(mod, 'run', fake_run)
    ok, detail = mod._verify_firewall()
    assert ok is False
    assert detail in ('firewall_input_chain_mismatch', 'firewall_scoped_input_drop_missing:br-abc123def456')


def test_verify_firewall_rejects_unrelated_drop_rule(monkeypatch):
    mod = load_mod()
    monkeypatch.setattr(mod, 'SANDBOX_NETWORK', 'scs-phase2_sandbox_internal')
    nft_obj = {
        'nftables': [
            {'table': {'family':'inet','name':'scs_phase2_guard'}},
            {'chain': {'family':'inet','table':'scs_phase2_guard','name':'sandbox_host_input','type':'filter','hook':'input','prio':-10,'policy':'accept'}},
            # drop rule exists but for different interface
            {'rule': {'family':'inet','table':'scs_phase2_guard','chain':'sandbox_host_input','expr':[{'match':{'op':'==','left':{'meta':{'key':'iifname'}},'right':'br-other'}},{'drop':None}]}},
        ]
    }
    def fake_run(cmd, timeout=30):
        if cmd[:4] == ['docker','network','inspect','scs-phase2_sandbox_internal']:
            return 0, 'abc123def456\n', ''
        if cmd[:5] == ['nft','-j','list','table','inet']:
            return 0, json.dumps(nft_obj), ''
        return 1, '', 'unexpected'
    monkeypatch.setattr(mod, 'run', fake_run)
    ok, detail = mod._verify_firewall()
    assert ok is False
    assert detail == 'firewall_scoped_input_drop_missing:br-abc123def456'


def test_firewall_script_is_atomic_and_validates():
    script = Path('phase2/linux/scs-phase2-firewall.sh').read_text(encoding='utf-8')
    assert 'nft -c -f "$tmp_nft"' in script
    assert 'nft -f "$tmp_nft"' in script
    # single apply after validation; no separate delete command before apply
    assert 'nft delete table' not in script
    assert 'priority -10' in script
    assert 'chain sandbox_host_input' in script


def test_firewall_failure_blocks_recovery(monkeypatch, tmp_path):
    mod = load_mod()
    patch_common(monkeypatch, mod, tmp_path, cid='a'*64)
    monkeypatch.setattr(mod, '_verify_firewall', lambda: (False, 'firewall_missing'))
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    res = mod.execute_recovery({'fingerprint':'fp-fw','container_name':'scs-phase2-sandbox','container_id':'a'*64,'event_type':'x'}, dry_run=False)
    assert res['result'] in ('blocked_validation_failed', 'blocked_global_recovery_transaction')
    # either precheck or under-lock validation blocks
    assert res['destructive_action_performed'] is False
