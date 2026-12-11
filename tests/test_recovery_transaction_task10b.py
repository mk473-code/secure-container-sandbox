import importlib.util
import json
from pathlib import Path


def load_mod():
    spec = importlib.util.spec_from_file_location('docker_response_helper_task10b', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def base_container(cid='a' * 64):
    return {
        'available': True,
        'id': cid,
        'name': 'scs-phase2-sandbox',
        'image': 'scs-phase2-sandbox:local',
        'image_id': 'sha256:' + '1' * 64,
        'image_digest': 'sha256:' + '1' * 64,
        'repo_digests': ['scs-phase2-sandbox@sha256:' + '1' * 64],
        'running': True,
        'status': 'running',
        'health': 'healthy',
        'networks': ['scs_internal'],
        'labels': {
            'com.docker.compose.project': 'phase2',
            'com.docker.compose.service': 'sandbox',
            'scs.phase2.role': 'sandbox',
        },
        'user': '100:101',
        'readonly_rootfs': True,
        'cap_drop': ['ALL'],
        'cap_add': [],
        'security_opt': ['no-new-privileges:true', 'seccomp=/etc/docker/seccomp/scs-phase2-sandbox.json'],
        'memory': 268435456,
        'nano_cpus': 500000000,
        'pids_limit': 128,
        'mounts': [],
        'binds': [],
        'log_config': {'Type': 'json-file', 'Config': {}},
    }


def patch_common(monkeypatch, mod, tmp_path, *, container=None):
    container = container or base_container()
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path / 'state')
    monkeypatch.setattr(mod, 'TX_DIR', tmp_path / 'state' / 'tx')
    monkeypatch.setattr(mod, 'INCIDENT_LOG', tmp_path / 'incidents' / 'incident-log.jsonl')
    monkeypatch.setattr(mod, 'LOCK_PATH', tmp_path / 'state' / 'response.lock')
    monkeypatch.setattr(mod, 'COMPOSE_FILE', tmp_path / 'docker-compose.yml')
    (tmp_path / 'docker-compose.yml').write_text('services: {}', encoding='utf-8')
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1' * 64)
    monkeypatch.setattr(mod, 'HEALTH_DELAY', 0)
    monkeypatch.setattr(mod, 'HEALTH_RETRIES', 2)
    monkeypatch.setattr(mod, 'EXPECTED_ENGINE_ID', 'engine-1')
    monkeypatch.setattr(mod, 'ALLOWED_COMPOSE_PROJECT', 'phase2')
    monkeypatch.setattr(mod, 'ALLOWED_COMPOSE_SERVICE', 'sandbox')
    monkeypatch.setattr(mod, 'planned_response', lambda a: {'validation_ok': True, 'target_validation': {'ok': True}})
    env_path = tmp_path / 'tracee-operational-v2.env'
    env_path.write_text('SCS_DOCKER_EXPECTED_CONTEXT=default\nSCS_DOCKER_EXPECTED_ENGINE_ID=d67d5ec0-4ce9-4db6-8517-a54668619f9f\nSCS_DOCKER_SANDBOX_CONTAINER=scs-phase2-sandbox\nTRACEE_STATE_DIR=/var/lib/scs-phase2/tracee/operational-v2/state\nTRACEE_LOG_DIR=/var/lib/scs-phase2/tracee/operational-v2/logs\nTRACEE_STATE_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor-state.json\nTRACEE_CUTOVER_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-cutover.json\nTRACEE_LOCK_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor.lock\nTRACEE_DEDUP_DB=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-dedup.sqlite3\nTRACEE_ALERT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/alerts/alert-log.jsonl\nTRACEE_INCIDENT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/incidents/incident-log.jsonl\n', encoding='utf-8')
    monkeypatch.setattr(mod, 'TRACE_ENV_FILE', env_path)
    monkeypatch.setattr(mod, '_validate_tracee_operational_env', lambda env: (True, 'ok'))
    monkeypatch.setattr(mod, '_stop_monitor_for_recovery', lambda: (True, 'monitor_paused_lock_held', {'was_active': False, 'timer_active': 'inactive'}, None))
    monkeypatch.setattr(mod, '_restore_monitor_after_recovery', lambda prev, **kw: (True, 'timer_was_not_active_preserved'))
    def _raw_from_norm(cid):
        c = container
        if str(c.get('id') or '').lower() != str(cid or '').lower():
            return None
        return {
            'Id': c.get('id'),
            'Name': '/' + str(c.get('name') or ''),
            'Config': {'Labels': (c.get('labels') or {}), 'Image': c.get('image'), 'User': c.get('user',''), 'Env': []},
            'Image': c.get('image_id') or c.get('image_digest') or '',
            'State': {'Running': bool(c.get('running')), 'Paused': False, 'Pid': 4321},
            'HostConfig': {'ReadonlyRootfs': c.get('readonly_rootfs'), 'Privileged': c.get('privileged', False), 'CapDrop': c.get('cap_drop', []), 'CapAdd': c.get('cap_add', []), 'Binds': c.get('binds', []), 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': '', 'Memory': c.get('memory'), 'NanoCpus': c.get('nano_cpus'), 'PidsLimit': c.get('pids_limit'), 'SecurityOpt': c.get('security_opt', [])},
            'NetworkSettings': {'Networks': {k: {} for k in (c.get('networks') or [])}},
        }
    monkeypatch.setattr(mod, 'inspect_container', lambda: dict(container))
    monkeypatch.setattr(mod, '_inspect_container_raw', _raw_from_norm)
    monkeypatch.setattr(mod, 'docker_engine_identity', lambda: {'available': True,'context':'default','engine_id':'engine-1','server_name':'docker-desktop','server_address':'local-unix/default'})
    monkeypatch.setattr(mod, 'verify_engine_identity', lambda ident: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_alert_freshness', lambda a: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_target', lambda *a, **k: (True,'ok'))
    monkeypatch.setattr(mod, '_verify_firewall', lambda: (True,'firewall_present_verified bridge=br-abc123456789'))
    monkeypatch.setattr(mod, 'verify_execution_paths', lambda: (True,'trusted_paths_ok'))
    monkeypatch.setattr(mod, '_verify_approved_local_image', lambda: (True,'approved_local_image_verified',{'image_id':container.get('image_id'),'repo_digests':container.get('repo_digests',[])}))
    return container


def good_alert(cid, fp='fp-1'):
    return {'fingerprint': fp, 'event_type': 'malicious_prompt', 'container_name': 'scs-phase2-sandbox', 'container_id': cid}


def setup_exec_mocks(monkeypatch, mod, *, old_id, new_id, monitor_was_active=False):
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': monitor_was_active, 'timer_active': 'active' if monitor_was_active else 'inactive'})
    calls = {'systemctl': [], 'run': []}

    def fake_systemctl(*args, timeout=30):
        calls['systemctl'].append(list(args))
        if args[:2] == ('is-active', mod.TRACE_MONITOR_SERVICE):
            return 0, 'inactive', ''
        if args[:2] == ('is-active', mod.TRACE_MONITOR_TIMER):
            return 0, 'active', ''
        return 0, 'ok', ''

    monkeypatch.setattr(mod, '_systemctl', fake_systemctl)
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout_seconds: (True, 'monitor_idle:inactive'))
    monkeypatch.setattr(mod, '_container_exists', lambda name: (False, 'absent'))

    old_container = base_container(cid=old_id)
    new_container = base_container(cid=new_id)
    inspect_state = {'n': 0}

    def fake_inspect():
        inspect_state['n'] += 1
        return old_container if inspect_state['n'] <= 2 else new_container

    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    def _raw(cid):
        c = mod.inspect_container()
        if str((c or {}).get('id') or '').lower() != str(cid or '').lower():
            # try to find by asking fake_inspect-like behavior: just return None
            return None
        return {
            'Id': c.get('id'),
            'Name': '/' + str(c.get('name') or ''),
            'Config': {'Labels': (c.get('labels') or {}), 'Image': c.get('image'), 'User': c.get('user',''), 'Env': []},
            'Image': c.get('image_id') or c.get('image_digest') or '',
            'State': {'Running': bool(c.get('running')), 'Paused': False, 'Pid': 4321},
            'HostConfig': {'ReadonlyRootfs': c.get('readonly_rootfs'), 'Privileged': c.get('privileged', False), 'CapDrop': c.get('cap_drop', []), 'CapAdd': c.get('cap_add', []), 'Binds': c.get('binds', []), 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': '', 'Memory': c.get('memory'), 'NanoCpus': c.get('nano_cpus'), 'PidsLimit': c.get('pids_limit'), 'SecurityOpt': c.get('security_opt', [])},
            'NetworkSettings': {'Networks': {k: {} for k in (c.get('networks') or [])}},
        }
    monkeypatch.setattr(mod, '_inspect_container_raw', _raw)

    def fake_run(cmd, timeout=30):
        calls['run'].append(list(cmd))
        return 0, '', ''

    monkeypatch.setattr(mod, 'run', fake_run)
    monkeypatch.setattr(mod, '_compose', lambda *args, **kw: (0, 'ok', ''))
    monkeypatch.setattr(mod, '_health_check', lambda: (True, 'ok status=healthy'))
    monkeypatch.setattr(mod, '_verify_security_controls', lambda c: (True, {'summary': {}, 'failures': {}}))
    monkeypatch.setattr(mod, '_recreate_tracee_for_new_container', lambda cid, **kw: {'ok': True, 'detail': 'tracee_recreated_with_new_scope', 'new_scope': f'container={cid}'})
    monkeypatch.setattr(mod, '_verify_replacement_image', lambda c: (True, 'replacement_image_identity_verified'))
    monkeypatch.setattr(mod, '_restore_monitor_after_recovery', lambda prev, **kw: (True, 'timer_restored' if prev.get('was_active') else 'timer_was_not_active_preserved'))
    return calls, inspect_state, old_container, new_container


def test_global_incomplete_transaction_blocks_different_fingerprint(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    # existing unresolved tx for different fingerprint/container
    other = mod.TX_DIR / ('recovery-otherfp-' + ('b'*64) + '.json')
    other.parent.mkdir(parents=True, exist_ok=True)
    other.write_text(json.dumps({'state':'isolated','alert_fingerprint':'otherfp','old_container_id':'b'*64}), encoding='utf-8')

    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-new'), dry_run=False)
    assert res['result'] == 'blocked_global_recovery_transaction'
    assert 'unresolved_transaction_exists' in (res.get('transaction', {}).get('detail') or '')
    assert res['destructive_action_performed'] is False


def test_corrupt_transaction_rejected(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    bad = mod.TX_DIR / 'recovery-corrupt.json'
    bad.parent.mkdir(parents=True, exist_ok=True)
    bad.write_text('{not json', encoding='utf-8')

    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-corrupt'), dry_run=False)
    assert res['result'] == 'blocked_global_recovery_transaction'
    assert 'transaction_unreadable' in (res.get('transaction', {}).get('detail') or '')


def test_lock_acquired_before_auth_and_tx_checks(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    events = []
    real_lock = mod._lock
    def tracked_lock():
        events.append('lock')
        return real_lock()
    monkeypatch.setattr(mod, '_lock', tracked_lock)
    def tracked_any_unresolved():
        events.append('tx_scan')
        return True, 'no_unresolved_transactions'
    monkeypatch.setattr(mod, '_any_unresolved_transactions', tracked_any_unresolved)
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'false')  # force auth block after lock
    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-order'), dry_run=False)
    assert res['result'] == 'blocked_destructive_not_approved'
    assert events.index('lock') < events.index('tx_scan')


def test_lock_released_after_exception(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    calls, inspect_state, old_container, new_container = setup_exec_mocks(monkeypatch, mod, old_id=old_id, new_id=new_id)
    # cause exception after destructive start
    def boom(cmd, timeout=30):
        if cmd[:3] == ['docker', 'stop', '-t'] and cmd[-1] == old_id:
            raise RuntimeError('boom')
        return 0, '', ''
    monkeypatch.setattr(mod, 'run', boom)
    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-exc'), dry_run=False)
    assert res['result'] in ('recovery_incomplete', 'recovery_exception')
    # lock should be released: acquiring again must succeed
    lock2 = mod._lock()
    assert lock2 is not None
    lock2.close()


def test_partial_isolation_accounting_recorded(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': False})
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0,'inactive',''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout_seconds: (True,'monitor_idle:inactive'))
    # disconnect succeeds, pause fails
    def fake_run(cmd, timeout=30):
        if cmd[:3] == ['docker', 'network', 'disconnect']:
            return 0, '', ''
        if cmd[:2] == ['docker', 'pause']:
            return 1, '', 'pause failed'
        return 0, '', ''
    monkeypatch.setattr(mod, 'run', fake_run)

    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-partial'), dry_run=False)
    assert res['result'] == 'isolation_failed'
    isolate_steps = [s for s in res['steps'] if s['step'] == 'isolate']
    assert isolate_steps
    st = isolate_steps[-1]
    assert st['disconnect_ok'] is True
    assert st['pause_ok'] is False
    assert st['partial_isolation'] is True
    tx = json.loads((mod.TX_DIR / f'recovery-fp-partial-{old_id}.json').read_text(encoding='utf-8'))
    assert tx.get('partial_isolation') is True


def test_quarantine_after_identity_mismatch(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'a' * 64  # same as old -> identity verification fails
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': False})
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0,'inactive',''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout_seconds: (True,'monitor_idle:inactive'))
    monkeypatch.setattr(mod, '_container_exists', lambda name: (False,'absent'))
    # after create, inspect returns same id (bad) but quarantine inspection should see it as same container; quarantine should refuse (not trusted as replacement id)
    monkeypatch.setattr(mod, 'inspect_container', lambda: base_container(cid=old_id))
    def _raw(cid):
        c = mod.inspect_container()
        if str((c or {}).get('id') or '').lower() != str(cid or '').lower():
            # try to find by asking fake_inspect-like behavior: just return None
            return None
        return {
            'Id': c.get('id'),
            'Name': '/' + str(c.get('name') or ''),
            'Config': {'Labels': (c.get('labels') or {}), 'Image': c.get('image'), 'User': c.get('user',''), 'Env': []},
            'Image': c.get('image_id') or c.get('image_digest') or '',
            'State': {'Running': bool(c.get('running')), 'Paused': False, 'Pid': 4321},
            'HostConfig': {'ReadonlyRootfs': c.get('readonly_rootfs'), 'Privileged': c.get('privileged', False), 'CapDrop': c.get('cap_drop', []), 'CapAdd': c.get('cap_add', []), 'Binds': c.get('binds', []), 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': '', 'Memory': c.get('memory'), 'NanoCpus': c.get('nano_cpus'), 'PidsLimit': c.get('pids_limit'), 'SecurityOpt': c.get('security_opt', [])},
            'NetworkSettings': {'Networks': {k: {} for k in (c.get('networks') or [])}},
        }
    monkeypatch.setattr(mod, '_inspect_container_raw', _raw)
    monkeypatch.setattr(mod, 'run', lambda cmd, timeout=30: (0,'',''))
    monkeypatch.setattr(mod, '_compose', lambda *args, **kw: (0,'ok',''))
    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-idmismatch'), dry_run=False)
    assert res['result'] == 'identity_verification_failed'
    # no quarantine because invalid/not-different replacement id cannot be trusted
    q = [s for s in res['steps'] if s['step'] == 'quarantine_unverified_replacement']
    assert q == []


def test_quarantine_after_image_digest_mismatch(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    calls, inspect_state, old_container, new_container = setup_exec_mocks(monkeypatch, mod, old_id=old_id, new_id=new_id)
    bad_new = dict(new_container)
    bad_new['image_digest'] = 'sha256:' + '2' * 64
    bad_new['repo_digests'] = ['scs-phase2-sandbox@sha256:' + '2' * 64]
    def fake_inspect():
        inspect_state['n'] += 1
        if inspect_state['n'] <= 2:
            return old_container
        # call 3: post-create verification sees bad image; calls 4+: quarantine verification sees stopped/disconnected
        if inspect_state['n'] == 3:
            return bad_new
        q = dict(bad_new); q['running'] = False; q['networks'] = []; q['status'] = 'exited'
        return q
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    monkeypatch.setattr(mod, '_verify_replacement_image', lambda c: (False, 'replacement_image_digest_mismatch'))
    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-img'), dry_run=False)
    assert res['result'] == 'replacement_image_identity_failed'
    qsteps = [s for s in res['steps'] if s['step'] == 'quarantine_unverified_replacement']
    assert qsteps and qsteps[-1]['ok'] is True
    assert qsteps[-1]['verified_state']['sandbox_network_disconnected'] is True


def test_quarantine_after_unexpected_exception_post_create(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    calls, inspect_state, old_container, new_container = setup_exec_mocks(monkeypatch, mod, old_id=old_id, new_id=new_id)
    def fake_inspect():
        inspect_state['n'] += 1
        if inspect_state['n'] <= 2:
            return old_container
        if inspect_state['n'] == 3:
            return new_container
        q = dict(new_container); q['running'] = False; q['networks'] = []; q['status'] = 'exited'
        return q
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    def boom_health():
        raise RuntimeError('health boom')
    monkeypatch.setattr(mod, '_health_check', boom_health)
    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-exc2'), dry_run=False)
    assert res['result'] == 'recovery_exception'
    qsteps = [s for s in res['steps'] if s['step'] == 'quarantine_unverified_replacement']
    assert qsteps and qsteps[-1]['ok'] is True


def test_failed_quarantine_reported(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    calls, inspect_state, old_container, new_container = setup_exec_mocks(monkeypatch, mod, old_id=old_id, new_id=new_id)
    # health fails, quarantine stop also fails (docker stop returns rc!=0) and container remains running/connected
    def fake_run(cmd, timeout=30):
        calls['run'].append(list(cmd))
        if cmd[:3] == ['docker', 'stop', '-t'] and cmd[-1] == new_id:
            return 1, '', 'stop failed'
        return 0, '', ''
    monkeypatch.setattr(mod, 'run', fake_run)
    monkeypatch.setattr(mod, '_health_check', lambda: (False, 'unhealthy'))
    # inspect always shows replacement still running and connected
    def fake_inspect():
        inspect_state['n'] += 1
        return old_container if inspect_state['n'] <= 2 else new_container
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-qfail'), dry_run=False)
    assert res['result'] == 'health_check_failed'
    qsteps = [s for s in res['steps'] if s['step'] == 'quarantine_unverified_replacement']
    assert qsteps
    assert qsteps[-1]['ok'] is False
    assert qsteps[-1]['detail'] == 'quarantine_verification_failed'


def test_transaction_persistence_failure_quarantines(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    calls, inspect_state, old_container, new_container = setup_exec_mocks(monkeypatch, mod, old_id=old_id, new_id=new_id)
    state = {'quarantined': False}
    def fake_run(cmd, timeout=30):
        calls['run'].append(list(cmd))
        if cmd[:3] == ['docker', 'stop', '-t'] and cmd[-1] == new_id:
            state['quarantined'] = True
        return 0, '', ''
    monkeypatch.setattr(mod, 'run', fake_run)
    def fake_inspect():
        inspect_state['n'] += 1
        if inspect_state['n'] <= 2:
            return old_container
        if not state['quarantined']:
            return new_container
        q = dict(new_container); q['running'] = False; q['networks'] = []; q['status'] = 'exited'
        return q
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    real_write = mod._write_tx
    def flaky_write(path, tx):
        # fail when recording final recovered state
        if tx.get('state') == 'recovered' and tx.get('result') == 'recovered':
            raise IOError('disk full')
        return real_write(path, tx)
    monkeypatch.setattr(mod, '_write_tx', flaky_write)
    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-txpersist'), dry_run=False)
    assert res['result'] == 'transaction_persistence_failed'
    qsteps = [s for s in res['steps'] if s['step'] == 'quarantine_unverified_replacement']
    assert qsteps and qsteps[-1]['ok'] is True


def test_safe_pre_destructive_abort_restores_monitor(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': True, 'timer_active': 'active'})
    calls = {'restore': 0}
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0, 'inactive', '') if a[:2] == ('is-active', mod.TRACE_MONITOR_SERVICE) else (0, 'active', ''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout_seconds: (True, 'monitor_idle:inactive'))
    def restore(prev, **kw):
        calls['restore'] += 1
        return True, 'timer_restored'
    monkeypatch.setattr(mod, '_restore_monitor_after_recovery', restore)
    # fail before destructive step by making tx persist fail before isolate
    real_write = mod._write_tx
    def flaky_write(path, tx):
        if tx.get('state') == 'isolate_pending':
            raise IOError('disk')
        return real_write(path, tx)
    monkeypatch.setattr(mod, '_write_tx', flaky_write)

    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-safeabort'), dry_run=False)
    assert res['result'] == 'transaction_persistence_failed'
    assert res['destructive_action_performed'] is False
    assert calls['restore'] == 1
    assert res['monitor_restore']['ok'] is True
    assert res['monitor_restore']['context'] == 'safe_pre_destructive_abort'


def test_unsafe_post_destructive_failure_does_not_restore_monitor(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    patch_common(monkeypatch, mod, tmp_path, container=base_container(old_id))
    calls, inspect_state, old_container, new_container = setup_exec_mocks(monkeypatch, mod, old_id=old_id, new_id=new_id, monitor_was_active=True)
    restore_calls = {'n': 0}
    def restore(prev, **kw):
        restore_calls['n'] += 1
        return True, 'timer_restored'
    monkeypatch.setattr(mod, '_restore_monitor_after_recovery', restore)
    # fail at health check after destructive action + replacement created
    monkeypatch.setattr(mod, '_health_check', lambda: (False, 'unhealthy'))
    # make quarantine verification succeed
    def fake_inspect():
        inspect_state['n'] += 1
        if inspect_state['n'] <= 2:
            return old_container
        if inspect_state['n'] == 3:
            return new_container
        q = dict(new_container); q['running'] = False; q['networks'] = []; q['status'] = 'exited'
        return q
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)

    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-unsafe'), dry_run=False)
    assert res['result'] == 'health_check_failed'
    assert res['destructive_action_performed'] is True
    # restore should NOT have been called (only quarantine happened; monitor must remain paused)
    assert restore_calls['n'] == 0
    assert any(s['step'] == 'monitor_restore_skipped' for s in res['steps'])
