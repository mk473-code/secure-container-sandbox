import json
import importlib.util
from pathlib import Path


def load_mod():
    spec = importlib.util.spec_from_file_location('docker_response_helper_stage10', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def base_container(cid=None, digest=None):
    cid = cid or ('a' * 64)
    digest = digest or ('sha256:' + '1' * 64)
    return {
        'available': True,'name':'scs-phase2-sandbox','id':cid,'image':'secure-container-sandbox:phase2-sandbox-rc4','image_id':digest,
        'running':True,'status':'running','health':'healthy','user':'100:101','readonly_rootfs':True,'privileged':False,
        'cap_drop':['ALL'],'cap_add':[],'security_opt':['no-new-privileges:true','seccomp=default'],
        'networks':['scs-phase2_sandbox_internal'],'labels':{'com.docker.compose.project':'scs-phase2','com.docker.compose.service':'sandbox'},
        'memory':256,'nano_cpus':500000000,'pids_limit':128,'binds':[]
    }


def good_alert(cid=None, fp='fp-1'):
    return {'rule':'x','container':'scs-phase2-sandbox','container_id': cid or ('a'*64), 'fingerprint':fp, 'time':'2026-01-01T00:00:00Z'}


def patch_common(monkeypatch, mod, tmp_path, container=None):
    container = container or base_container()
    monkeypatch.setattr(mod, 'planned_response', lambda a: {'validation_ok': True, 'target_validation': {'ok': True}})
    monkeypatch.setattr(mod, 'inspect_container', lambda: container)
    monkeypatch.setattr(mod, 'docker_engine_identity', lambda: {'available': True,'context':'default','engine_id':'ENG1','server_name':'docker-desktop','server_address':'local-unix/default'})
    monkeypatch.setattr(mod, 'verify_engine_identity', lambda ident: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_alert_freshness', lambda a: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_target', lambda *a, **k: (True,'ok'))
    monkeypatch.setattr(mod, '_verify_firewall', lambda: (True,'firewall_present_verified bridge=br-abc123456789'))
    monkeypatch.setattr(mod, 'verify_execution_paths', lambda: (True,'trusted_paths_ok'))
    monkeypatch.setattr(mod, '_verify_approved_local_image', lambda: (True,'approved_local_image_verified',{'image_id':container['image_id'],'repo_digests':[container['image_id']]}))
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', container['image_id'])
    monkeypatch.setattr(mod, 'EXPECTED_ENGINE_ID', 'ENG1')
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path / 'state')
    monkeypatch.setattr(mod, 'TX_DIR', tmp_path / 'state' / 'tx')
    monkeypatch.setattr(mod, 'LOCK_PATH', tmp_path / 'state' / 'response.lock')
    monkeypatch.setattr(mod, 'INCIDENT_LOG', tmp_path / 'incidents' / 'incident-log.jsonl')
    return container


def test_exact_full_container_id_required(monkeypatch, tmp_path):
    mod = load_mod()
    container = patch_common(monkeypatch, mod, tmp_path)
    # short id must be rejected by strict validation
    from monitoring import docker_adapter as da
    bad = good_alert(cid='abcd1234')
    ok, detail = da.validate_target(bad, container, require_exact_container_id=True, expected_image_digest=container['image_id'])
    assert ok is False
    assert detail == 'alert_container_id_not_full_64_hex'


def test_duplicate_recovery_blocked(monkeypatch, tmp_path):
    mod = load_mod()
    container = patch_common(monkeypatch, mod, tmp_path)
    alert = good_alert(cid=container['id'], fp='fp-dup')
    tx_path = mod._tx_path(alert['fingerprint'], container['id'])
    tx_path.parent.mkdir(parents=True, exist_ok=True)
    tx_path.write_text(json.dumps({'state':'recovered','alert_fingerprint':'fp-dup','old_container_id':container['id']}), encoding='utf-8')
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    res = mod.execute_recovery(alert, dry_run=False)
    assert res['result'] in ('blocked_duplicate_or_incomplete_transaction', 'blocked_global_recovery_transaction')
    assert res['transaction']['existing_state'] in ('recovered', None)


def test_incomplete_transaction_blocks_automatic_retry(monkeypatch, tmp_path):
    mod = load_mod()
    container = patch_common(monkeypatch, mod, tmp_path)
    alert = good_alert(cid=container['id'], fp='fp-inc')
    tx_path = mod._tx_path(alert['fingerprint'], container['id'])
    tx_path.parent.mkdir(parents=True, exist_ok=True)
    tx_path.write_text(json.dumps({'state':'old_removed','alert_fingerprint':'fp-inc','old_container_id':container['id']}), encoding='utf-8')
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    res = mod.execute_recovery(alert, dry_run=False)
    assert res['result'] == 'blocked_global_recovery_transaction'
    assert 'unresolved_transaction_exists' in (res.get('transaction', {}).get('detail') or '')


def test_replacement_uses_pull_never_and_recreates_tracee(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    container = base_container(cid=old_id)
    patch_common(monkeypatch, mod, tmp_path, container=container)
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')

    # monitor coordination
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': True, 'timer_active':'active'})
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0,'inactive',''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout_seconds: (True,'monitor_idle:inactive'))
    # old exists then absent after rm
    monkeypatch.setattr(mod, '_container_exists', lambda name: (False,'absent'))
    # container inspection: old before lock + under-lock revalidation, new after replacement
    new_container = base_container(cid=new_id)
    inspect_state = {'n': 0}
    def fake_inspect():
        inspect_state['n'] += 1
        return container if inspect_state['n'] <= 2 else new_container
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    # commands
    calls = []
    def fake_run(cmd, timeout=30):
        calls.append(cmd)
        if cmd[:2] == ['docker','stop'] or cmd[:2] == ['docker','rm'] or cmd[:2] == ['docker','network']:
            return 0,'',''
        if cmd[:2] == ['docker','pause']:
            return 0,'',''
        if cmd[:3] == ['docker','image','inspect']:
            return 0, json.dumps([{'Id': container['image_id'], 'RepoDigests':[container['image_id']]}]), ''
        return 0,'',''
    monkeypatch.setattr(mod, 'run', fake_run)
    monkeypatch.setattr(mod, '_compose', lambda *args, **kw: (0,'ok','') if ('--pull' in args and 'never' in args) else (1,'','missing_pull_never'))
    monkeypatch.setattr(mod, '_health_check', lambda: (True,'{"status":"healthy"}'))
    monkeypatch.setattr(mod, '_verify_security_controls', lambda c: (True, {'summary':{},'failures':{}}))
    monkeypatch.setattr(mod, '_recreate_tracee_for_new_container', lambda cid, **kw: {'ok': True, 'new_scope': f'container={cid}', 'detail':'tracee_recreated_with_new_scope'})
    monkeypatch.setattr(mod, '_restore_monitor_after_recovery', lambda prev: (True,'timer_restored'))

    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-ok'), dry_run=False)
    assert res['result'] == 'recovered'
    assert res['destructive_action_performed'] is True
    compose_steps = [s for s in res['steps'] if s['step'] == 'create_clean_replacement']
    assert compose_steps and compose_steps[0]['ok'] is True
    # tracee recreated with new exact id
    tracee_steps = [s for s in res['steps'] if s['step'] == 'recreate_tracee_with_new_scope']
    assert tracee_steps and tracee_steps[0]['ok'] is True


def test_health_failure_quarantines_replacement(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a' * 64
    new_id = 'b' * 64
    container = base_container(cid=old_id)
    patch_common(monkeypatch, mod, tmp_path, container=container)
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    monkeypatch.setattr(mod, 'HEALTH_DELAY', 0)
    monkeypatch.setattr(mod, 'HEALTH_RETRIES', 1)
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': False})
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0,'inactive',''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout_seconds: (True,'monitor_idle:inactive'))
    monkeypatch.setattr(mod, '_container_exists', lambda name: (False,'absent'))
    inspect_state = {'n': 0}
    new_container = base_container(cid=new_id)
    state = {'quarantined': False}
    def fake_run(cmd, timeout=30):
        if cmd[:3] == ['docker', 'stop', '-t'] and cmd[-1] == new_id:
            state['quarantined'] = True
        return 0,'',''
    def fake_inspect():
        inspect_state['n'] += 1
        # 1=precheck,2=under-lock,3=post-create verification sees running replacement; after stop -> quarantined
        if inspect_state['n'] <= 2:
            return container
        if not state['quarantined']:
            return new_container
        q = dict(new_container); q['running']=False; q['status']='exited'; q['health']='unknown'; q['networks']=[]
        return q
    def fake_raw(cid):
        # authoritative raw inspect for quarantine verification
        c = fake_inspect()
        # normalize to raw shape
        if isinstance(c, dict) and str(c.get('id') or '').lower() == str(cid).lower():
            return {
                'Id': c.get('id'),
                'Name': '/' + str(c.get('name') or ''),
                'Config': {'Labels': (c.get('labels') or {}), 'Image': c.get('image')},
                'Image': c.get('image_id') or c.get('image_digest') or '',
                'State': {'Running': bool(c.get('running')), 'Paused': False, 'Pid': 1234},
                'HostConfig': {'ReadonlyRootfs': c.get('readonly_rootfs'), 'Privileged': c.get('privileged', False), 'CapDrop': c.get('cap_drop', []), 'CapAdd': c.get('cap_add', []), 'Binds': c.get('binds', []), 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': '', 'Memory': c.get('memory'), 'NanoCpus': c.get('nano_cpus'), 'PidsLimit': c.get('pids_limit'), 'SecurityOpt': c.get('security_opt', [])},
                'NetworkSettings': {'Networks': {k: {} for k in (c.get('networks') or [])}},
            }
        return None
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    monkeypatch.setattr(mod, '_inspect_container_raw', fake_raw)
    monkeypatch.setattr(mod, 'run', fake_run)
    monkeypatch.setattr(mod, '_compose', lambda *args, **kw: (0,'ok',''))
    monkeypatch.setattr(mod, '_health_check', lambda: (False,'health_unexpected_body:{"status":"bad"}'))
    monkeypatch.setattr(mod, '_verify_security_controls', lambda c: (True, {'summary':{},'failures':{}}))
    monkeypatch.setattr(mod, '_recreate_tracee_for_new_container', lambda cid, **kw: (_ for _ in ()).throw(AssertionError('tracee must not run after health fail')))
    monkeypatch.setattr(mod, '_restore_monitor_after_recovery', lambda prev: (True,'timer_was_not_active_preserved'))

    res = mod.execute_recovery(good_alert(cid=old_id, fp='fp-health'), dry_run=False)
    assert res['result'] == 'health_check_failed'
    assert res['transaction_state'] == 'recovery_incomplete'
    qsteps = [s for s in res['steps'] if s['step'] == 'quarantine_unverified_replacement']
    assert qsteps and qsteps[-1]['ok'] is True
    assert qsteps[-1]['verified_state']['running'] is False
    assert qsteps[-1]['verified_state']['sandbox_network_disconnected'] is True
    assert not any(s['step'] == 'recreate_tracee_with_new_scope' for s in res['steps'])


def test_verified_nondestructive_dry_run_plan_does_not_block_global(monkeypatch, tmp_path):
    mod = load_mod()
    container = patch_common(monkeypatch, mod, tmp_path)
    # existing verified dry-run planning tx (non-destructive, terminal planning)
    tx = {
        'state': 'dry_run_planned',
        'result': 'dry_run_planned',
        'dry_run': True,
        'destructive_action_performed': False,
        'alert_fingerprint': 'fp-dry',
        'old_container_id': container['id'],
        'tx_id': 'txdry1',
        'steps': [
            {'step': 'isolate', 'status': 'planned'},
            {'step': 'stop_old', 'status': 'planned'},
        ],
    }
    mod.TX_DIR.mkdir(parents=True, exist_ok=True)
    (mod.TX_DIR / 'recovery-fp-dry-a.json').write_text(json.dumps(tx), encoding='utf-8')
    ok, detail = mod._any_unresolved_transactions()
    assert ok is True
    assert detail == 'no_unresolved_transactions'
    # same-tx check also allows new legitimate recovery attempt
    ok2, detail2, existing = mod._check_duplicate_or_incomplete(mod.TX_DIR / 'recovery-fp-dry-a.json')
    assert ok2 is True
    assert 'verified_nondestructive_plan_exists' in detail2
    assert existing['state'] == 'dry_run_planned'


def test_unresolved_destructive_transaction_still_blocks_globally(monkeypatch, tmp_path):
    mod = load_mod()
    container = patch_common(monkeypatch, mod, tmp_path)
    tx = {
        'state': 'isolated',
        'result': 'incomplete',
        'dry_run': False,
        'destructive_action_performed': True,
        'alert_fingerprint': 'fp-live',
        'old_container_id': container['id'],
        'tx_id': 'txlive1',
        'steps': [{'step': 'isolate', 'ok': True}],
    }
    mod.TX_DIR.mkdir(parents=True, exist_ok=True)
    (mod.TX_DIR / 'recovery-fp-live-a.json').write_text(json.dumps(tx), encoding='utf-8')
    ok, detail = mod._any_unresolved_transactions()
    assert ok is False
    assert 'unresolved_transaction_exists' in detail
    assert 'isolated' in detail


def test_corrupt_or_ambiguous_transactions_fail_closed(monkeypatch, tmp_path):
    mod = load_mod()
    patch_common(monkeypatch, mod, tmp_path)
    mod.TX_DIR.mkdir(parents=True, exist_ok=True)
    # corrupt JSON
    (mod.TX_DIR / 'recovery-corrupt.json').write_text('{not json', encoding='utf-8')
    ok, detail = mod._any_unresolved_transactions()
    assert ok is False
    assert 'transaction_unreadable' in detail or 'corrupt' in detail.lower()

    # ambiguous: claims dry_run_planned but destructive_action_performed true => must block
    (mod.TX_DIR / 'recovery-corrupt.json').unlink()
    ambig = {
        'state': 'dry_run_planned',
        'result': 'dry_run_planned',
        'dry_run': True,
        'destructive_action_performed': True,
        'alert_fingerprint': 'fp-amb',
        'old_container_id': 'a'*64,
        'steps': [{'step': 'isolate', 'status': 'planned'}],
    }
    (mod.TX_DIR / 'recovery-ambig.json').write_text(json.dumps(ambig), encoding='utf-8')
    ok2, detail2 = mod._any_unresolved_transactions()
    assert ok2 is False
    assert 'unresolved_transaction_exists' in detail2

    # ambiguous: dry_run_planned but has executed step => must block
    (mod.TX_DIR / 'recovery-ambig.json').unlink()
    ambig2 = {
        'state': 'dry_run_planned',
        'result': 'dry_run_planned',
        'dry_run': True,
        'destructive_action_performed': False,
        'alert_fingerprint': 'fp-amb2',
        'old_container_id': 'a'*64,
        'steps': [{'step': 'isolate', 'ok': True}],
    }
    (mod.TX_DIR / 'recovery-ambig2.json').write_text(json.dumps(ambig2), encoding='utf-8')
    ok3, detail3 = mod._any_unresolved_transactions()
    assert ok3 is False
    assert 'unresolved_transaction_exists' in detail3
