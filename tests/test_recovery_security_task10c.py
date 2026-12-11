import importlib.util
import json
import os
import stat
from pathlib import Path


def load_mod():
    spec = importlib.util.spec_from_file_location('docker_response_helper_task10c', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def raw_container(cid='b'*64, image_id='sha256:' + '1'*64):
    return {
        'Id': cid,
        'Name': '/scs-phase2-sandbox',
        'Config': {'Image': 'scs-phase2-sandbox:local', 'Labels': {'com.docker.compose.project': 'phase2', 'com.docker.compose.service': 'sandbox'}, 'User': '100:101', 'Env': []},
        'Image': image_id,
        'State': {'Running': True, 'Pid': 4321, 'Status': 'running'},
        'HostConfig': {
            'ReadonlyRootfs': True,
            'Privileged': False,
            'CapDrop': ['ALL'],
            'CapAdd': [],
            'Binds': [],
            'Mounts': [],
            'Devices': [],
            'PidMode': '',
            'IpcMode': '',
            'UsernsMode': '',
            'NetworkMode': 'scs_internal',
            'Memory': 268435456,
            'NanoCpus': 500000000,
            'PidsLimit': 128,
            'SecurityOpt': ['no-new-privileges:true', 'seccomp=/etc/docker/seccomp/scs-phase2-sandbox.json'],
        },
        'NetworkSettings': {'Networks': {'scs_internal': {}}},
    }


def proc_status(uid=100, gid=101, cap_eff='0000000000000000', nnp='1', seccomp='2'):
    return "\n".join([
        f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}",
        f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}",
        f"CapEff:\t{cap_eff}",
        f"NoNewPrivs:\t{nnp}",
        f"Seccomp:\t{seccomp}",
        "Name:\tpython",
    ])


def test_runtime_security_exact_uid_gid_pass(monkeypatch, tmp_path):
    mod = load_mod()
    cid = 'b'*64
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1'*64)
    monkeypatch.setattr(mod, 'SANDBOX_NETWORK', 'scs_internal')
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda c: {**raw_container(cid=cid), 'State': {'Running': True, 'Pid': 4321, 'StartedAt': '2026-01-01T00:00:10Z'}})
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '100	100	100	100', 'Gid': '101	101	101	101', 'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2',
        'StartTimeTicks': '500', 'Btime': '1767225600', 'Cgroup': '0::/docker/' + cid
    }, 'ok'))
    monkeypatch.setattr(mod, 'run', lambda cmd, timeout=15: (0, '[{"Name":"scs_internal","Id":"net1","Internal":true}]', ''))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is True
def test_runtime_security_rejects_root_process(monkeypatch):
    mod = load_mod()
    cid = 'b'*64
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1'*64)
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda c: raw_container(cid=cid))
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '0\t0\t0\t0', 'Gid': '0\t0\t0\t0', 'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2'
    }, 'ok'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert 'uid' in details['failures']
    assert 'gid' in details['failures']


def test_runtime_security_rejects_nonzero_caps_missing_nnp_missing_seccomp(monkeypatch):
    mod = load_mod()
    cid = 'b'*64
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1'*64)
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda c: raw_container(cid=cid))
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '100\t100\t100\t100', 'Gid': '101\t101\t101\t101', 'CapEff': '0000000000000001', 'NoNewPrivs': '0', 'Seccomp': '0'
    }, 'ok'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert details['failures']['cap_eff']['parsed'] == 1
    assert details['failures']['no_new_privs']['parsed'] == 0
    assert details['failures']['seccomp']['parsed'] == 0


def test_runtime_security_rejects_malformed_proc_status(monkeypatch):
    mod = load_mod()
    cid = 'b'*64
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1'*64)
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda c: raw_container(cid=cid))
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (False, {}, 'proc_status_missing_fields:CapEff,NoNewPrivs,Seccomp'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert details['failures']['proc_status'] == 'proc_status_missing_fields:CapEff,NoNewPrivs,Seccomp'


def test_runtime_security_rejects_unauthorized_mounts_devices_namespaces(monkeypatch):
    mod = load_mod()
    cid = 'b'*64
    bad = raw_container(cid=cid)
    bad['HostConfig']['Binds'] = ['/var/run/docker.sock:/var/run/docker.sock']
    bad['HostConfig']['Devices'] = ['/dev/fuse']
    bad['HostConfig']['PidMode'] = 'host'
    bad['HostConfig']['IpcMode'] = 'host'
    bad['HostConfig']['UsernsMode'] = 'host'
    bad['HostConfig']['NetworkMode'] = 'host'
    bad['NetworkSettings']['Networks'] = {'scs_internal': {}, 'bridge': {}}
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1'*64)
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda c: bad)
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '100\t100\t100\t100', 'Gid': '101\t101\t101\t101', 'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2'
    }, 'ok'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert 'mounts' in details['failures']
    assert 'devices' in details['failures']
    assert 'docker_socket_mount' in details['failures']
    assert 'pid_mode' in details['failures']
    assert 'ipc_mode' in details['failures']
    assert 'userns_mode' in details['failures']
    assert 'networks' in details['failures']


def test_runtime_security_rejects_bad_limits_and_image_mismatch(monkeypatch):
    mod = load_mod()
    cid = 'b'*64
    bad = raw_container(cid=cid, image_id='sha256:' + '2'*64)
    bad['HostConfig']['Memory'] = 0
    bad['HostConfig']['NanoCpus'] = 0
    bad['HostConfig']['PidsLimit'] = 0
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1'*64)
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda c: bad)
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '100\t100\t100\t100', 'Gid': '101\t101\t101\t101', 'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2'
    }, 'ok'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert details['failures']['image_identity'] == 'mismatch_or_invalid'
    assert 'memory' in details['failures']
    assert 'nano_cpus' in details['failures']
    assert 'pids_limit' in details['failures']


def test_trusted_path_rejects_symlink_parent_and_group_world_writable(tmp_path):
    mod = load_mod()
    # symlink rejection
    target = tmp_path / 'real.txt'
    target.write_text('x', encoding='utf-8')
    link = tmp_path / 'link.txt'
    try:
        link.symlink_to(target)
    except Exception:
        # on platforms without symlink privilege, skip symlink part but still test writable checks below
        link = None
    if link is not None:
        ok, reason = mod._trusted_path(str(link), 'state_file')
        assert ok is False
        assert ('symlink' in reason or 'writable' in reason or 'owner' in reason)

    # group/world writable dir check (POSIX semantics enforced in code; on Windows function returns trusted_non_posix_dev)
    d = tmp_path / 'state'
    d.mkdir()
    ok, reason = mod._trusted_path(str(d / 'x.json'), 'state_file')
    if os.name == 'posix':
        # make world-writable
        os.chmod(d, 0o777)
        ok2, reason2 = mod._trusted_path(str(d / 'x.json'), 'state_file')
        assert ok2 is False
        assert 'writable' in reason2
    else:
        assert ok is True


def test_secure_write_json_atomic_and_rejects_symlink(tmp_path):
    mod = load_mod()
    path = tmp_path / 'state' / 'tx.json'
    mod._secure_write_json(path, {'a': 1})
    assert json.loads(path.read_text(encoding='utf-8')) == {'a': 1}
    # atomic replacement keeps valid JSON
    mod._secure_write_json(path, {'a': 2})
    assert json.loads(path.read_text(encoding='utf-8')) == {'a': 2}
    # no temp leftovers
    leftovers = list(path.parent.glob('tx.json.tmp*'))
    assert leftovers == []

    # symlink target rejected
    real = tmp_path / 'real.json'
    real.write_text('{}', encoding='utf-8')
    link = tmp_path / 'link.json'
    try:
        link.symlink_to(real)
    except Exception:
        return
    try:
        mod._secure_write_json(link, {'x': 1})
        assert False, 'expected symlink rejection'
    except RuntimeError as exc:
        assert 'symlink' in str(exc).lower()


def test_record_incident_authoritative_failure_blocks(monkeypatch, tmp_path):
    mod = load_mod()
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path / 'state')
    monkeypatch.setattr(mod, 'INCIDENT_LOG', tmp_path / 'app' / 'incidents.jsonl')
    # force authoritative append failure
    def boom(path, obj):
        raise IOError('disk full')
    monkeypatch.setattr(mod, 'append_jsonl', boom)
    try:
        mod.record_incident('response_recovered', foo='bar')
        assert False, 'expected failure'
    except IOError:
        pass


def test_execute_recovery_does_not_report_recovered_when_incident_persist_fails(monkeypatch, tmp_path):
    mod = load_mod()
    old_id = 'a'*64
    new_id = 'b'*64
    # minimal common patches
    monkeypatch.setattr(mod, 'STATE_DIR', tmp_path / 'state')
    monkeypatch.setattr(mod, 'TX_DIR', tmp_path / 'state' / 'tx')
    monkeypatch.setattr(mod, 'INCIDENT_LOG', tmp_path / 'app' / 'incidents.jsonl')
    monkeypatch.setattr(mod, 'LOCK_PATH', tmp_path / 'state' / 'response.lock')
    monkeypatch.setattr(mod, 'COMPOSE_FILE', tmp_path / 'docker-compose.yml')
    (tmp_path / 'docker-compose.yml').write_text('services: {}', encoding='utf-8')
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:' + '1'*64)
    monkeypatch.setattr(mod, 'EXPECTED_ENGINE_ID', 'engine-1')
    monkeypatch.setattr(mod, 'ALLOWED_COMPOSE_PROJECT', 'phase2')
    monkeypatch.setattr(mod, 'ALLOWED_COMPOSE_SERVICE', 'sandbox')
    monkeypatch.setattr(mod, 'HEALTH_DELAY', 0)
    monkeypatch.setattr(mod, 'HEALTH_RETRIES', 1)
    monkeypatch.setattr(mod, 'planned_response', lambda a: {'validation_ok': True, 'target_validation': {'ok': True}})
    monkeypatch.setenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', 'true')
    monkeypatch.setenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', 'YES')
    old_container = {
        'available': True,'id': old_id,'name': 'scs-phase2-sandbox','image': 'scs-phase2-sandbox:local','image_id':'sha256:'+'1'*64,'image_digest':'sha256:'+'1'*64,'repo_digests':['scs-phase2-sandbox@sha256:'+'1'*64],
        'running': True,'status':'running','health':'healthy','networks':['scs_internal'],'labels':{'com.docker.compose.project':'phase2','com.docker.compose.service':'sandbox'},'user':'100:101','readonly_rootfs':True,'cap_drop':['ALL'],'cap_add':[],'security_opt':['no-new-privileges:true'],'memory':268435456,'nano_cpus':500000000,'pids_limit':128,'mounts':[],'binds':[],'log_config':{'Type':'json-file','Config':{}}
    }
    new_container = dict(old_container); new_container['id'] = new_id
    inspect_state = {'n': 0}
    quarantined = {'quarantined': False}
    def fake_inspect():
        inspect_state['n'] += 1
        if inspect_state['n'] <= 2:
            return old_container
        if not quarantined['quarantined']:
            return new_container
        q = dict(new_container); q['running']=False; q['networks']=[]; q['status']='exited'; return q
    monkeypatch.setattr(mod, 'inspect_container', fake_inspect)
    def fake_raw(cid):
        c = mod.inspect_container()
        if str((c or {}).get('id') or '').lower() != str(cid).lower():
            return None
        return {
            'Id': c.get('id'), 'Name': '/' + str(c.get('name') or ''),
            'Config': {'Labels': (c.get('labels') or {}), 'Image': c.get('image'), 'User': c.get('user',''), 'Env': []},
            'Image': c.get('image_id') or '',
            'State': {'Running': bool(c.get('running')), 'Paused': False, 'Pid': 4321},
            'HostConfig': {'ReadonlyRootfs': c.get('readonly_rootfs'), 'Privileged': False, 'CapDrop': c.get('cap_drop', []), 'CapAdd': c.get('cap_add', []), 'Binds': [], 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': '', 'Memory': c.get('memory'), 'NanoCpus': c.get('nano_cpus'), 'PidsLimit': c.get('pids_limit'), 'SecurityOpt': c.get('security_opt', [])},
            'NetworkSettings': {'Networks': {k: {} for k in (c.get('networks') or [])}},
        }
    monkeypatch.setattr(mod, '_inspect_container_raw', fake_raw)
    monkeypatch.setattr(mod, 'docker_engine_identity', lambda: {'available': True,'context':'default','engine_id':'engine-1','server_name':'docker-desktop','server_address':'local-unix/default'})
    monkeypatch.setattr(mod, 'verify_engine_identity', lambda ident: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_alert_freshness', lambda a: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_target', lambda *a, **k: (True,'ok'))
    monkeypatch.setattr(mod, '_verify_firewall', lambda: (True,'firewall_present_verified'))
    monkeypatch.setattr(mod, 'verify_execution_paths', lambda: (True,'trusted_paths_ok'))
    monkeypatch.setattr(mod, '_verify_approved_local_image', lambda: (True,'approved_local_image_verified',{'image_id':old_container.get('image_id'),'repo_digests':old_container.get('repo_digests',[])}))
    monkeypatch.setattr(mod, '_monitor_state', lambda: {'was_active': False})
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0,'inactive',''))
    monkeypatch.setattr(mod, '_wait_for_monitor_idle', lambda timeout_seconds: (True,'monitor_idle:inactive'))
    monkeypatch.setattr(mod, '_container_exists', lambda name: (False,'absent'))
    # satisfy hardened operational env validation / coordination
    env_path = tmp_path / 'tracee-operational-v2.env'
    env_path.write_text('SCS_DOCKER_EXPECTED_CONTEXT=default\nSCS_DOCKER_EXPECTED_ENGINE_ID=d67d5ec0-4ce9-4db6-8517-a54668619f9f\nSCS_DOCKER_SANDBOX_CONTAINER=scs-phase2-sandbox\nTRACEE_STATE_DIR=/var/lib/scs-phase2/tracee/operational-v2/state\nTRACEE_LOG_DIR=/var/lib/scs-phase2/tracee/operational-v2/logs\nTRACEE_STATE_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor-state.json\nTRACEE_CUTOVER_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-cutover.json\nTRACEE_LOCK_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor.lock\nTRACEE_DEDUP_DB=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-dedup.sqlite3\nTRACEE_ALERT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/alerts/alert-log.jsonl\nTRACEE_INCIDENT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/incidents/incident-log.jsonl\n', encoding='utf-8')
    monkeypatch.setattr(mod, 'TRACE_ENV_FILE', env_path)
    monkeypatch.setattr(mod, '_stop_monitor_for_recovery', lambda: (True, 'monitor_paused_lock_held', {'was_active': False}, None))
    def fake_run(cmd, timeout=30):
        if cmd[:3] == ['docker', 'stop', '-t'] and cmd[-1] == new_id:
            quarantined['quarantined'] = True
        return 0,'',''
    monkeypatch.setattr(mod, 'run', fake_run)
    monkeypatch.setattr(mod, '_compose', lambda *a, **k: (0,'ok',''))
    monkeypatch.setattr(mod, '_health_check', lambda: (True,'ok'))
    monkeypatch.setattr(mod, '_verify_security_controls', lambda c: (True, {'summary': {}, 'failures': {}}))
    monkeypatch.setattr(mod, '_verify_replacement_image', lambda c: (True,'ok'))
    monkeypatch.setattr(mod, '_recreate_tracee_for_new_container', lambda cid, **kw: {'ok': True, 'detail':'tracee_recreated_with_new_scope'})
    monkeypatch.setattr(mod, '_restore_monitor_after_recovery', lambda prev, **kw: (True,'timer_was_not_active_preserved'))

    real_append = mod.append_jsonl
    def flaky_append(path, obj):
        # fail authoritative incident persistence for final recovered event
        if str(path).endswith('incidents.authoritative.jsonl') and obj.get('event') == 'response_recovered':
            raise IOError('disk full')
        return real_append(path, obj)
    monkeypatch.setattr(mod, 'append_jsonl', flaky_append)

    res = mod.execute_recovery({'fingerprint':'fp-incfail','container_name':'scs-phase2-sandbox','container_id':old_id,'event_type':'x'}, dry_run=False)
    assert res['result'] == 'incident_persistence_failed'
    assert res['transaction_state'] == 'recovery_incomplete'
    assert res.get('destructive_action_performed') is True
    # quarantine attempted because authoritative incident persistence failed after verification
    assert res.get('quarantine') is not None
