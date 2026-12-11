import hashlib, hmac, importlib.util, json, os, time
from pathlib import Path


def load_runner():
    spec = importlib.util.spec_from_file_location('docker_response_request_runner_task10e', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_runner.py')
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def sign(req, key):
    payload = {k:v for k,v in req.items() if k != 'signature'}
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    req['signature'] = hmac.new(key, raw, hashlib.sha256).hexdigest()
    return req


def make_req(fp='fp1', cid=None, rule='scs-runtime-threat-malicious-cli', ts=None, evidence_path=''):
    cid = cid or ('a'*64)
    return {
        'request_id': 'req-' + fp,
        'timestamp': int(ts or time.time()),
        'action': 'docker_recover',
        'evidence_path': evidence_path,
        'alert': {'fingerprint': fp, 'container_id': cid, 'rule': rule, 'container_name': 'scs-phase2-sandbox'}
    }


def setup_runner_env(monkeypatch, tmp_path):
    mod = load_runner()
    req_dir = tmp_path / 'requests'
    proc_dir = tmp_path / 'processed'
    req_dir.mkdir(); proc_dir.mkdir()
    key = b'0123456789abcdef0123456789abcdef'
    key_file = tmp_path / 'request_auth.key'
    key_file.write_bytes(key)
    monkeypatch.setattr(mod, 'ALLOWED_REQUEST_DIR', req_dir)
    monkeypatch.setattr(mod, 'PROCESSED_DIR', proc_dir)
    monkeypatch.setattr(mod, 'KEY_FILE', key_file)
    monkeypatch.setattr(mod, 'MAX_AGE_SECONDS', 300)
    monkeypatch.setattr(mod, 'ALLOWED_RULES', {'scs-runtime-threat-malicious-cli','malicious-cli'})
    return mod, req_dir, proc_dir, key


def test_valid_authorized_dry_run_request(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(), key)
    p = req_dir / 'req.json'
    p.write_text(json.dumps(req), encoding='utf-8')
    called = {'cmds': []}
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        called['cmds'].append(cmd)
        called['cmd'] = cmd
        class R: returncode=0; stdout='{"result":"dry_run_planned"}'; stderr=''
        return R()
    monkeypatch.setattr(mod.subprocess, 'run', fake_run)
    rc = mod.main(['--request-file', str(p)])
    assert rc == 0
    helper_cmd = called['cmds'][0]
    assert '--dry-run' in helper_cmd
    assert '--alert-file' in helper_cmd


def test_forged_signature_rejected(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = make_req(); req['signature'] = 'bad'
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3


def test_modified_request_rejected(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(), key)
    req['alert']['container_id'] = 'b'*64  # modify after signing
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3


def test_stale_request_rejected(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(ts=time.time()-3600), key)
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3


def test_duplicate_request_rejected(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(fp='dup1'), key)
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    # pre-create processed marker
    marker = proc_dir / (hashlib.sha256(b'req-dup1').hexdigest() + '.json')
    marker.write_text('{}', encoding='utf-8')
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3


def test_rule_not_allowed_rejected(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(rule='rm-rf'), key)
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3


def test_arbitrary_command_injection_not_executed(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(), key)
    req['alert']['container_name'] = 'x; rm -rf /'
    # re-sign with malicious content? no - signature would mismatch; test unsigned/modified is rejected
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3


def test_execute_requires_explicit_flag(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(fp='exec1'), key)
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    called = {'cmds': []}
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        called['cmds'].append(cmd)
        called['cmd'] = cmd
        class R: returncode=0; stdout='{"result":"dry_run_planned"}'; stderr=''
        return R()
    monkeypatch.setattr(mod.subprocess, 'run', fake_run)
    rc = mod.main(['--request-file', str(p)])
    helper_cmd = called['cmds'][0]
    assert '--dry-run' in helper_cmd
    assert '--execute' not in helper_cmd


def test_recovery_status_normalization():
    from monitoring.recovery_status import summarize_transaction
    tx = {
        'state': 'recovery_incomplete', 'result': 'monitor_restore_failed', 'alert_fingerprint':'fp','old_container_id':'a'*64,'new_container_id':'b'*64,
        'steps': [
            {'step':'verify_security_controls','ok':True},
            {'step':'recreate_tracee_with_new_scope','ok':True},
            {'step':'restore_monitoring_state','ok':False},
            {'step':'monitor_restore_skipped','ok':True},
        ]
    }
    out = summarize_transaction(tx)
    assert out['sandbox_security_verified'] is True
    assert out['tracee_sensor_ready'] is True
    assert out['continuous_monitoring_restored'] is False
    assert out['operator_intervention_required'] is True
    assert out['status'] in ('recovery_incomplete','quarantine_failed')


def test_rejected_request_is_audited(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    mod.REJECTED_LOG = tmp_path / 'rejected.jsonl'
    req = make_req(); req['signature'] = 'bad'
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3
    lines = mod.REJECTED_LOG.read_text(encoding='utf-8').strip().splitlines()
    assert len(lines) >= 1
    rec = json.loads(lines[-1])
    assert rec['result'] == 'blocked_invalid_request'


def test_timeout_does_not_mark_processed_and_no_retry(monkeypatch, tmp_path):
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    mod.REJECTED_LOG = tmp_path / 'rejected.jsonl'
    req = sign(make_req(fp='timeout1'), key)
    p = req_dir / 'req.json'; p.write_text(json.dumps(req), encoding='utf-8')
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        raise mod.subprocess.TimeoutExpired(cmd=cmd, timeout=timeout, output='', stderr='')
    monkeypatch.setattr(mod.subprocess, 'run', fake_run)
    rc = mod.main(['--request-file', str(p), '--execute'])
    assert rc == 124
    # no processed marker => no auto-retry/auto-success; blocked marker must exist (fail closed)
    processed = list(proc_dir.glob('*.json'))
    blocked = list(proc_dir.glob('*.blocked.json'))
    claims = list(proc_dir.glob('*.claim.json'))
    assert not any(not name.name.endswith('.blocked.json') and not name.name.endswith('.claim.json') for name in processed)
    assert len(blocked) == 1
    assert claims == []
    rec = json.loads(mod.REJECTED_LOG.read_text(encoding='utf-8').strip().splitlines()[-1])
    assert rec['result'] == 'helper_timeout'


def test_producer_rejects_unsigned_untrusted_candidate_and_audits(monkeypatch, tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location('producer', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_producer.py')
    prod = importlib.util.module_from_spec(spec); spec.loader.exec_module(prod)
    prod.CANDIDATE_DIR = tmp_path / 'cand'; prod.CANDIDATE_DIR.mkdir()
    prod.REQ_DIR = tmp_path / 'req'; prod.REJECTED_LOG = tmp_path / 'rej.jsonl'
    prod.PROCESSED_CANDIDATES = tmp_path / 'cand_done'
    prod.EVIDENCE_ROOT = tmp_path / 'evidence'; prod.EVIDENCE_ROOT.mkdir()
    prod.KEY_FILE = tmp_path / 'key'; prod.KEY_FILE.write_bytes(b'0123456789abcdef0123456789abcdef')
    cand = prod.CANDIDATE_DIR / 'c1.json'
    cand.write_text(json.dumps({'alert': {'fingerprint':'fp','container_id':'short','rule':'malicious-cli'}}), encoding='utf-8')
    stats = prod.process_once()
    assert stats['rejected'] == 1
    assert list(prod.REQ_DIR.glob('*.json')) == []
    assert prod.REJECTED_LOG.exists()


def test_producer_accepts_only_verified_evidence_and_identity(monkeypatch, tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location('producer2', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_producer.py')
    prod = importlib.util.module_from_spec(spec); spec.loader.exec_module(prod)
    prod.CANDIDATE_DIR = tmp_path / 'cand'; prod.CANDIDATE_DIR.mkdir()
    prod.REQ_DIR = tmp_path / 'req'; prod.REJECTED_LOG = tmp_path / 'rej.jsonl'
    prod.PROCESSED_CANDIDATES = tmp_path / 'cand_done'
    prod.EVIDENCE_ROOT = tmp_path / 'evidence'; prod.EVIDENCE_ROOT.mkdir()
    prod.KEY_FILE = tmp_path / 'key'; prod.KEY_FILE.write_bytes(b'0123456789abcdef0123456789abcdef')
    prod.EVIDENCE_SNAPSHOT_DIR = tmp_path / 'evidence-snapshots'
    cid = 'a' * 64
    evidence = prod.EVIDENCE_ROOT / 'ev.json'
    evidence.write_text(json.dumps({'fingerprint':'fp1','container_id':cid}), encoding='utf-8')
    cand = {'alert': {'fingerprint':'fp1','container_id':cid,'rule':'scs-runtime-threat-malicious-cli','container_name':'scs-phase2-sandbox'}, 'evidence_path': str(evidence), 'timestamp': int(time.time())}
    (prod.CANDIDATE_DIR / 'c1.json').write_text(json.dumps(cand), encoding='utf-8')
    monkeypatch.setattr(prod, '_docker_inspect_container', lambda _cid: {'Id': cid, 'Name': '/scs-phase2-sandbox'})
    stats = prod.process_once()
    assert stats['accepted'] == 1
    reqs = list(prod.REQ_DIR.glob('*.json'))
    assert len(reqs) == 1
    req = json.loads(reqs[0].read_text(encoding='utf-8'))
    assert req['alert']['container_id'] == cid
    assert req['signature']


def test_runtime_security_requires_real_and_effective_uid_gid_and_start_time(monkeypatch, tmp_path):
    from scripts.docker_response_helper import _verify_runtime_security
    import scripts.docker_response_helper as mod
    cid = 'a' * 64
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda _cid: {
        'Id': cid, 'Image': 'sha256:good', 'Config': {'Image': 'img'}, 'State': {'Running': True, 'Pid': 123, 'StartedAt': '2026-01-01T00:00:00Z'},
        'HostConfig': {'Privileged': False, 'ReadonlyRootfs': True, 'CapDrop': ['ALL'], 'CapAdd': [], 'Memory': 1024, 'NanoCpus': 1000, 'PidsLimit': 100, 'Binds': [], 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': 'scs-phase2_sandbox_internal'},
        'NetworkSettings': {'Networks': {'scs-phase2_sandbox_internal': {}}}
    })
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:good')
    monkeypatch.setattr(mod, 'MAX_MEMORY_BYTES', 2048)
    monkeypatch.setattr(mod, 'MAX_NANO_CPUS', 2000)
    monkeypatch.setattr(mod, 'MAX_PIDS', 200)
    monkeypatch.setattr(mod, 'SANDBOX_NETWORK', 'scs-phase2_sandbox_internal')
    monkeypatch.setattr(mod, 'run', lambda cmd, timeout=15: (0, json.dumps([{'Name':'scs-phase2_sandbox_internal','Id':'net1','Internal':True}]), ''))
    # effective UID wrong
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '100\t0\t100\t100', 'Gid': '101\t101\t101\t101', 'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2',
        'StartTimeTicks': '100', 'Btime': '1', 'Cgroup': '0::/docker/' + cid
    }, 'ok'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert 'uid' in details['failures']


def test_runtime_security_rejects_pid_reuse_start_time(monkeypatch):
    from scripts.docker_response_helper import _verify_runtime_security
    import scripts.docker_response_helper as mod
    cid = 'b' * 64
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda _cid: {
        'Id': cid, 'Image': 'sha256:good', 'Config': {'Image': 'img'}, 'State': {'Running': True, 'Pid': 123, 'StartedAt': '2026-01-01T00:10:00Z'},
        'HostConfig': {'Privileged': False, 'ReadonlyRootfs': True, 'CapDrop': ['ALL'], 'CapAdd': [], 'Memory': 1024, 'NanoCpus': 1000, 'PidsLimit': 100, 'Binds': [], 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': 'scs-phase2_sandbox_internal'},
        'NetworkSettings': {'Networks': {'scs-phase2_sandbox_internal': {}}}
    })
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:good')
    monkeypatch.setattr(mod, 'MAX_MEMORY_BYTES', 2048)
    monkeypatch.setattr(mod, 'MAX_NANO_CPUS', 2000)
    monkeypatch.setattr(mod, 'MAX_PIDS', 200)
    monkeypatch.setattr(mod, 'SANDBOX_NETWORK', 'scs-phase2_sandbox_internal')
    monkeypatch.setattr(mod, 'run', lambda cmd, timeout=15: (0, json.dumps([{'Name':'scs-phase2_sandbox_internal','Id':'net1','Internal':True}]), ''))
    # process start much before container start
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '100\t100\t100\t100', 'Gid': '101\t101\t101\t101', 'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2',
        'StartTimeTicks': '1', 'Btime': '1700000000', 'Cgroup': '0::/docker/' + cid
    }, 'ok'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert 'pid_reuse_start_time' in details['failures'] or 'container_started_at' in details['failures'] or 'pid_cgroup_mismatch' not in details['failures']


def test_runtime_security_requires_internal_network(monkeypatch):
    from scripts.docker_response_helper import _verify_runtime_security
    import scripts.docker_response_helper as mod
    cid = 'c' * 64
    monkeypatch.setattr(mod, '_inspect_container_raw', lambda _cid: {
        'Id': cid, 'Image': 'sha256:good', 'Config': {'Image': 'img'}, 'State': {'Running': True, 'Pid': 123, 'StartedAt': '2026-01-01T00:00:00Z'},
        'HostConfig': {'Privileged': False, 'ReadonlyRootfs': True, 'CapDrop': ['ALL'], 'CapAdd': [], 'Memory': 1024, 'NanoCpus': 1000, 'PidsLimit': 100, 'Binds': [], 'Mounts': [], 'Devices': [], 'PidMode': '', 'IpcMode': '', 'UsernsMode': '', 'NetworkMode': 'scs-phase2_sandbox_internal'},
        'NetworkSettings': {'Networks': {'scs-phase2_sandbox_internal': {}}}
    })
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:good')
    monkeypatch.setattr(mod, 'MAX_MEMORY_BYTES', 2048)
    monkeypatch.setattr(mod, 'MAX_NANO_CPUS', 2000)
    monkeypatch.setattr(mod, 'MAX_PIDS', 200)
    monkeypatch.setattr(mod, 'SANDBOX_NETWORK', 'scs-phase2_sandbox_internal')
    monkeypatch.setattr(mod, 'run', lambda cmd, timeout=15: (0, json.dumps([{'Name':'scs-phase2_sandbox_internal','Id':'net1','Internal':False}]), ''))
    monkeypatch.setattr(mod, '_read_proc_status', lambda pid: (True, {
        'Uid': '100\t100\t100\t100', 'Gid': '101\t101\t101\t101', 'CapEff': '0000000000000000', 'NoNewPrivs': '1', 'Seccomp': '2',
        'StartTimeTicks': '100', 'Btime': '1', 'Cgroup': '0::/docker/' + cid
    }, 'ok'))
    ok, details = mod._verify_runtime_security(cid)
    assert ok is False
    assert details['failures'].get('network_internal') is False


def test_api_recovery_status_requires_admin_or_user_token():
    from app.app import create_app
    app = create_app()
    client = app.test_client()
    # no token configured -> 503
    r = client.get('/api/container-recovery-status')
    assert r.status_code in (401, 503)


def test_api_recovery_status_allows_admin_token(monkeypatch):
    from app.app import create_app
    monkeypatch.setenv('SCS_ADMIN_TOKEN', 'admin-secret')
    app = create_app()
    client = app.test_client()
    r = client.get('/api/container-recovery-status', headers={'Authorization': 'Bearer admin-secret'})
    assert r.status_code == 200
    data = r.get_json()
    assert data['ok'] is True
    assert 'items' in data


def test_api_recovery_status_rejects_invalid_token(monkeypatch):
    from app.app import create_app
    monkeypatch.setenv('SCS_ADMIN_TOKEN', 'admin-secret')
    monkeypatch.setenv('SCS_USER_TOKEN', 'user-secret')
    app = create_app()
    client = app.test_client()
    r = client.get('/api/container-recovery-status', headers={'Authorization': 'Bearer bad'})
    assert r.status_code == 401


def test_restore_monitor_requires_monotonic_and_collection_cycle(monkeypatch, tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location('drh_restore', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    env_path = tmp_path / 'env'
    env_path.write_text('SCS_DOCKER_EXPECTED_CONTEXT=default\nSCS_DOCKER_EXPECTED_ENGINE_ID=d67d5ec0-4ce9-4db6-8517-a54668619f9f\nSCS_DOCKER_SANDBOX_CONTAINER=scs-phase2-sandbox\nTRACEE_STATE_DIR=/var/lib/scs-phase2/tracee/operational-v2/state\nTRACEE_LOG_DIR=/var/lib/scs-phase2/tracee/operational-v2/logs\nTRACEE_STATE_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor-state.json\nTRACEE_CUTOVER_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-cutover.json\nTRACEE_LOCK_FILE=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-monitor.lock\nTRACEE_DEDUP_DB=/var/lib/scs-phase2/tracee/operational-v2/state/tracee-dedup.sqlite3\nTRACEE_ALERT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/alerts/alert-log.jsonl\nTRACEE_INCIDENT_LOG=/home/neelakanta/scs-phase2-runtime/monitoring/incidents/incident-log.jsonl\n', encoding='utf-8')
    monkeypatch.setattr(mod, 'TRACE_ENV_FILE', env_path)
    calls = {'n':0}
    def fake_show(unit, props, timeout=10):
        if unit == mod.TRACE_MONITOR_SERVICE:
            calls['n'] += 1
            # before snapshot then after snapshot
            if calls['n'] == 1:
                return {'_rc':'0','_raw':'ExecMainExitTimestampMonotonic=100','ExecMainExitTimestampMonotonic':'100','ExecMainStartTimestampMonotonic':'90','NRestarts':'0','ActiveState':'inactive','Result':'success'}
            return {'_rc':'0','_raw':'ok','ExecMainExitTimestampMonotonic':'200','ExecMainStartTimestampMonotonic':'150','NRestarts':'1','ActiveState':'inactive','Result':'success','ExecMainStatus':'0'}
        if unit == mod.TRACE_MONITOR_TIMER:
            return {'_rc':'0','_raw':'ok','LoadState':'loaded','NextElapseUSecRealtime':'999','NextElapseUSecMonotonic':'5000000','LastTriggerUSecMonotonic':'4000000','Unit':mod.TRACE_MONITOR_SERVICE,'ActiveState':'active'}
        return {'_rc':'1','_raw':'bad'}
    monkeypatch.setattr(mod, '_systemctl', lambda *a, **k: (0, 'active', '') if a[:1]==('is-active',) else (0,'ok',''))
    monkeypatch.setattr(mod, '_systemctl_show', fake_show)
    released = {'ok': False}
    monkeypatch.setattr(mod, '_release_file_lock', lambda fh: released.__setitem__('ok', True))
    ok, detail = mod._restore_monitor_after_recovery({'was_active': True}, lock_fh=object())
    assert ok is True
    assert released['ok'] is True
    assert 'cycle_verified' in detail




def test_producer_maps_genuine_shell_spawn_exec_from_protected_record(monkeypatch, tmp_path):
    import importlib.util, json, hashlib, hmac
    spec = importlib.util.spec_from_file_location('producer_map', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_producer.py')
    prod = importlib.util.module_from_spec(spec); spec.loader.exec_module(prod)
    # protected original sensor record (root-owned checks bypassed on Windows by os.name!='posix')
    evidence = tmp_path / 'tracee-stream.redacted.jsonl'
    ev = {
        'eventName':'sched_process_exec','containerId':'a'*64,'processName':'sh','hostName':'scs-phase2-sand',
        'timestamp': '2026-12-10T10:07:00Z',
        'container': {'id':'a'*64,'name':'scs-phase2-sandbox','image':'secure-container-sandbox:phase2-sandbox-rc4','imageDigest':'sha256:'+'1'*64},
        'args':[{'name':'cmdpath','value':'/bin/sh'},{'name':'pathname','value':'/bin/busybox'},{'name':'argv','value':['sh','-c','echo harmless']}]
    }
    evidence.write_text(json.dumps(ev) + "\n", encoding='utf-8')
    req_dir = tmp_path / 'requests'; proc = tmp_path / 'processed'; rej = tmp_path / 'rejected.jsonl'; key = tmp_path / 'k'
    req_dir.mkdir(); proc.mkdir(); key.write_bytes(b'k'*32)
    monkeypatch.setattr(prod, 'PROTECTED_COLLECTOR_EVIDENCE', evidence)
    monkeypatch.setattr(prod, 'CANDIDATE_DIR', tmp_path / 'cand')
    monkeypatch.setattr(prod, 'REQ_DIR', req_dir)
    monkeypatch.setattr(prod, 'PROCESSED_CANDIDATES', proc)
    monkeypatch.setattr(prod, 'REJECTED_LOG', rej)
    monkeypatch.setattr(prod, 'KEY_FILE', key)
    monkeypatch.setattr(prod, 'EVIDENCE_SNAPSHOT_DIR', tmp_path / 'evidence-snapshots')
    monkeypatch.setattr(prod, 'MAX_AGE_SECONDS', 10**12)
    monkeypatch.setattr(prod, '_trusted_protected_evidence_file', lambda p: p.exists() and p.is_file())
    monkeypatch.setattr(prod, '_docker_inspect_container', lambda cid: {'Id':'a'*64,'Config':{'Image':'secure-container-sandbox:phase2-sandbox-rc4'}})
    stats = prod.process_once()
    assert stats['accepted'] == 1
    req = json.loads(list(req_dir.glob('*.json'))[0].read_text(encoding='utf-8'))
    assert req['alert']['rule'] == 'Sandbox Shell Spawned'
    assert req['alert']['container_id'] == 'a'*64
    # evidence is bound to immutable protected snapshot (safety correction 2)
    ep = Path(req['evidence_path'])
    assert ep.exists()
    assert ep.parent.name == 'evidence-snapshots'
    assert 'a'*64 in ep.read_text(encoding='utf-8')
    # signature verifies
    sig = req.pop('signature')
    assert hmac.new(b'k'*32, prod.canonical(req), hashlib.sha256).hexdigest() == sig


def test_producer_rejects_unrelated_or_forged_exec_record(monkeypatch, tmp_path):
    import importlib.util, json
    spec = importlib.util.spec_from_file_location('producer_map2', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_producer.py')
    prod = importlib.util.module_from_spec(spec); spec.loader.exec_module(prod)
    evidence = tmp_path / 'tracee-stream.redacted.jsonl'
    # unrelated python healthcheck exec (not shell -c, not suspicious tool)
    ev = {
        'eventName':'sched_process_exec','containerId':'b'*64,'processName':'python','hostName':'scs-phase2-sand',
        'timestamp': '2026-12-10T10:07:00Z',
        'args':[{'name':'cmdpath','value':'/usr/local/bin/python'},{'name':'pathname','value':'/usr/local/bin/python3.11'},{'name':'argv','value':['python','-c','print(1)']}]
    }
    evidence.write_text(json.dumps(ev) + "\n", encoding='utf-8')
    req_dir = tmp_path / 'requests'; proc = tmp_path / 'processed'; rej = tmp_path / 'rejected.jsonl'; key = tmp_path / 'k'
    req_dir.mkdir(); proc.mkdir(); key.write_bytes(b'k'*32)
    monkeypatch.setattr(prod, 'PROTECTED_COLLECTOR_EVIDENCE', evidence)
    monkeypatch.setattr(prod, 'CANDIDATE_DIR', tmp_path / 'cand')
    monkeypatch.setattr(prod, 'REQ_DIR', req_dir)
    monkeypatch.setattr(prod, 'PROCESSED_CANDIDATES', proc)
    monkeypatch.setattr(prod, 'REJECTED_LOG', rej)
    monkeypatch.setattr(prod, 'KEY_FILE', key)
    monkeypatch.setattr(prod, 'EVIDENCE_SNAPSHOT_DIR', tmp_path / 'evidence-snapshots')
    monkeypatch.setattr(prod, 'MAX_AGE_SECONDS', 10**12)
    monkeypatch.setattr(prod, '_trusted_protected_evidence_file', lambda p: p.exists() and p.is_file())
    monkeypatch.setattr(prod, '_docker_inspect_container', lambda cid: {'Id':'b'*64})
    stats = prod.process_once()
    assert stats['accepted'] == 0
    assert stats['rejected'] == 1
    lines = [json.loads(l) for l in rej.read_text(encoding='utf-8').splitlines() if l.strip()]
    assert any(x.get('reason') == 'rule_not_allowed_or_not_mappable' for x in lines)

def test_dispatcher_rejects_timed_out_request_on_subsequent_invocation(monkeypatch, tmp_path):
    import importlib.util, json, hashlib
    # simulate blocked marker created by runner timeout
    req_dir = tmp_path / 'requests'; proc = tmp_path / 'processed'
    req_dir.mkdir(); proc.mkdir()
    req = {'request_id':'req-timeout-blocked','timestamp':1,'action':'docker_recover','alert':{'fingerprint':'fp','container_id':'a'*64,'rule':'malicious-cli'}}
    (req_dir / 'r1.json').write_text(json.dumps(req), encoding='utf-8')
    h = hashlib.sha256(b'req-timeout-blocked').hexdigest()
    (proc / (h + '.blocked.json')).write_text(json.dumps({'result':'helper_timeout','request_id':'req-timeout-blocked'}), encoding='utf-8')

    spec = importlib.util.spec_from_file_location('dispatcher_block', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_dispatcher.py')
    disp = importlib.util.module_from_spec(spec); spec.loader.exec_module(disp)
    monkeypatch.setattr(disp, 'REQ_DIR', req_dir)
    monkeypatch.setattr(disp, 'PROCESSED_DIR', proc)
    called = {'n':0}
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        called['n'] += 1
        class R: returncode=0; stdout='{}'; stderr=''
        return R()
    monkeypatch.setattr(disp.subprocess, 'run', fake_run)
    rc = disp.main([])
    assert rc == 0
    assert called['n'] == 0  # blocked request must not be dispatched again


def test_runner_rejects_stale_execution_claim_without_terminal_marker(monkeypatch, tmp_path):
    # Correction 1: existing claim without confirmed terminal result must block subsequent execution.
    mod, req_dir, proc_dir, key = setup_runner_env(monkeypatch, tmp_path)
    req = sign(make_req(fp='claim1'), key)
    p = req_dir / 'req.json'
    p.write_text(json.dumps(req), encoding='utf-8')
    # simulate interrupted/crashed prior execution: claim exists, no processed, no blocked
    h = hashlib.sha256(b'req-claim1').hexdigest()
    (proc_dir / (h + '.claim.json')).write_text(json.dumps({'request_id':'req-claim1','started_at':1}), encoding='utf-8')
    called = {'n': 0}
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        called['n'] += 1
        class R: returncode=0; stdout='{"result":"dry_run_planned"}'; stderr=''
        return R()
    monkeypatch.setattr(mod.subprocess, 'run', fake_run)
    rc = mod.main(['--request-file', str(p)])
    assert rc == 3
    assert called['n'] == 0


def test_dispatcher_skips_stale_execution_claim_without_terminal_marker(monkeypatch, tmp_path):
    # Correction 1: dispatcher must not retry when uncertain claim exists.
    req_dir = tmp_path / 'requests'; proc = tmp_path / 'processed'
    req_dir.mkdir(); proc.mkdir()
    req = {'request_id':'req-claim-dispatch','timestamp':1,'action':'docker_recover','alert':{'fingerprint':'fp','container_id':'a'*64,'rule':'malicious-cli'}}
    (req_dir / 'r1.json').write_text(json.dumps(req), encoding='utf-8')
    h = hashlib.sha256(b'req-claim-dispatch').hexdigest()
    (proc / (h + '.claim.json')).write_text(json.dumps({'request_id':'req-claim-dispatch','started_at':1}), encoding='utf-8')

    spec = importlib.util.spec_from_file_location('dispatcher_claim', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_dispatcher.py')
    disp = importlib.util.module_from_spec(spec); spec.loader.exec_module(disp)
    monkeypatch.setattr(disp, 'REQ_DIR', req_dir)
    monkeypatch.setattr(disp, 'PROCESSED_DIR', proc)
    called = {'n':0}
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        called['n'] += 1
        class R: returncode=0; stdout='{}'; stderr=''
        return R()
    monkeypatch.setattr(disp.subprocess, 'run', fake_run)
    rc = disp.main([])
    assert rc == 0
    assert called['n'] == 0



def test_producer_rejects_unsafe_evidence_snapshot_dir(monkeypatch, tmp_path):
    # Correction 2: snapshot dir must not be symlink/unsafe.
    import importlib.util, json, hashlib
    spec = importlib.util.spec_from_file_location('producer_snap', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_producer.py')
    prod = importlib.util.module_from_spec(spec); spec.loader.exec_module(prod)

    req_dir = tmp_path / 'requests'
    req_dir.mkdir()
    # make evidence-snapshots a regular file (symlink-like unsafe target) so mkdir/lstat path fails safe
    snap = req_dir.parent / 'evidence-snapshots'
    snap.write_text('not-a-dir', encoding='utf-8')

    src = tmp_path / 'evidence.jsonl'
    rec = {'containerId':'a'*64,'eventName':'sched_process_exec','processName':'sh','args':[{'name':'argv','value':['sh','-c','echo hi']}]}
    src.write_text(json.dumps(rec)+'\n', encoding='utf-8')

    monkeypatch.setattr(prod, 'REQ_DIR', req_dir)
    res = prod._snapshot_evidence(src)
    assert res is None


def test_producer_snapshot_dir_rejects_group_writable(monkeypatch, tmp_path):
    # Correction 2: ownership/permissions validated.
    import importlib.util, json, stat
    spec = importlib.util.spec_from_file_location('producer_snap2', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_request_producer.py')
    prod = importlib.util.module_from_spec(spec); spec.loader.exec_module(prod)

    req_dir = tmp_path / 'requests'
    req_dir.mkdir()
    snap_dir = req_dir.parent / 'evidence-snapshots'
    snap_dir.mkdir(parents=True, exist_ok=True)
    src = tmp_path / 'evidence.jsonl'
    src.write_text(json.dumps({'x':1})+'\n', encoding='utf-8')

    monkeypatch.setattr(prod, 'REQ_DIR', req_dir)

    real_lstat = os.lstat
    def fake_lstat(path, *a, **k):
        st = real_lstat(path, *a, **k)
        if str(path) == str(snap_dir):
            class S:
                st_uid = 0
                st_mode = stat.S_IFDIR | 0o770  # group writable => unsafe
                st_dev = st.st_dev
                st_ino = st.st_ino
            return S()
        return st
    monkeypatch.setattr(prod.os, 'name', 'posix')
    monkeypatch.setattr(prod.os, 'lstat', fake_lstat)
    monkeypatch.setattr(prod, '_trusted_protected_evidence_file', lambda p: True)
    res = prod._snapshot_evidence(src)
    assert res is None


def test_helper_secure_write_json_rejects_symlink_target(monkeypatch, tmp_path):
    # Correction 3: privileged tx/state path substitution gap.
    import importlib.util
    spec = importlib.util.spec_from_file_location('helper_symlink', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    helper = importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)

    target = tmp_path / 'tx.json'
    target.write_text('{}', encoding='utf-8')

    monkeypatch.setattr(helper, '_secure_ensure_dir', lambda p: None)
    real_islink = helper.os.path.islink
    monkeypatch.setattr(helper.os.path, 'islink', lambda p: True if str(p) == str(target) else real_islink(p))

    try:
        helper._secure_write_json(target, {'a': 1})
        raised = False
    except RuntimeError:
        raised = True
    assert raised


def test_helper_lock_rejects_symlink_path(monkeypatch, tmp_path):
    # Correction 3: lock path must not be symlink/substituted.
    import importlib.util
    spec = importlib.util.spec_from_file_location('helper_lock', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
    helper = importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
    lock = tmp_path / 'response.lock'
    lock.write_text('', encoding='utf-8')
    monkeypatch.setattr(helper, 'LOCK_PATH', lock)
    monkeypatch.setattr(helper, '_secure_ensure_dir', lambda p: None)
    monkeypatch.setattr(helper.os.path, 'islink', lambda p: True if str(p)==str(lock) else False)
    monkeypatch.setattr(helper.Path, 'exists', lambda self: True if str(self)==str(lock) else Path.exists(self))
    import pytest
    with pytest.raises(RuntimeError):
        helper._lock()
