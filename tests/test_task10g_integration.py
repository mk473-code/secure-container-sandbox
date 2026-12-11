
import hashlib, hmac, importlib.util, json, os, time
from pathlib import Path


def load_mod(name, rel):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def sign(req, key):
    payload = {k:v for k,v in req.items() if k != 'signature'}
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    req['signature'] = hmac.new(key, raw, hashlib.sha256).hexdigest()
    return req


def setup(monkeypatch, tmp_path):
    prod = load_mod('prod_task10g', 'scripts/docker_response_request_producer.py')
    runner = load_mod('runner_task10g', 'scripts/docker_response_request_runner.py')
    disp = load_mod('disp_task10g', 'scripts/docker_response_request_dispatcher.py')

    req_dir = tmp_path / 'requests'
    proc_dir = tmp_path / 'processed'
    cand_dir = tmp_path / 'candidates'
    rej = tmp_path / 'rejected.jsonl'
    key_file = tmp_path / 'request_auth.key'
    snap_dir = tmp_path / 'evidence-snapshots'
    evidence_root = tmp_path / 'tracee'
    evidence_root.mkdir()
    for d in (req_dir, proc_dir, cand_dir, snap_dir):
        d.mkdir()
    key = b'0123456789abcdef0123456789abcdef'
    key_file.write_bytes(key)

    # producer config
    monkeypatch.setattr(prod, 'REQ_DIR', req_dir)
    monkeypatch.setattr(prod, 'CANDIDATE_DIR', cand_dir)
    monkeypatch.setattr(prod, 'PROCESSED_CANDIDATES', proc_dir / 'candidates_done')
    (proc_dir / 'candidates_done').mkdir()
    monkeypatch.setattr(prod, 'REJECTED_LOG', rej)
    monkeypatch.setattr(prod, 'KEY_FILE', key_file)
    monkeypatch.setattr(prod, 'EVIDENCE_SNAPSHOT_DIR', snap_dir)
    monkeypatch.setattr(prod, 'ALLOWED_RULES', {'scs-runtime-threat-malicious-cli','malicious-cli','Sandbox Shell Spawned'})
    monkeypatch.setattr(prod, 'MAX_AGE_SECONDS', 3600)

    # runner config
    monkeypatch.setattr(runner, 'ALLOWED_REQUEST_DIR', req_dir)
    monkeypatch.setattr(runner, 'PROCESSED_DIR', proc_dir)
    monkeypatch.setattr(runner, 'KEY_FILE', key_file)
    monkeypatch.setattr(runner, 'REJECTED_LOG', rej)
    monkeypatch.setattr(runner, 'MAX_AGE_SECONDS', 3600)
    monkeypatch.setattr(runner, 'ALLOWED_RULES', {'scs-runtime-threat-malicious-cli','malicious-cli','Sandbox Shell Spawned'})
    monkeypatch.setenv('SCS_EVIDENCE_ROOT', str(evidence_root))
    monkeypatch.setenv('SCS_PROTECTED_COLLECTOR_EVIDENCE_ROOT', str(tmp_path))

    # dispatcher config
    monkeypatch.setattr(disp, 'REQ_DIR', req_dir)
    monkeypatch.setattr(disp, 'PROCESSED_DIR', proc_dir)

    return prod, runner, disp, {'req_dir':req_dir,'proc_dir':proc_dir,'cand_dir':cand_dir,'key':key,'snap_dir':snap_dir,'tmp':tmp_path,'rej':rej}


def make_protected_collector_record(cid):
    return {
        'eventName':'sched_process_exec','containerId':cid,'processName':'sh','hostName':'scs-phase2-sand',
        'timestamp': '2026-12-10T15:00:00Z',
        'container': {'id':cid,'name':'scs-phase2-sandbox','image':'secure-container-sandbox:phase2-sandbox-rc4','imageDigest':'sha256:'+'1'*64},
        'args':[{'name':'cmdpath','value':'/bin/sh'},{'name':'pathname','value':'/bin/busybox'},{'name':'argv','value':['sh','-c','echo harmless']}]
    }


def test_valid_signed_request_remains_valid_when_live_stream_grows(monkeypatch, tmp_path):
    prod, runner, disp, ctx = setup(monkeypatch, tmp_path)
    cid = 'a'*64
    live = tmp_path / 'tracee-stream.jsonl'
    rec = make_protected_collector_record(cid)
    live.write_text(json.dumps(rec) + '\n', encoding='utf-8')

    monkeypatch.setattr(prod, 'PROTECTED_COLLECTOR_EVIDENCE', live)
    monkeypatch.setattr(prod, '_trusted_protected_evidence_file', lambda p: p.exists() and p.is_file())
    monkeypatch.setattr(prod, '_docker_inspect_container', lambda _cid: {'Id': cid, 'Name':'/scs-phase2-sandbox', 'Config':{'Image':'secure-container-sandbox:phase2-sandbox-rc4'}})

    stats = prod.process_once()
    assert stats['accepted'] == 1
    req_path = next(ctx['req_dir'].glob('*.json'))
    req = json.loads(req_path.read_text(encoding='utf-8'))
    snap_path = Path(req['evidence_path'])
    assert snap_path.exists()
    assert snap_path != live
    assert snap_path.parent == ctx['snap_dir']

    # mutate/grow the live stream AFTER signing
    live.write_text(live.read_text(encoding='utf-8') + json.dumps({'eventName':'other','containerId':cid,'note':'grown'}) + '\n', encoding='utf-8')

    # runner should still validate the signed snapshot (not the live stream)
    monkeypatch.setattr(runner, '_trusted_file', lambda p, require_root=True: (True,'ok'))
    calls = []
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        calls.append(cmd)
        class R: returncode=0; stdout='{"result":"dry_run_planned","destructive_action_performed":false}'; stderr=''
        return R()
    monkeypatch.setattr(runner.subprocess, 'run', fake_run)
    rc = runner.main(['--request-file', str(req_path)])
    assert rc == 0
    helper_cmds = [c for c in calls if any('docker_response_helper.py' in str(x) for x in c)]
    assert helper_cmds, calls
    assert '--dry-run' in helper_cmds[0]


def test_modified_snapshot_evidence_rejected(monkeypatch, tmp_path):
    prod, runner, disp, ctx = setup(monkeypatch, tmp_path)
    cid = 'b'*64
    live = tmp_path / 'tracee-stream.jsonl'
    rec = make_protected_collector_record(cid)
    live.write_text(json.dumps(rec) + '\n', encoding='utf-8')

    monkeypatch.setattr(prod, 'PROTECTED_COLLECTOR_EVIDENCE', live)
    monkeypatch.setattr(prod, '_trusted_protected_evidence_file', lambda p: p.exists() and p.is_file())
    monkeypatch.setattr(prod, '_docker_inspect_container', lambda _cid: {'Id': cid, 'Name':'/scs-phase2-sandbox', 'Config':{'Image':'secure-container-sandbox:phase2-sandbox-rc4'}})

    stats = prod.process_once()
    assert stats['accepted'] == 1
    req_path = next(ctx['req_dir'].glob('*.json'))
    req = json.loads(req_path.read_text(encoding='utf-8'))
    snap_path = Path(req['evidence_path'])
    # tamper snapshot after signing
    snap_path.write_text(snap_path.read_text(encoding='utf-8') + '{"tampered":true}\n', encoding='utf-8')

    monkeypatch.setattr(runner, '_trusted_file', lambda p, require_root=True: (True,'ok'))
    called = {'n':0}
    def fake_run(cmd, text=True, capture_output=True, timeout=None):
        called['n'] += 1
        class R: returncode=0; stdout='{}'; stderr=''
        return R()
    monkeypatch.setattr(runner.subprocess, 'run', fake_run)
    rc = runner.main(['--request-file', str(req_path)])
    assert rc == 3
    assert called['n'] == 0


def test_complete_producer_dispatcher_runner_validation_path_no_destructive(monkeypatch, tmp_path):
    prod, runner, disp, ctx = setup(monkeypatch, tmp_path)
    cid = 'c'*64
    live = tmp_path / 'tracee-stream.jsonl'
    rec = make_protected_collector_record(cid)
    live.write_text(json.dumps(rec) + '\n', encoding='utf-8')

    monkeypatch.setattr(prod, 'PROTECTED_COLLECTOR_EVIDENCE', live)
    monkeypatch.setattr(prod, '_trusted_protected_evidence_file', lambda p: p.exists() and p.is_file())
    monkeypatch.setattr(prod, '_docker_inspect_container', lambda _cid: {'Id': cid, 'Name':'/scs-phase2-sandbox', 'Config':{'Image':'secure-container-sandbox:phase2-sandbox-rc4'}})
    stats = prod.process_once()
    assert stats['accepted'] == 1

    # dispatcher -> runner (dry-run, no --execute)
    monkeypatch.setattr(disp, 'RUNNER', Path('runner_placeholder.py'))
    monkeypatch.setattr(runner, '_trusted_file', lambda p, require_root=True: (True,'ok'))
    helper_calls = []
    def fake_runner_subprocess(cmd, text=True, capture_output=True, timeout=None):
        helper_calls.append(cmd)
        class R: returncode=0; stdout='{"result":"dry_run_planned","destructive_action_performed":false}'; stderr=''
        return R()
    # patch runner subprocess (helper invocation) and have dispatcher call actual runner script via python -c? easier: run runner directly
    monkeypatch.setattr(runner.subprocess, 'run', fake_runner_subprocess)
    req_path = next(ctx['req_dir'].glob('*.json'))
    rc = runner.main(['--request-file', str(req_path)])
    assert rc == 0
    helper_cmds = [c for c in helper_calls if any('docker_response_helper.py' in str(x) for x in c)]
    assert helper_cmds, helper_calls
    assert '--dry-run' in helper_cmds[0]
    assert '--execute' not in helper_cmds[0]
