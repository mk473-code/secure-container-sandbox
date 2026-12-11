import json
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location('docker_response_helper', Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py')
mod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(mod)


def test_helper_dry_run_blocks_when_validation_fails(monkeypatch, capsys, tmp_path):
    alert = tmp_path / 'a.jsonl'
    alert.write_text('{"rule":"x","container":"scs-phase2-sandbox","container_id":"abc","time":"2020-01-01T00:00:00Z"}\n', encoding='utf-8')
    monkeypatch.setattr(mod, 'planned_response', lambda alert: {'validation_ok': False, 'target_validation': {'ok': False, 'detail': 'bad'}})
    rc = mod.main(['--alert-file', str(alert)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 2
    assert out['validation_ok'] is False


def test_helper_execute_blocked_without_approval(monkeypatch, capsys, tmp_path):
    alert = tmp_path / 'a.jsonl'
    alert.write_text('{"rule":"x","fingerprint":"fp1","container":"scs-phase2-sandbox","container_id":"' + 'a'*64 + '"}\n', encoding='utf-8')
    monkeypatch.setattr(mod, 'planned_response', lambda alert: {'validation_ok': True, 'target_validation': {'ok': True}})
    monkeypatch.setattr(mod, 'inspect_container', lambda: {'available': True,'name':'scs-phase2-sandbox','id':'a'*64,'image':'secure-container-sandbox:phase2-sandbox-rc4','image_id':'sha256:'+'1'*64,'running':True,'status':'running','health':'healthy','user':'100:101','readonly_rootfs':True,'privileged':False,'cap_drop':['ALL'],'cap_add':[],'security_opt':['no-new-privileges:true','seccomp=default'],'networks':['scs-phase2_sandbox_internal'],'labels':{'com.docker.compose.project':'scs-phase2','com.docker.compose.service':'sandbox'},'memory':1,'nano_cpus':1,'pids_limit':1,'binds':[]})
    monkeypatch.setattr(mod, 'docker_engine_identity', lambda: {'available': True,'context':'default','engine_id':'ENG1','server_name':'docker-desktop','server_address':'local-unix/default'})
    monkeypatch.setattr(mod, 'verify_engine_identity', lambda ident: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_alert_freshness', lambda a: (True,'ok'))
    monkeypatch.setattr(mod, 'validate_target', lambda *a, **k: (True,'ok'))
    monkeypatch.setattr(mod, '_verify_firewall', lambda: (True,'firewall_present_verified'))
    monkeypatch.setattr(mod, 'verify_execution_paths', lambda: (True,'trusted_paths_ok'))
    monkeypatch.setattr(mod, '_verify_approved_local_image', lambda: (True,'approved_local_image_verified',{'image_id':'sha256:'+'1'*64,'repo_digests':['sha256:'+'1'*64]}))
    monkeypatch.setattr(mod, 'EXPECTED_IMAGE_DIGEST', 'sha256:'+'1'*64)
    monkeypatch.setattr(mod, 'EXPECTED_ENGINE_ID', 'ENG1')
    monkeypatch.setattr(mod, 'TX_DIR', tmp_path / 'tx')
    monkeypatch.delenv('SCS_ALLOW_DESTRUCTIVE_RESPONSE', raising=False)
    monkeypatch.delenv('SCS_DESTRUCTIVE_RESPONSE_APPROVED', raising=False)
    rc = mod.main(['--alert-file', str(alert), '--execute'])
    out = json.loads(capsys.readouterr().out)
    assert rc == 3
    assert out['result'] == 'blocked_destructive_not_approved'
