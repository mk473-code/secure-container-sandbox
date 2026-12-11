import importlib.util, json, os, sys, tempfile, types
from pathlib import Path

# minimal env
os.environ.setdefault('SCS_ALLOW_DESTRUCTIVE_RESPONSE','false')
os.environ.setdefault('SCS_DESTRUCTIVE_RESPONSE_APPROVED','NO')

spec = importlib.util.spec_from_file_location('drh', str(Path(__file__).resolve().parents[1] / 'scripts' / 'docker_response_helper.py'))
# ensure scripts importable
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import docker_response_helper as h


def test_tracee_readiness_accepts_not_ok_false_negative(monkeypatch):
    # container running with pid
    def fake_inspect(name):
        return {'State': {'Running': True, 'Pid': 1234}, 'Config': {'Healthcheck': None}}
    monkeypatch.setattr(h, '_inspect_container_raw', fake_inspect)
    # curl returns 200 body {"status":"NOT OK"} (Tracee 0.24.1 false negative)
    def fake_run(cmd, timeout=10):
        return 0, '{"status":"NOT OK"}', ''
    monkeypatch.setattr(h, 'run', fake_run)
    ok, detail, meta = h._tracee_readiness_check(container_name='scs-phase2-tracee')
    assert ok is True
    assert detail == 'tracee_readiness_healthy_false_negative'
    assert meta.get('known_false_negative') is True


def test_tracee_readiness_rejects_when_not_running(monkeypatch):
    def fake_inspect(name):
        return {'State': {'Running': False, 'Pid': 0}, 'Config': {'Healthcheck': None}}
    monkeypatch.setattr(h, '_inspect_container_raw', fake_inspect)
    def fake_run(cmd, timeout=10):
        return 0, '{"status":"NOT OK"}', ''
    monkeypatch.setattr(h, 'run', fake_run)
    # should not return healthy because not running/pid missing
    # loop will eventually timeout; force small timeout
    monkeypatch.setattr(h, 'TRACEE_READINESS_TIMEOUT', 1)
    monkeypatch.setattr(h, 'TRACEE_READINESS_DELAY', 0.1)
    ok, detail, meta = h._tracee_readiness_check(container_name='scs-phase2-tracee')
    assert ok is False
