import json
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path

import monitoring.tracee_adapter as ta
import importlib.util
from pathlib import Path as _Path
_spec = importlib.util.spec_from_file_location('tracee_monitor_linux', _Path(__file__).resolve().parents[1] / 'scripts' / 'tracee-monitor-linux.py')
tmon = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(tmon)


def _docker_event(ts=None, **overrides):
    e = {
        "timestamp": (ts or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z"),
        "eventName": "sched_process_exec",
        "processName": "sh",
        "userId": 100,
        "container": {
            "id": "a" * 64,
            "name": "scs-phase2-sandbox",
            "imageName": "secure-container-sandbox:phase2-sandbox-rc4",
            "imageDigest": "sha256:" + "b" * 64,
        },
        "kubernetes": {},
        "args": [
            {"name": "pathname", "value": "/bin/busybox"},
            {"name": "argv", "value": ["sh", "-c", "id"]},
        ],
        "matchedPolicies": ["scs-phase2-validation"],
    }
    e.update(overrides)
    return e


def test_docker_mode_accepts_trusted_identity(monkeypatch):
    monkeypatch.setenv("SCS_DOCKER_SANDBOX_CONTAINER", "scs-phase2-sandbox")
    monkeypatch.setenv("SCS_DOCKER_SANDBOX_CONTAINER_ID", "a" * 64)
    monkeypatch.setenv("SCS_DOCKER_SANDBOX_IMAGE_DIGEST", "sha256:" + "b" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_NAME", "scs-phase2-sandbox")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_ID", "a" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_DIGEST", "sha256:" + "b" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_REPO", "secure-container-sandbox")
    alert = ta.classify_tracee_event(_docker_event(), runtime_mode="docker", reject_stale=True)
    assert alert is not None
    assert alert["rule"] == "Sandbox Shell Spawned"
    assert alert["sensor"] == "tracee"
    assert alert["container_id"] == "a" * 64
    assert alert["image_digest"] == "sha256:" + "b" * 64


def test_docker_mode_rejects_wrong_container_id(monkeypatch):
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_NAME", "scs-phase2-sandbox")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_ID", "b" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_DIGEST", "sha256:" + "b" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_REPO", "secure-container-sandbox")
    alert = ta.classify_tracee_event(_docker_event(), runtime_mode="docker", reject_stale=True)
    assert alert is None


def test_docker_mode_rejects_wrong_image_digest(monkeypatch):
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_NAME", "scs-phase2-sandbox")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_ID", "a" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_DIGEST", "sha256:" + "c" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_REPO", "secure-container-sandbox")
    alert = ta.classify_tracee_event(_docker_event(), runtime_mode="docker", reject_stale=True)
    assert alert is None


def test_docker_mode_rejects_stale_event(monkeypatch):
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_NAME", "scs-phase2-sandbox")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_ID", "a" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_DIGEST", "sha256:" + "b" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_REPO", "secure-container-sandbox")
    old = datetime.now(timezone.utc) - timedelta(days=2)
    alert = ta.classify_tracee_event(_docker_event(ts=old), runtime_mode="docker", reject_stale=True)
    assert alert is None


def test_docker_mode_busybox_shell_detected(monkeypatch):
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_NAME", "scs-phase2-sandbox")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_ID", "a" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_DIGEST", "sha256:" + "b" * 64)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_REPO", "secure-container-sandbox")
    alert = ta.classify_tracee_event(_docker_event(), runtime_mode="docker", reject_stale=True)
    assert alert is not None
    assert alert["rule"] == "Sandbox Shell Spawned"


def test_docker_duplicate_events_not_reprocessed(monkeypatch, tmp_path):
    # simulate monitor dedupe state logic via event_identity
    e = _docker_event()
    h1 = tmon.event_identity(e)
    h2 = tmon.event_identity(json.loads(json.dumps(e)))
    assert h1 == h2


def test_collect_logs_docker_failure(monkeypatch):
    def fake_run(cmd, timeout=30, input_text=None):
        return 1, "", "docker logs failed"
    monkeypatch.setattr(tmon, "run", fake_run)
    raw, overflow, err = tmon.collect_logs_docker(60)
    assert raw == ""
    assert overflow is False
    assert "docker logs failed" in err
