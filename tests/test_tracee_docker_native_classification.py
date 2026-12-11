import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))
import tracee_adapter as ta


def _marker_event():
    return {
        "timestamp": "2026-12-09T12:16:00.008390Z",
        "eventName": "sched_process_exec",
        "processName": "sh",
        "userId": 1000,
        "matchedPolicies": [""],  # actual native Docker capture can be empty
        "container": {
            "id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "name": "scs-phase2-sandbox",
            "imageName": "secure-container-sandbox:latest",
            "imageDigest": "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e",
        },
        "args": [
            {"name": "pathname", "value": "/bin/busybox"},
            {"name": "argv", "value": ["/bin/sh", "-c", "echo SCS_TIMESTAMP_FIX_1796833844"]},
        ],
        "returnValue": 0,
    }


def _trusted_meta():
    return {
        "original_event_timestamp": "2026-12-09T12:16:00.008390+00:00",
        "effective_timestamp": "2026-12-09T12:46:41.944095+00:00",
        "timestamp_source": "docker_capture_timestamp",
        "capture_timestamp": "2026-12-09T12:46:41.944095+00:00",
        "timestamp_drift_seconds": 1841.935705,
    }


def _set_expected_identity(monkeypatch):
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_NAME", "scs-phase2-sandbox")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_ID", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_DIGEST", "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e")
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_IMAGE_REPO", "secure-container-sandbox")


def test_native_docker_marker_classifies_critical_with_trusted_capture_time(monkeypatch):
    _set_expected_identity(monkeypatch)
    monkeypatch.setattr(ta, "_utcnow", lambda: ta._parse_time("2026-12-09T12:46:41.944095139Z"))
    event = _marker_event()
    event["_scs_evidence"] = _trusted_meta()
    alert = ta.classify_tracee_event(
        event,
        cutover_time="2026-12-09T12:46:39.803107+00:00",
        reject_stale=True,
        runtime_mode="docker",
        trust_capture_timestamp=True,
    )
    assert alert is not None
    assert alert["rule"] == "Sandbox Shell Spawned"
    assert alert["severity"] == "CRITICAL"
    assert alert["original_event_timestamp"] == "2026-12-09T12:16:00.008390+00:00"
    assert alert["effective_timestamp"] == "2026-12-09T12:46:41.944095+00:00"
    assert alert["timestamp_source"] == "docker_capture_timestamp"


def test_native_docker_default_does_not_trust_event_metadata(monkeypatch):
    _set_expected_identity(monkeypatch)
    monkeypatch.setattr(ta, "_utcnow", lambda: ta._parse_time("2026-12-09T12:46:41.944095139Z"))
    event = _marker_event()
    event["_scs_evidence"] = _trusted_meta()
    alert = ta.classify_tracee_event(
        event,
        cutover_time="2026-12-09T12:46:39.803107+00:00",
        reject_stale=True,
        runtime_mode="docker",
        trust_capture_timestamp=False,
    )
    assert alert is None


def test_native_docker_rejects_wrong_container_id(monkeypatch):
    _set_expected_identity(monkeypatch)
    monkeypatch.setattr(ta, "_utcnow", lambda: ta._parse_time("2026-12-09T12:46:41.944095139Z"))
    event = _marker_event()
    event["container"]["id"] = "f" * 64
    event["_scs_evidence"] = _trusted_meta()
    assert ta.classify_tracee_event(event, cutover_time="2026-12-09T12:46:39.803107+00:00", reject_stale=True, runtime_mode="docker", trust_capture_timestamp=True) is None


def test_native_docker_rejects_missing_expected_identity_config(monkeypatch):
    _set_expected_identity(monkeypatch)
    monkeypatch.setattr(ta, "EXPECTED_DOCKER_CONTAINER_ID", "")
    monkeypatch.setattr(ta, "_utcnow", lambda: ta._parse_time("2026-12-09T12:46:41.944095139Z"))
    event = _marker_event()
    event["_scs_evidence"] = _trusted_meta()
    assert ta.classify_tracee_event(event, cutover_time="2026-12-09T12:46:39.803107+00:00", reject_stale=True, runtime_mode="docker", trust_capture_timestamp=True) is None


def test_native_docker_rejects_wrong_digest(monkeypatch):
    _set_expected_identity(monkeypatch)
    monkeypatch.setattr(ta, "_utcnow", lambda: ta._parse_time("2026-12-09T12:46:41.944095139Z"))
    event = _marker_event()
    event["container"]["imageDigest"] = "sha256:" + "0" * 64
    event["_scs_evidence"] = _trusted_meta()
    assert ta.classify_tracee_event(event, cutover_time="2026-12-09T12:46:39.803107+00:00", reject_stale=True, runtime_mode="docker", trust_capture_timestamp=True) is None


def test_native_docker_rejects_wrong_repository(monkeypatch):
    _set_expected_identity(monkeypatch)
    monkeypatch.setattr(ta, "_utcnow", lambda: ta._parse_time("2026-12-09T12:46:41.944095139Z"))
    event = _marker_event()
    event["container"]["imageName"] = "other-repo:latest"
    event["_scs_evidence"] = _trusted_meta()
    assert ta.classify_tracee_event(event, cutover_time="2026-12-09T12:46:39.803107+00:00", reject_stale=True, runtime_mode="docker", trust_capture_timestamp=True) is None


def test_kubernetes_policy_mismatch_still_rejected(monkeypatch):
    event = {
        "timestamp": "2026-12-09T12:46:41.944095139Z",
        "eventName": "sched_process_exec",
        "matchedPolicies": ["not-the-policy"],
        "kubernetes": {"podName": "secure-container-sandbox-0", "podNamespace": "secure-container-sandbox", "podUID": "uid1"},
        "container": {"id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "name": "sandbox-app", "imageName": "secure-container-sandbox:latest"},
        "args": [{"name": "pathname", "value": "/bin/sh"}, {"name": "argv", "value": ["/bin/sh"]}],
    }
    assert ta.classify_tracee_event(event, cutover_time="2026-12-09T12:46:39.803107+00:00", reject_stale=False, runtime_mode="kubernetes") is None


def test_unknown_runtime_mode_rejected(monkeypatch):
    _set_expected_identity(monkeypatch)
    monkeypatch.setattr(ta, "_utcnow", lambda: ta._parse_time("2026-12-09T12:46:41.944095139Z"))
    event = _marker_event()
    event["_scs_evidence"] = _trusted_meta()
    assert ta.classify_tracee_event(event, cutover_time="2026-12-09T12:46:39.803107+00:00", reject_stale=True, runtime_mode="weird", trust_capture_timestamp=True) is None
