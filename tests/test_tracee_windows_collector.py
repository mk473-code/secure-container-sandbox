
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("twc", ROOT / "scripts" / "tracee_windows_collector.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def _ident():
    return {
        "pod_name": "secure-container-sandbox-cb55bb846-dw52x",
        "pod_hostname": "secure-container-sandbox-cb55bb846-dw52x",
        "pod_hostname_short": "secure-containe",
        "container_id": "7e418d6590f9971439494060ae160c2b4d15d2d721a0e8a8be03bfaccb1eb694",
        "pod_sandbox_id": "abcd1234",
        "cgroup_path": "/sys/fs/cgroup/.../cri-containerd-7e418d6.scope",
        "cgroup_ids": [66040, 68472],
        "namespace": "secure-container-sandbox",
        "container_name": "sandbox-app",
    }


def _ev(hostname="secure-containe", cgid=66040, pathname="/bin/echo", argv=None):
    if argv is None:
        argv = ["echo", "hi"]
    return {
        "eventName": "execve",
        "hostName": hostname,
        "hostProcessId": 123,
        "cgroupId": cgid,
        "args": [{"name": "pathname", "type": "string", "value": pathname}, {"name": "argv", "type": "[]string", "value": argv}],
    }


def test_accepts_genuine_sandbox_event():
    ok, reason = m.event_matches_sandbox(_ev(), _ident())
    assert ok is True
    assert reason == "sandbox_identity_match"


def test_rejects_unrelated_host_event():
    ok, reason = m.event_matches_sandbox(_ev(hostname="docker-desktop", cgid=1), _ident())
    assert ok is False
    assert reason == "hostname_mismatch"


def test_rejects_spoofed_hostname_wrong_cgroup():
    ok, reason = m.event_matches_sandbox(_ev(hostname="secure-containe", cgid=99999), _ident())
    assert ok is False
    assert reason == "cgroup_mismatch"


def test_rejects_stale_container_identity():
    ident = _ident()
    ident["cgroup_ids"] = [111]  # stale identity
    ok, reason = m.event_matches_sandbox(_ev(cgid=66040), ident)
    assert ok is False
    assert reason == "cgroup_mismatch"


def test_rejects_missing_cgroup():
    ok, reason = m.event_matches_sandbox(_ev(cgid=None), _ident())
    assert ok is False
    assert reason == "missing_cgroup_id"


def test_rejects_non_exec_event():
    ev = _ev(); ev["eventName"] = "openat"
    ok, reason = m.event_matches_sandbox(ev, _ident())
    assert ok is False
    assert reason == "event_type_not_allowed"


def test_normalize_alert_shape():
    alert = m.normalize_alert(_ev(argv=["sh","-c","echo SCS_CONTINUOUS_TRACEE_VERIFY_2"]), _ident())
    assert alert["source"] == "tracee"
    assert alert["engine"] == "tracee"
    assert alert["pod_name"] == _ident()["pod_name"]
    assert alert["namespace"] == "secure-container-sandbox"
    assert alert["container_id"] == _ident()["container_id"]
    assert "SCS_CONTINUOUS_TRACEE_VERIFY_2" in alert["output"]


def test_ordinary_execve_is_not_classified_as_security_threat():
    alert = m.normalize_alert(_ev(pathname="/usr/local/bin/python", argv=["python", "app/app.py"]), _ident())
    assert alert["rule"] == "Sandbox Exec Observed"
    assert alert["severity"] == "INFO"
    assert alert["priority"] == "INFO"


def test_suspicious_execve_is_escalated():
    alert = m.normalize_alert(_ev(pathname="/usr/bin/wget", argv=["wget", "http://example.invalid/x"]), _ident())
    assert alert["rule"] == "Sandbox Unexpected Binary Execution"
    assert alert["severity"] == "WARNING"


def test_identity_refresh_after_pod_restart_accepts_new_cgroup_ids():
    old_ident = _ident()
    new_ident = _ident()
    new_ident["container_id"] = "newcontainer" * 5
    new_ident["cgroup_ids"] = [77777]
    ev = _ev(cgid=77777)
    ok_old, reason_old = m.event_matches_sandbox(ev, old_ident)
    ok_new, reason_new = m.event_matches_sandbox(ev, new_ident)
    assert ok_old is False and reason_old == "cgroup_mismatch"
    assert ok_new is True and reason_new == "sandbox_identity_match"


def test_update_snapshot_marks_running_and_stopped(tmp_path, monkeypatch):
    snap = tmp_path / "host_status_snapshot.json"
    monkeypatch.setattr(m, "SNAPSHOT_FILE", snap)
    m.update_snapshot(True, "running", "tracee collector running; matched=1", "2026-12-11T14:00:10Z")
    data = __import__("json").loads(snap.read_text(encoding="utf-8"))
    svc = data["services"][0]
    assert svc["name"] == "scs-phase2-tracee"
    assert svc["running"] is True
    assert svc["health"] == "running"
    assert svc["last_event_at"] == "2026-12-11T14:00:10Z"
    m.update_snapshot(False, "restarting", "tracee restarting", "2026-12-11T14:00:10Z")
    data2 = __import__("json").loads(snap.read_text(encoding="utf-8"))
    svc2 = data2["services"][0]
    assert svc2["running"] is False
    assert svc2["health"] == "restarting"
