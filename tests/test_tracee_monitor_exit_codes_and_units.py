import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import importlib.util


def _load_module():
    root = Path(__file__).resolve().parents[1]
    path = root / "scripts" / "tracee-monitor-linux.py"
    spec = importlib.util.spec_from_file_location("tracee_monitor_linux_exitcodes", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _configure_paths(monkeypatch, mod, tmp_path: Path, now: datetime):
    state_dir = tmp_path / "state"
    log_dir = tmp_path / "logs"
    alert_dir = tmp_path / "alerts"
    for d in (state_dir, log_dir, alert_dir):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(mod, "STATE_DIR", state_dir)
    monkeypatch.setattr(mod, "LOG_DIR", log_dir)
    monkeypatch.setattr(mod, "STATE_FILE", state_dir / "tracee-monitor-state.json")
    monkeypatch.setattr(mod, "CUTOVER_FILE", state_dir / "tracee-cutover.json")
    monkeypatch.setattr(mod, "LOCK_FILE", state_dir / "tracee-monitor.lock")
    monkeypatch.setattr(mod, "DEDUP_DB", state_dir / "tracee-dedup.sqlite3")
    monkeypatch.setattr(mod, "LOG_FILE", log_dir / "tracee-monitor.log")
    monkeypatch.setattr(mod, "REDACTED_STREAM_FILE", log_dir / "tracee-last-redacted.jsonl")
    monkeypatch.setattr(mod, "RAW_CAPTURE_FILE", state_dir / "tracee-raw-capture.redacted.jsonl")
    monkeypatch.setattr(mod, "ALERT_LOG", alert_dir / "alert-log.jsonl")
    monkeypatch.setattr(mod, "INCIDENT_LOG", alert_dir / "incident-log.jsonl")
    monkeypatch.setattr(mod, "COLLECTION_MODE", "docker")
    monkeypatch.setattr(mod, "SAVE_RAW_CAPTURE", False)
    monkeypatch.setattr(mod, "EXPECTED_SANDBOX_IMAGE_REPO", "secure-container-sandbox")
    monkeypatch.setattr(mod, "RUNTIME_UID", 0)
    monkeypatch.setattr(mod, "RUNTIME_GID", 0)
    (state_dir / "tracee-cutover.json").write_text(json.dumps({"cutover_time": (now - timedelta(minutes=10)).isoformat()}), encoding="utf-8")
    return state_dir


def _sandbox_identity():
    return {
        "container_name": "scs-phase2-sandbox",
        "container_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "image_digest": "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e",
        "image": "secure-container-sandbox:latest",
    }


def test_exit_code_mapping_constants_and_paths(monkeypatch, tmp_path):
    mod = _load_module()
    now = datetime.now(timezone.utc)
    capture = now - timedelta(seconds=30)
    embedded = now - timedelta(minutes=30)
    state_dir = _configure_paths(monkeypatch, mod, tmp_path, now)

    assert mod.EXIT_RECOVERABLE_OVERFLOW == 10

    monkeypatch.setattr(mod, "verify_docker_engine", lambda: {"context": "default", "engine_id": "engine123"})
    monkeypatch.setattr(mod, "verify_tracee_sensor", lambda: {"name": "scs-phase2-tracee", "id": "tracee123"})
    monkeypatch.setattr(mod, "resolve_protected_sandbox_identity", lambda st: _sandbox_identity())

    payload = {
        "timestamp": embedded.isoformat().replace("+00:00", "Z"),
        "eventName": "sched_process_exec",
        "processName": "sh",
        "userId": 1000,
        "matchedPolicies": [""],
        "container": {"id": _sandbox_identity()["container_id"], "name": "scs-phase2-sandbox", "imageName": "secure-container-sandbox:latest", "imageDigest": "secure-container-sandbox@sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e"},
        "args": [{"name": "pathname", "value": "/bin/busybox"}, {"name": "argv", "value": ["/bin/sh", "-c", "echo hi"]}],
        "returnValue": 0,
    }
    raw = capture.isoformat().replace("+00:00", "Z") + " stdout F " + json.dumps(payload) + "\n"

    # Recoverable overflow (published batch) => dedicated exit code 10.
    monkeypatch.setattr(mod, "collect_logs_docker", lambda since, window_start=None, window_end=None, max_lines=None, max_bytes=None: (raw, True, "", capture))
    monkeypatch.setattr(mod, "_run_unprivileged_writer", lambda *a, **k: (0, "ok", ""))
    rc = mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    assert rc == 10

    # Infrastructure unavailable => exit 2 (failure, not recoverable overflow success).
    monkeypatch.setattr(mod, "collect_logs_docker", lambda since, window_start=None, window_end=None, max_lines=None, max_bytes=None: ("", False, "docker logs failed", None))
    try:
        mod._main_locked(mod.FileLock(mod.LOCK_FILE))
        raised = False
    except SystemExit as e:
        raised = True
        assert e.code == 2
    assert raised


def test_systemd_timer_and_service_monitoring_contract():
    root = Path(__file__).resolve().parents[1]
    service = (root / "phase2/linux/systemd/scs-phase2-tracee-monitor.service").read_text(encoding="utf-8")
    timer = (root / "phase2/linux/systemd/scs-phase2-tracee-monitor.timer").read_text(encoding="utf-8")

    # Timer: intended 30s cadence is respected (no coarse default accuracy).
    assert "OnActiveSec=1s" in timer
    assert "OnUnitActiveSec=30sec" in timer
    assert "AccuracySec=1s" in timer
    assert "RandomizedDelaySec=0" in timer
    assert "Persistent=true" in timer
    assert "Unit=scs-phase2-tracee-monitor.service" in timer

    # Service: only dedicated recoverable overflow exit code is treated as success; timeout preserved.
    assert "TimeoutStartSec=5min" in service
    assert "SuccessExitStatus=10" in service
    # Must not treat infra-unavailable exit code 2 as success.
    assert "SuccessExitStatus=2" not in service
    # Preserve response safety env.
    assert "Environment=TRACEE_ENABLE_RESPONSE=false" in service
    assert "Environment=TRACEE_RESPONSE_DRY_RUN=true" in service
