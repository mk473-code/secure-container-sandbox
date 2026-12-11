import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import importlib.util


def _load_module():
    root = Path(__file__).resolve().parents[1]
    path = root / "scripts" / "tracee-monitor-linux.py"
    spec = importlib.util.spec_from_file_location("tracee_monitor_linux_orch", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _configure_paths(monkeypatch, mod, tmp_path: Path, now: datetime):
    state_dir = tmp_path / "state"
    log_dir = tmp_path / "logs"
    alert_dir = tmp_path / "alerts"
    state_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    alert_dir.mkdir(parents=True, exist_ok=True)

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

    # Cutover before capture time but AFTER embedded event timestamp (drift scenario).
    cutover = (now - timedelta(minutes=10)).isoformat()
    (state_dir / "tracee-cutover.json").write_text(
        json.dumps({"cutover_time": cutover}), encoding="utf-8"
    )
    return state_dir, log_dir, alert_dir


def _sample_event(capture_ts: str, embedded_ts: str, cmd="echo SCS_TIMESTAMP_FIX_1796833844"):
    # Docker log line format: <timestamp> <stream> <json>
    # Collector splits on first space then finds JSON.
    payload = {
        "timestamp": embedded_ts,  # embedded (drifted)
        "eventName": "sched_process_exec",
        "processName": "sh",
        "userId": 1000,
        "matchedPolicies": [""],
        "container": {
            "id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "name": "scs-phase2-sandbox",
            "imageName": "secure-container-sandbox:latest",
            "imageDigest": "secure-container-sandbox@sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e",
        },
        "args": [
            {"name": "pathname", "value": "/bin/busybox"},
            {"name": "argv", "value": ["/bin/sh", "-c", cmd]},
        ],
        "returnValue": 0,
    }
    return f"{capture_ts} stdout F {json.dumps(payload)}"


def _sandbox_identity():
    return {
        "container_name": "scs-phase2-sandbox",
        "container_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "image_digest": "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e",
        "image": "secure-container-sandbox:latest",
    }


def _times():
    now = datetime.now(timezone.utc)
    capture = now - timedelta(seconds=30)
    embedded = now - timedelta(minutes=30)  # drifted before cutover (cutover is now-10m)
    return now, capture, embedded


def test_collector_passes_validated_identity_to_detector_and_advances_on_success(monkeypatch, tmp_path):
    mod = _load_module()
    now, capture, embedded = _times()
    _configure_paths(monkeypatch, mod, tmp_path, now)

    monkeypatch.setattr(mod, "verify_docker_engine", lambda: {"context": "default", "engine_id": "engine123"})
    monkeypatch.setattr(mod, "verify_tracee_sensor", lambda: {"name": "scs-phase2-tracee", "id": "tracee123"})
    monkeypatch.setattr(mod, "resolve_protected_sandbox_identity", lambda st: _sandbox_identity())

    # One eligible event, no overflow
    capture_iso = capture.isoformat().replace("+00:00", "Z")
    embedded_iso = embedded.isoformat().replace("+00:00", "Z")
    monkeypatch.setattr(mod, "collect_logs_docker", lambda since, window_start=None, window_end=None, max_lines=None, max_bytes=None: (
        _sample_event(capture_iso, embedded_iso) + "\n", False, "", capture
    ))

    calls = []

    def fake_writer(cmd, input_text, timeout, uid, gid, extra_env=None):
        calls.append({"cmd": cmd, "input_text": input_text, "extra_env": extra_env, "uid": uid, "gid": gid})
        # Simulate detector success
        return 0, "ok", ""

    monkeypatch.setattr(mod, "_run_unprivileged_writer", fake_writer)

    rc = mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    assert rc == 0
    assert len(calls) == 1

    env = calls[0]["extra_env"]
    assert env["SCS_TRACEE_RUNTIME_MODE"] == "docker"
    assert env["SCS_DOCKER_EXPECTED_CONTAINER_NAME"] == "scs-phase2-sandbox"
    assert env["SCS_DOCKER_EXPECTED_CONTAINER_ID"] == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    assert env["SCS_DOCKER_EXPECTED_IMAGE_DIGEST"] == "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e"
    assert env["SCS_DOCKER_EXPECTED_IMAGE_REPO"] == "secure-container-sandbox"
    assert env["SCS_TRACEE_TRUST_CAPTURE_TIMESTAMP"] == "true"

    # State should be saved with advanced cursor/checkpoint.
    st = json.loads((tmp_path / "state" / "tracee-monitor-state.json").read_text(encoding="utf-8"))
    assert st.get("last_checkpoint_utc")
    assert st.get("docker_cursor_utc")

    # Dedup DB should mark event as published.
    conn = sqlite3.connect(str(tmp_path / "state" / "tracee-dedup.sqlite3"))
    rows = conn.execute("SELECT published FROM tracee_events").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] == 1


def test_detector_failure_does_not_advance_cursor_or_mark_published_then_retry_succeeds(monkeypatch, tmp_path):
    mod = _load_module()
    now, capture, embedded = _times()
    _configure_paths(monkeypatch, mod, tmp_path, now)

    monkeypatch.setattr(mod, "verify_docker_engine", lambda: {"context": "default", "engine_id": "engine123"})
    monkeypatch.setattr(mod, "verify_tracee_sensor", lambda: {"name": "scs-phase2-tracee", "id": "tracee123"})
    monkeypatch.setattr(mod, "resolve_protected_sandbox_identity", lambda st: _sandbox_identity())

    capture_iso = capture.isoformat().replace("+00:00", "Z")
    embedded_iso = embedded.isoformat().replace("+00:00", "Z")
    raw = _sample_event(capture_iso, embedded_iso) + "\n"
    monkeypatch.setattr(mod, "collect_logs_docker", lambda since, window_start=None, window_end=None, max_lines=None, max_bytes=None: (raw, False, "", capture))

    calls = {"n": 0}

    def failing_writer(cmd, input_text, timeout, uid, gid, extra_env=None):
        calls["n"] += 1
        return 2, "", "detector failed"

    monkeypatch.setattr(mod, "_run_unprivileged_writer", failing_writer)

    # First run: detector fails. _main_locked calls fail() which sys.exit()s.
    try:
        mod._main_locked(mod.FileLock(mod.LOCK_FILE))
        raised = False
    except SystemExit as e:
        raised = True
        assert e.code == 1
    assert raised
    assert calls["n"] == 1

    # State should NOT be saved/advanced.
    state_file = tmp_path / "state" / "tracee-monitor-state.json"
    if state_file.exists():
        st = json.loads(state_file.read_text(encoding="utf-8"))
        assert not st.get("last_checkpoint_utc")
        assert not st.get("docker_cursor_utc")

    # Dedup row exists but remains unpublished (pending retry).
    conn = sqlite3.connect(str(tmp_path / "state" / "tracee-dedup.sqlite3"))
    rows = conn.execute("SELECT published FROM tracee_events").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] == 0

    # Second run: detector succeeds; pending event should be retried and published.
    def ok_writer(cmd, input_text, timeout, uid, gid, extra_env=None):
        calls["n"] += 1
        return 0, "ok", ""

    monkeypatch.setattr(mod, "_run_unprivileged_writer", ok_writer)
    rc = mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    assert rc == 0
    assert calls["n"] == 2

    st = json.loads((tmp_path / "state" / "tracee-monitor-state.json").read_text(encoding="utf-8"))
    assert st.get("last_checkpoint_utc")

    conn = sqlite3.connect(str(tmp_path / "state" / "tracee-dedup.sqlite3"))
    rows = conn.execute("SELECT published FROM tracee_events").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] == 1


def test_overflow_advances_cursor_but_keeps_pending_when_detector_fails(monkeypatch, tmp_path):
    mod = _load_module()
    now, capture, embedded = _times()
    _configure_paths(monkeypatch, mod, tmp_path, now)

    monkeypatch.setattr(mod, "verify_docker_engine", lambda: {"context": "default", "engine_id": "engine123"})
    monkeypatch.setattr(mod, "verify_tracee_sensor", lambda: {"name": "scs-phase2-tracee", "id": "tracee123"})
    monkeypatch.setattr(mod, "resolve_protected_sandbox_identity", lambda st: _sandbox_identity())

    capture_iso = capture.isoformat().replace("+00:00", "Z")
    embedded_iso = embedded.isoformat().replace("+00:00", "Z")
    raw = _sample_event(capture_iso, embedded_iso) + "\n"
    # overflow=True simulates truncated capture
    monkeypatch.setattr(mod, "collect_logs_docker", lambda since, window_start=None, window_end=None, max_lines=None, max_bytes=None: (raw, True, "", capture))

    calls = {"n": 0}

    def failing_writer(cmd, input_text, timeout, uid, gid, extra_env=None):
        calls["n"] += 1
        return 1, "", "boom"

    monkeypatch.setattr(mod, "_run_unprivileged_writer", failing_writer)

    try:
        mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    except SystemExit as e:
        assert e.code == 1

    # No state save on failure (cursor not advanced/persisted), dedup pending remains.
    state_file = tmp_path / "state" / "tracee-monitor-state.json"
    if state_file.exists():
        st = json.loads(state_file.read_text(encoding="utf-8"))
        assert not st.get("last_checkpoint_utc")

    conn = sqlite3.connect(str(tmp_path / "state" / "tracee-dedup.sqlite3"))
    rows = conn.execute("SELECT published FROM tracee_events").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] == 0  # unpublished/pending -> no silent loss

    # Retry succeeds; overflow path still returns 2 and persists cursor/checkpoint.
    def ok_writer(cmd, input_text, timeout, uid, gid, extra_env=None):
        calls["n"] += 1
        return 0, "ok", ""

    monkeypatch.setattr(mod, "_run_unprivileged_writer", ok_writer)
    rc = mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    assert rc == 10  # recoverable overflow (dedicated exit code)

    st = json.loads((tmp_path / "state" / "tracee-monitor-state.json").read_text(encoding="utf-8"))
    assert st.get("docker_cursor_utc") == capture.astimezone(timezone.utc).isoformat()
    assert st.get("overflow_pending") is True
    assert st.get("last_checkpoint_utc")

    conn = sqlite3.connect(str(tmp_path / "state" / "tracee-dedup.sqlite3"))
    rows = conn.execute("SELECT published FROM tracee_events").fetchall()
    conn.close()
    assert rows[0][0] == 1
