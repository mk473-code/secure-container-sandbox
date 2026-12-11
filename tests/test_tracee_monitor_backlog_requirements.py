import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import importlib.util


def _load_module():
    root = Path(__file__).resolve().parents[1]
    path = root / "scripts" / "tracee-monitor-linux.py"
    spec = importlib.util.spec_from_file_location("tracee_monitor_linux_backlog_req", path)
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
    monkeypatch.setattr(mod, "MAX_LINES", 2000)
    monkeypatch.setattr(mod, "MAX_LINES_HARD_CAP", 8000)
    monkeypatch.setattr(mod, "MAX_BYTES", 1024 * 1024)
    monkeypatch.setattr(mod, "MAX_BYTES_HARD_CAP", 8 * 1024 * 1024)
    cutover = (now - timedelta(minutes=10)).isoformat()
    (state_dir / "tracee-cutover.json").write_text(json.dumps({"cutover_time": cutover}), encoding="utf-8")
    return state_dir


def _sample_event(capture_ts: str, embedded_ts: str, cmd="echo SCS_TIMESTAMP_FIX_1796833844"):
    payload = {
        "timestamp": embedded_ts,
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
    embedded = now - timedelta(minutes=30)
    return now, capture, embedded


def test_expired_historical_events_are_accounted_and_not_marked_published(monkeypatch, tmp_path):
    mod = _load_module()
    now, capture, _embedded = _times()
    state_dir = _configure_paths(monkeypatch, mod, tmp_path, now)

    monkeypatch.setattr(mod, "verify_docker_engine", lambda: {"context": "default", "engine_id": "engine123"})
    monkeypatch.setattr(mod, "verify_tracee_sensor", lambda: {"name": "scs-phase2-tracee", "id": "tracee123"})
    monkeypatch.setattr(mod, "resolve_protected_sandbox_identity", lambda st: _sandbox_identity())

    # Capture timestamp is before cutover => expired historical (must not be published as live alert).
    old_capture = (now - timedelta(hours=2)).astimezone(timezone.utc)
    capture_iso = old_capture.isoformat().replace("+00:00", "Z")
    old_embedded = (now - timedelta(hours=2, minutes=5)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    raw = _sample_event(capture_iso, old_embedded, cmd="echo old") + "\n"
    monkeypatch.setattr(mod, "collect_logs_docker", lambda since, window_start=None, window_end=None, max_lines=None, max_bytes=None: (raw, False, "", old_capture))

    calls = {"n": 0}

    def writer(*a, **k):
        calls["n"] += 1
        return 0, "ok", ""
    monkeypatch.setattr(mod, "_run_unprivileged_writer", writer)

    rc = mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    assert rc == 0
    assert calls["n"] == 0  # never sent to detector / never published as live alert

    conn = sqlite3.connect(str(state_dir / "tracee-dedup.sqlite3"))
    row = conn.execute("SELECT published, status, reject_reason FROM tracee_events").fetchone()
    conn.close()
    assert row is not None
    assert row[0] == 0
    assert row[1] == "rejected_expired"
    assert row[2] in ("before_cutover", "stale_timestamp", "capture_before_cutover", "capture_stale_timestamp")


def test_monotonic_cursor_does_not_move_backward_on_overflow(monkeypatch, tmp_path):
    mod = _load_module()
    now, capture, embedded = _times()
    state_dir = _configure_paths(monkeypatch, mod, tmp_path, now)
    monkeypatch.setattr(mod, "MAX_LINES", 2000)
    monkeypatch.setattr(mod, "MAX_LINES_HARD_CAP", 8000)
    monkeypatch.setattr(mod, "MAX_BYTES", 1024 * 1024)
    monkeypatch.setattr(mod, "MAX_BYTES_HARD_CAP", 8 * 1024 * 1024)

    monkeypatch.setattr(mod, "verify_docker_engine", lambda: {"context": "default", "engine_id": "engine123"})
    monkeypatch.setattr(mod, "verify_tracee_sensor", lambda: {"name": "scs-phase2-tracee", "id": "tracee123"})
    monkeypatch.setattr(mod, "resolve_protected_sandbox_identity", lambda st: _sandbox_identity())

    # Existing cursor is NEWER than the max_docker_ts returned (regression case).
    newer_cursor = (capture + timedelta(seconds=10)).astimezone(timezone.utc)
    older_max = (capture - timedelta(seconds=10)).astimezone(timezone.utc)
    state_file = state_dir / "tracee-monitor-state.json"
    state_file.write_text(json.dumps({
        "docker_cursor_utc": newer_cursor.isoformat(),
        "last_checkpoint_utc": newer_cursor.isoformat(),
        "overflow_pending": True,
        "overflow_window_start_utc": (capture - timedelta(seconds=300)).isoformat(),
        "overflow_since_seconds": 300,
        "overflow_max_lines": 2000,
        "overflow_max_bytes": 1024 * 1024,
    }), encoding="utf-8")

    capture_iso = older_max.isoformat().replace("+00:00", "Z")
    embedded_iso = embedded.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    raw = _sample_event(capture_iso, embedded_iso) + "\n"

    # Mark event as already published so no new lines (stall path exercises monotonic guard + cap bump)
    conn = sqlite3.connect(str(state_dir / "tracee-dedup.sqlite3"))
    conn.execute("CREATE TABLE IF NOT EXISTS tracee_events (event_hash TEXT PRIMARY KEY, record_offset INTEGER NOT NULL DEFAULT 0, first_seen TEXT NOT NULL, published INTEGER NOT NULL DEFAULT 0, published_at TEXT, source TEXT NOT NULL DEFAULT 'live', container_id TEXT, event_name TEXT, status TEXT NOT NULL DEFAULT '', reject_reason TEXT NOT NULL DEFAULT '')")
    content = raw.strip().split(" ", 1)[1]
    json_start = content.find("{")
    redacted = mod.redact_event_line(content[json_start:])
    h = mod.event_identity(json.loads(redacted))
    conn.execute("INSERT INTO tracee_events(event_hash, record_offset, first_seen, published, published_at, source, container_id, event_name, status, reject_reason) VALUES (?,0,?,?,?,'live',?,?,'published_live','')",
                 (h, datetime.now(timezone.utc).isoformat(), 1, datetime.now(timezone.utc).isoformat(), "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "sched_process_exec"))
    conn.commit()
    conn.close()

    monkeypatch.setattr(mod, "collect_logs_docker", lambda since, window_start=None, window_end=None, max_lines=None, max_bytes=None: (raw, True, "", older_max))
    monkeypatch.setattr(mod, "_run_unprivileged_writer", lambda *a, **k: (_ for _ in ()).throw(AssertionError("detector should not run")))

    rc = mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    assert rc == 10  # recoverable overflow (bounded cap growth)
    st = json.loads(state_file.read_text(encoding="utf-8"))
    # Cursor must NOT move backward.
    assert st.get("docker_cursor_utc") == newer_cursor.isoformat()
    assert st.get("last_checkpoint_utc") == newer_cursor.isoformat()
    assert int(st.get("overflow_max_lines") or 0) > 2000
    assert int(st.get("overflow_max_bytes") or 0) > 1024 * 1024


def test_byte_cap_overflow_bumps_bytes_and_lines_without_publishing(monkeypatch, tmp_path):
    mod = _load_module()
    now, capture, embedded = _times()
    state_dir = _configure_paths(monkeypatch, mod, tmp_path, now)
    monkeypatch.setattr(mod, "MAX_LINES", 2000)
    monkeypatch.setattr(mod, "MAX_LINES_HARD_CAP", 8000)
    monkeypatch.setattr(mod, "MAX_BYTES", 1024)
    monkeypatch.setattr(mod, "MAX_BYTES_HARD_CAP", 8192)

    monkeypatch.setattr(mod, "verify_docker_engine", lambda: {"context": "default", "engine_id": "engine123"})
    monkeypatch.setattr(mod, "verify_tracee_sensor", lambda: {"name": "scs-phase2-tracee", "id": "tracee123"})
    monkeypatch.setattr(mod, "resolve_protected_sandbox_identity", lambda st: _sandbox_identity())

    capture_iso = capture.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    embedded_iso = embedded.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    raw = _sample_event(capture_iso, embedded_iso) + "\n"

    # Pre-seed as duplicate published; overflow is byte-cap driven (simulated by collect returning overflow=True, same cursor).
    state_file = state_dir / "tracee-monitor-state.json"
    state_file.write_text(json.dumps({
        "docker_cursor_utc": capture.astimezone(timezone.utc).isoformat(),
        "last_checkpoint_utc": capture.astimezone(timezone.utc).isoformat(),
        "overflow_pending": True,
        "overflow_window_start_utc": (capture - timedelta(seconds=300)).isoformat(),
        "overflow_since_seconds": 300,
        "overflow_max_lines": 2000,
        "overflow_max_bytes": 1024,
    }), encoding="utf-8")

    conn = sqlite3.connect(str(state_dir / "tracee-dedup.sqlite3"))
    conn.execute("CREATE TABLE IF NOT EXISTS tracee_events (event_hash TEXT PRIMARY KEY, record_offset INTEGER NOT NULL DEFAULT 0, first_seen TEXT NOT NULL, published INTEGER NOT NULL DEFAULT 0, published_at TEXT, source TEXT NOT NULL DEFAULT 'live', container_id TEXT, event_name TEXT, status TEXT NOT NULL DEFAULT '', reject_reason TEXT NOT NULL DEFAULT '')")
    content = raw.strip().split(" ", 1)[1]
    json_start = content.find("{")
    redacted = mod.redact_event_line(content[json_start:])
    h = mod.event_identity(json.loads(redacted))
    conn.execute("INSERT INTO tracee_events(event_hash, record_offset, first_seen, published, published_at, source, container_id, event_name, status, reject_reason) VALUES (?,0,?,?,?,'live',?,?,'published_live','')",
                 (h, datetime.now(timezone.utc).isoformat(), 1, datetime.now(timezone.utc).isoformat(), "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "sched_process_exec"))
    conn.commit()
    conn.close()

    seen = {}

    def fake_collect(since, window_start=None, window_end=None, max_lines=None, max_bytes=None):
        seen["max_lines"] = max_lines
        seen["max_bytes"] = max_bytes
        return raw, True, "", capture

    monkeypatch.setattr(mod, "collect_logs_docker", fake_collect)
    monkeypatch.setattr(mod, "_run_unprivileged_writer", lambda *a, **k: (_ for _ in ()).throw(AssertionError("detector should not run")))

    rc = mod._main_locked(mod.FileLock(mod.LOCK_FILE))
    assert rc == 10
    assert seen["max_lines"] == 2000
    assert seen["max_bytes"] == 1024  # used the configured/persisted caps on this run
    st = json.loads(state_file.read_text(encoding="utf-8"))
    assert int(st.get("overflow_max_lines") or 0) > 2000
    assert int(st.get("overflow_max_bytes") or 0) > 1024
    assert st.get("overflow_pending") is True
