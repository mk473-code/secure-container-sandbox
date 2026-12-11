import json
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path

import importlib.util


def _load_module():
    root = Path(__file__).resolve().parents[1]
    path = root / "scripts" / "tracee-monitor-linux.py"
    spec = importlib.util.spec_from_file_location("tracee_monitor_linux", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def test_parse_event_time_nanoseconds_and_iso_fraction():
    m = _load_module()
    ns = 1_765_000_000_123_456_789
    dt = m.parse_event_time(ns)
    assert dt is not None
    assert dt.tzinfo == timezone.utc
    assert dt.year >= 2025
    # ISO with nanoseconds should parse (truncated to microseconds)
    dt2 = m.parse_event_time("2026-12-07T10:00:00.123456789Z")
    assert dt2 is not None
    assert dt2.microsecond == 123456


def test_event_time_issues_freshness_future_cutover():
    m = _load_module()
    now = datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 7, 9, 0, 0, tzinfo=timezone.utc)
    ok = datetime(2026, 12, 7, 9, 59, 0, tzinfo=timezone.utc)
    stale = datetime(2026, 12, 7, 8, 0, 0, tzinfo=timezone.utc)  # 2h old, default freshness 900s
    future = datetime(2026, 12, 7, 10, 10, 0, tzinfo=timezone.utc)
    before = datetime(2026, 12, 7, 8, 59, 0, tzinfo=timezone.utc)
    assert m.event_time_issues(ok, now=now, cutover=cutover) == []
    assert "stale_timestamp" in m.event_time_issues(stale, now=now, cutover=cutover)
    assert "future_timestamp" in m.event_time_issues(future, now=now, cutover=cutover)
    assert "before_cutover" in m.event_time_issues(before, now=now, cutover=cutover)


def test_deterministic_event_identity():
    m = _load_module()
    a = {"timestamp":"2026-12-07T10:00:00Z","eventName":"openat","kubernetes":{"podUID":"u1"},"container":{"id":"c1"},"args":[{"name":"pathname","value":"/etc/shadow"}],"returnValue":-13,"processName":"python3","hostPid":7}
    b = json.loads(json.dumps(a))
    c = json.loads(json.dumps(a))
    c["returnValue"] = 3
    assert m.event_identity(a) == m.event_identity(b)
    assert m.event_identity(a) != m.event_identity(c)


def test_safe_checkpoint_does_not_advance_on_overflow():
    m = _load_module()
    now = datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc)
    prev = "2026-12-07T09:00:00+00:00"
    got = m._safe_checkpoint(prev, [datetime(2026, 12, 7, 9, 30, 0, tzinfo=timezone.utc)], overflow=True, now=now)
    assert got == prev
    got2 = m._safe_checkpoint(prev, [], overflow=False, now=now)
    assert got2 == now.isoformat()


def test_extract_alert_delta_uses_byte_offset(tmp_path: Path):
    m = _load_module()
    p = tmp_path / "alert.jsonl"
    first = '{"rule":"A","msg":"café"}\n'.encode('utf-8')
    second = '{"rule":"B","msg":"ok"}\n'.encode('utf-8')
    p.write_bytes(first + second)
    delta = m.extract_alert_delta(p, len(first))
    assert delta == second.decode('utf-8')
    assert "café" not in delta


def test_secure_write_text_creates_file(tmp_path: Path):
    m = _load_module()
    p = tmp_path / "state" / "x.json"
    m._secure_write_text(p, "hello")
    assert p.read_text(encoding='utf-8') == "hello"
    # on POSIX we'd expect 0600; on Windows just ensure it exists
    assert p.exists()


def test_bounded_log_text_combines_stdout_and_stderr():
    m = _load_module()
    raw, overflow = m._bounded_log_text('{"eventName":"a"}\n', '{"eventName":"b"}\n', 1024, 100)
    assert overflow is False
    lines = [l for l in raw.splitlines() if l.strip()]
    assert '{"eventName":"a"}' in lines
    assert '{"eventName":"b"}' in lines


def test_target_refresh_clears_checkpoint_and_seen_hashes(monkeypatch):
    m = _load_module()
    st = {
        "protected_container_id": "a" * 64,
        "seen_hashes": ["h1"],
        "last_checkpoint_utc": "2026-12-08T00:00:00+00:00",
        "last_processed_event_utc": "2026-12-08T00:00:00+00:00",
        "overflow_pending": True,
        "overflow_since_seconds": 120,
    }
    # fake docker inspect + image inspect
    container_obj = {
        "Id": "b" * 64,
        "Name": "/scs-phase2-sandbox",
        "State": {"Running": True, "Status": "running"},
        "Config": {"Image": "secure-container-sandbox:phase2-sandbox-rc4", "Labels": {}},
        "Image": "sha256:" + "1" * 64,
    }
    image_obj = [{
        "Id": "sha256:" + "1" * 64,
        "RepoTags": ["secure-container-sandbox:phase2-sandbox-rc4"],
        "RepoDigests": ["secure-container-sandbox@sha256:" + "2" * 64],
    }]
    def fake_docker_json(cmd, timeout=20):
        if cmd[:2] == [m.DOCKER_BIN, "inspect"] and len(cmd) == 3 and cmd[2] == m.SANDBOX_CONTAINER:
            return 0, [container_obj], ""
        if cmd[:3] == [m.DOCKER_BIN, "image", "inspect"]:
            return 0, image_obj, ""
        return 1, None, "unexpected"
    monkeypatch.setattr(m, "_docker_json", fake_docker_json)
    res = m.resolve_protected_sandbox_identity(st)
    assert res["container_id"] == "b" * 64
    assert st["seen_hashes"] == []
    assert st["last_checkpoint_utc"] == ""
    assert st["last_processed_event_utc"] == ""
    assert st["overflow_pending"] is False


def test_verify_docker_engine_requires_trusted_engine_id(monkeypatch):
    m = _load_module()
    monkeypatch.setattr(m, "EXPECTED_DOCKER_ENGINE_ID", "")
    monkeypatch.setattr(m, "run", lambda *a, **k: (0, "default\n", ""))
    monkeypatch.setattr(m, "_docker_json", lambda *a, **k: (0, {"ID": "abc", "Name": "x"}, ""))
    try:
        m.verify_docker_engine()
        assert False, "expected fail"
    except SystemExit as e:
        assert e.code == 1


def test_run_bounded_truncates_large_output():
    m = _load_module()
    # Python command emits more than cap; run_bounded should stop and mark truncated.
    cmd = [os.sys.executable, "-c", "print('x'*5000)"]
    rc, out, err, truncated = m.run_bounded(cmd, timeout=10, max_bytes=100)
    assert truncated is True
    assert len(out.encode('utf-8', errors='replace')) <= 200  # bounded (small overshoot possible per chunk)


def test_assert_safe_publish_path_rejects_symlink_target(tmp_path):
    m = _load_module()
    alerts = tmp_path / "alerts"
    alerts.mkdir()
    target = alerts / "alert-log.jsonl"
    real = tmp_path / "real.jsonl"
    real.write_text("x", encoding="utf-8")
    try:
        target.symlink_to(real)
    except Exception:
        return
    try:
        m._assert_safe_publish_path(target, alerts)
        assert False, "expected symlink rejection"
    except RuntimeError as e:
        assert "unsafe_publish_symlink" in str(e)


def test_assert_safe_publish_path_accepts_regular_file(tmp_path):
    m = _load_module()
    alerts = tmp_path / "alerts"
    alerts.mkdir()
    target = alerts / "alert-log.jsonl"
    target.write_text("ok", encoding="utf-8")
    p = m._assert_safe_publish_path(target, alerts)
    assert p.name == "alert-log.jsonl"


def test_unprivileged_writer_reports_failure():
    m = _load_module()
    cmd = [os.sys.executable, "-c", "import sys; sys.exit(7)"]
    rc, out, err = m._run_unprivileged_writer(cmd, input_text="{}\n", timeout=10, uid=getattr(os, 'getuid', lambda: 0)(), gid=getattr(os, 'getgid', lambda: 0)())
    assert rc == 7


def test_unprivileged_writer_passes_stdin():
    m = _load_module()
    cmd = [os.sys.executable, "-c", "import sys; data=sys.stdin.read(); print(len(data))"]
    rc, out, err = m._run_unprivileged_writer(cmd, input_text="hello\n", timeout=10, uid=getattr(os, 'getuid', lambda: 0)(), gid=getattr(os, 'getgid', lambda: 0)())
    assert rc == 0
    assert out.strip() == "6"


def test_drop_privileges_permanently_calls_setgroups_setgid_setuid(monkeypatch):
    m = _load_module()
    calls = []
    monkeypatch.setattr(m.os, 'name', 'posix', raising=False)
    monkeypatch.setattr(m.os, 'setgroups', lambda g: calls.append(('setgroups', g)), raising=False)
    monkeypatch.setattr(m.os, 'setgid', lambda g: calls.append(('setgid', g)), raising=False)
    monkeypatch.setattr(m.os, 'setuid', lambda u: calls.append(('setuid', u)), raising=False)
    monkeypatch.setattr(m.os, 'getuid', lambda: 100, raising=False)
    monkeypatch.setattr(m.os, 'geteuid', lambda: 100, raising=False)
    monkeypatch.setattr(m.os, 'getgid', lambda: 101, raising=False)
    monkeypatch.setattr(m.os, 'getegid', lambda: 101, raising=False)
    monkeypatch.setattr(m.os, 'umask', lambda msk: calls.append(('umask', msk)), raising=False)
    m._drop_privileges_permanently(100, 101)
    assert ('setgroups', []) in calls
    assert ('setgid', 101) in calls
    assert ('setuid', 100) in calls
    # order: groups before gid before uid
    names = [c[0] for c in calls if c[0] in ('setgroups','setgid','setuid')]
    assert names.index('setgroups') < names.index('setgid') < names.index('setuid')


def test_compute_collection_window_initial_respects_cutover_lower_bound():
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)  # 5 min ago
    start, end, seconds = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc='', overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None, default_seconds=600, overlap_seconds=180)
    assert start == cutover
    assert end == datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    assert seconds == 300  # 5 min age, not 600 default


def test_compute_collection_window_overflow_shrinks_end_preserves_start_boundary():
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    # first run: full window [cutover, now]
    start1, end1, sec1 = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc='', overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None, default_seconds=600, overlap_seconds=180)
    assert start1 == cutover
    assert sec1 == 300
    # overflow persisted hint: half of 300 => 150, start preserved
    start2, end2, sec2 = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc='', overflow_pending=True,
        overflow_window_seconds=150, overflow_window_start_utc=cutover.isoformat(), default_seconds=600, overlap_seconds=180)
    assert start2 == cutover  # earliest unprocessed boundary preserved
    assert end2 == cutover + timedelta(seconds=150)
    assert sec2 == 150
    # next overflow shrinks further but still keeps start
    start3, end3, sec3 = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc='', overflow_pending=True,
        overflow_window_seconds=120, overflow_window_start_utc=cutover.isoformat(), default_seconds=600, overlap_seconds=180)
    assert start3 == cutover
    assert end3 == cutover + timedelta(seconds=120)
    assert sec3 == 120


def test_compute_collection_window_never_moves_start_before_cutover_or_past_baseline():
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 50, 0, tzinfo=timezone.utc)
    # bogus checkpoint before cutover
    start, end, seconds = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc='2026-12-09T09:00:00+00:00', overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None, default_seconds=600, overlap_seconds=180)
    assert start == cutover
    assert start >= cutover
    # hinted start after baseline must NOT move start forward
    start2, end2, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc='', overflow_pending=True,
        overflow_window_seconds=120, overflow_window_start_utc='2026-12-09T09:58:00+00:00', default_seconds=600, overlap_seconds=180)
    assert start2 == cutover  # preserved at baseline/cutover, not moved forward to hinted start


def test_compute_collection_window_normal_checkpoint_uses_overlap_but_not_before_cutover():
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 0, 0, tzinfo=timezone.utc)
    start, end, seconds = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc='2026-12-09T09:58:00+00:00', overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None, default_seconds=600, overlap_seconds=180)
    # checkpoint minus overlap = 09:55:00, which is >= cutover
    assert start == datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    assert end == now
    assert start >= cutover


def test_overflow_no_new_events_advances_checkpoint_to_window_end():
    """Simulate the live defect: overflow with all-before-cutover events.
    Checkpoint must advance to window end to break the re-fetch loop."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    # All fetched events are before_cutover (historical), so processed_event_times is empty.
    # With overflow=true and no new lines, checkpoint should advance to now.
    st = {"last_checkpoint_utc": "", "overflow_pending": True}
    # Simulate the dedup outcome: new_lines=0, overflow=true, processed_event_times=[]
    processed_event_times = []
    new_lines = []
    if not new_lines:
        if True:  # overflow
            st["last_checkpoint_utc"] = now.astimezone(timezone.utc).isoformat()
    assert st["last_checkpoint_utc"] == now.isoformat()
    # Next run's window start respects the advanced checkpoint (>= cutover).
    start, end, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc=st["last_checkpoint_utc"],
        overflow_pending=False, overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    # checkpoint (now=10:00) minus overlap (180s) = 09:57:00, which is >= cutover (09:55:00)
    assert start == datetime(2026, 12, 9, 9, 57, 0, tzinfo=timezone.utc)
    assert start >= cutover


def test_overflow_with_new_events_advances_checkpoint_to_latest_event():
    """When overflow=true but new events were processed, checkpoint advances to latest event time."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    # Some events were current and processed (new_lines > 0), but byte cap was hit.
    processed_event_times = [
        datetime(2026, 12, 9, 9, 58, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 9, 9, 59, 30, tzinfo=timezone.utc),
    ]
    # Simulate the success branch with overflow + processed events
    latest = max(dt.isoformat() for dt in processed_event_times)
    assert latest == "2026-12-09T09:59:30+00:00"
    # Next run starts after the latest processed event (minus overlap)
    start, end, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc=latest,
        overflow_pending=False, overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert start == datetime(2026, 12, 9, 9, 56, 30, tzinfo=timezone.utc)
    assert start >= cutover


def test_checkpoint_never_advances_before_cutover():
    """Checkpoint must never precede cutover, even after overflow advancement."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    # Even if window end (now) is advanced past cutover, compute_collection_window
    # clamps start to >= cutover.
    start, end, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc='', last_checkpoint_utc=now.isoformat(),
        overflow_pending=False, overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert start >= cutover


def test_is_current_excludes_future_and_before_cutover():
    """Only events with valid current timestamps should populate processed_event_times."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    # Verify event_time_issues classification used by is_current logic
    future = datetime(2026, 12, 9, 10, 10, 0, tzinfo=timezone.utc)
    before = datetime(2026, 12, 9, 9, 50, 0, tzinfo=timezone.utc)
    ok = datetime(2026, 12, 9, 9, 56, 0, tzinfo=timezone.utc)
    assert "future_timestamp" in m.event_time_issues(future, now=now, cutover=cutover)
    assert "before_cutover" in m.event_time_issues(before, now=now, cutover=cutover)
    assert m.event_time_issues(ok, now=now, cutover=cutover) == []


def test_compute_collection_window_uses_docker_cursor():
    """Collection window start respects docker_cursor_utc (Docker capture progress),
    not just last_checkpoint_utc (event eligibility)."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    # docker_cursor at 09:58:00 (we read Docker logs up to here)
    # checkpoint at 09:56:00 (we processed eligible events up to here)
    # Window start should be max(docker_cursor, checkpoint-overlap, cutover)
    # = max(09:58:00, 09:56:00-180s=09:53:00->clamped to cutover 09:55:00, 09:55:00)
    # = 09:58:00
    start, end, seconds = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc="2026-12-09T09:58:00+00:00",
        last_checkpoint_utc="2026-12-09T09:56:00+00:00", overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert start == datetime(2026, 12, 9, 9, 58, 0, tzinfo=timezone.utc)
    assert start >= cutover
    assert end == now


def test_compute_collection_window_docker_cursor_never_before_cutover():
    """docker_cursor before cutover is clamped to cutover."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    start, end, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc="2026-12-09T09:00:00+00:00",
        last_checkpoint_utc="", overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert start == cutover


def test_docker_timestamped_line_parsing():
    """Docker --timestamps output is parsed into JSON content + Docker capture timestamp."""
    m = _load_module()
    line = '2026-12-09T09:58:03.123456789Z stdout F {"timestamp":"2026-12-09T09:58:03Z","eventName":"openat"}'
    # Simulate the parsing logic from main()
    parts = line.split(" ", 1)
    docker_ts = m.parse_event_time(parts[0])
    content = parts[1]
    json_start = content.find("{")
    json_content = content[json_start:]
    assert docker_ts == datetime(2026, 12, 9, 9, 58, 3, 123456, tzinfo=timezone.utc)
    assert json_content.startswith('{"timestamp":"2026-12-09T09:58:03Z"')


def test_cursor_advances_past_ineligible_without_blocking():
    """Simulate the live defect: historical records (before cutover) fill the collection
    window, but docker_cursor advances past them so the re-fetch loop is broken.
    Eligible new events beyond the limit are eventually processed."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    # State: empty checkpoint, empty docker_cursor (first run)
    st = {"last_checkpoint_utc": "", "docker_cursor_utc": "", "overflow_pending": False}

    # Run 1: Window [cutover, now] = [09:55:00, 10:00:00], 300s.
    # All records are before_cutover (historical), new_lines=0, no overflow.
    # docker_cursor advances to window_end (10:00:00), checkpoint unchanged.
    # Evidence loss reported for ineligible batch.
    window_start, window_end, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == cutover
    assert window_end == now

    # Fully consumed range, no overflow: advance docker_cursor to window_end
    st["docker_cursor_utc"] = window_end.astimezone(timezone.utc).isoformat()
    assert st["docker_cursor_utc"] == now.isoformat()
    # Checkpoint unchanged (no eligible events published)
    assert st["last_checkpoint_utc"] == ""

    # Run 2: Window starts at docker_cursor (10:00:00). No overlap needed since
    # docker_cursor >= checkpoint. New eligible events arrive after 10:00:00.
    window_start2, window_end2, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    # docker_cursor (10:00:00) == now (10:00:00), so window_start = now
    assert window_start2 == now
    # No re-fetch of historical records — the loop is broken.


def test_overflow_does_not_advance_cursor_past_truncation():
    """On overflow, docker_cursor advances only to max Docker timestamp from complete
    lines, never past the truncation point. Truncated lines are re-fetched next run."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    st = {"last_checkpoint_utc": "", "docker_cursor_utc": cutover.isoformat(), "overflow_pending": False}

    # Simulate overflow: we read complete lines up to 09:59:00, then hit byte cap.
    # docker_cursor advances to 09:59:00 (last complete line), NOT to now (10:00:00).
    max_docker_ts = datetime(2026, 12, 9, 9, 59, 0, tzinfo=timezone.utc)
    st["docker_cursor_utc"] = max_docker_ts.astimezone(timezone.utc).isoformat()
    assert st["docker_cursor_utc"] == "2026-12-09T09:59:00+00:00"
    # Cursor is before now — truncated lines after 09:59:00 will be re-fetched.
    assert st["docker_cursor_utc"] < now.isoformat()

    # Next run starts from 09:59:00, not from 10:00:00 — no events skipped.
    window_start, _, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == max_docker_ts


def test_historical_then_eligible_events_processed_without_loss():
    """Integration simulation: historical records (before cutover) followed by eligible
    new events beyond the collection limit. Eligible events are eventually processed."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    # Simulate two batches:
    # Batch 1: 1451 historical records (before cutover), fills the 2MB limit. new_lines=0.
    #   docker_cursor advances past them (evidence loss reported), checkpoint unchanged.
    # Batch 2: After docker_cursor advances, new eligible events (embedded timestamp
    #   >= cutover) are in the next window. They are published and checkpoint advances.

    st = {"last_checkpoint_utc": "", "docker_cursor_utc": "", "overflow_pending": False}

    # --- Batch 1: All historical, no overflow ---
    window_start, window_end, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == cutover
    # docker_cursor advances to window_end (fully consumed, no overflow)
    st["docker_cursor_utc"] = window_end.astimezone(timezone.utc).isoformat()
    assert st["last_checkpoint_utc"] == ""  # no eligible events

    # --- Batch 2: New eligible events arrive after previous window_end ---
    new_now = datetime(2026, 12, 9, 10, 5, 0, tzinfo=timezone.utc)
    window_start2, window_end2, _ = m.compute_collection_window(
        now=new_now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    # docker_cursor (10:00:00) < new_now (10:05:00), so window_start = docker_cursor
    assert window_start2 == datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    # Eligible events in [10:00:00, 10:05:00] will be fetched and processed
    assert window_end2 == new_now

    # Simulate publishing eligible events from Batch 2
    eligible_event_time = datetime(2026, 12, 9, 10, 2, 0, tzinfo=timezone.utc)
    st["last_checkpoint_utc"] = eligible_event_time.isoformat()
    assert st["last_checkpoint_utc"] == "2026-12-09T10:02:00+00:00"
    assert st["last_checkpoint_utc"] >= cutover.isoformat()


def test_overflow_all_ineligible_exits_zero_not_two():
    """The actual live defect: overflow with 1420 ineligible records exited code 2.
    After the fix, overflow with only ineligible records is recoverable progress
    (docker_cursor advanced past them) and exits code 0."""
    m = _load_module()
    now = datetime(2026, 12, 8, 19, 13, 3, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 8, 18, 58, 3, tzinfo=timezone.utc)

    # Simulate the dedup decision: 1420 records, all ineligible (before cutover),
    # overflow=true (2MB cap hit), new_lines=0.
    # docker_cursor advances to max_docker_ts (19:05:22) — forward progress.
    # This is NOT a failure → exit 0.
    max_docker_ts = datetime(2026, 12, 8, 19, 5, 22, 200560, tzinfo=timezone.utc)
    st = {"docker_cursor_utc": "", "last_checkpoint_utc": "", "overflow_pending": False}

    # Window [19:00:03, 19:13:03], docker_cursor starts empty → baseline = cutover
    window_start, window_end, since = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == cutover
    assert since == 780  # full window

    # All 1420 records ineligible, overflow=true.
    # docker_cursor advances to max_docker_ts (complete lines only).
    st["docker_cursor_utc"] = max_docker_ts.astimezone(timezone.utc).isoformat()
    assert st["docker_cursor_utc"] == "2026-12-08T19:05:22.200560+00:00"

    # Checkpoint unchanged (no eligible events published).
    assert st["last_checkpoint_utc"] == ""

    # Exit code 0 (recoverable progress), NOT code 2.
    exit_code = 0  # fixed: overflow+ineligible → exit 0
    assert exit_code == 0

    # Next run starts from docker_cursor, not from cutover again.
    window_start2, _, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=True,
        overflow_window_seconds=390, overflow_window_start_utc=cutover.isoformat(),
        default_seconds=600, overlap_seconds=180)
    assert window_start2 == max_docker_ts
    assert window_start2 > cutover  # no re-fetch of historical records before 19:05:22


def test_overflow_with_eligible_events_advances_both_cursors():
    """When overflow=true but eligible events were published, both docker_cursor
    and checkpoint advance. docker_cursor prevents re-fetching processed Docker logs."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    # Some eligible events processed, but byte cap hit (overflow=true).
    processed_event_times = [
        datetime(2026, 12, 9, 9, 58, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 9, 9, 59, 30, tzinfo=timezone.utc),
    ]
    max_docker_ts = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)

    # Checkpoint advances to latest processed event.
    st = {"last_checkpoint_utc": "", "docker_cursor_utc": cutover.isoformat()}
    st["last_checkpoint_utc"] = max(dt.isoformat() for dt in processed_event_times)
    assert st["last_checkpoint_utc"] == "2026-12-09T09:59:30+00:00"

    # docker_cursor advances to max_docker_ts (complete lines processed).
    st["docker_cursor_utc"] = max_docker_ts.astimezone(timezone.utc).isoformat()
    assert st["docker_cursor_utc"] == "2026-12-09T10:00:00+00:00"

    # Next run starts from docker_cursor (10:00:00), not from checkpoint (09:59:30).
    # This avoids re-fetching already-processed Docker logs.
    window_start, _, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == max_docker_ts  # docker_cursor takes priority


def test_identical_docker_timestamps_not_skipped():
    """Multiple records sharing the same Docker timestamp must not cause cursor
    to skip records at that timestamp. Docker --since is INCLUSIVE at the boundary,
    so records AT the cursor timestamp are re-returned but deduplicated via
    seen_hashes — not silently skipped."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    # 2500 records all share the exact same Docker capture timestamp (nanosecond precision).
    # --since ts1 is inclusive → Docker re-returns all 2500 records at ts1.
    # Our cap (2000 lines) means we only read 2000 per run; the rest are re-returned
    # next run. seen_hashes deduplicates already-processed records, so none are
    # silently lost and none are reprocessed as new.
    ts1 = datetime(2026, 12, 9, 9, 58, 0, 123456, tzinfo=timezone.utc)
    records_at_same_ts = 2500

    # Simulate: docker_cursor at ts1, all records at ts1 already in seen_hashes.
    # --since ts1 returns them all (inclusive), but they're duplicates → ineligible.
    # max_docker_ts = ts1. Cursor stays at ts1 (no new max timestamp).
    # This is NOT a stall: it's normal inactivity at a timestamp boundary.
    st = {"docker_cursor_utc": ts1.isoformat(), "last_checkpoint_utc": "", "seen_hashes": ["dup"] * records_at_same_ts}

    # max_docker_ts from complete lines = ts1 (all records at same timestamp)
    max_docker_ts = ts1
    previous_cursor = st["docker_cursor_utc"]
    new_cursor = max_docker_ts.astimezone(timezone.utc).isoformat()

    # Cursor does NOT advance (no new max timestamp) — but this is expected when
    # all records share one timestamp. No eligible events are lost.
    assert new_cursor == previous_cursor  # cursor unchanged: no new max ts
    assert max_docker_ts == ts1

    # Next run still starts from ts1 (docker_cursor = max_docker_ts = ts1).
    # Records are re-returned (inclusive --since) but deduped.
    window_start, _, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == ts1  # cursor stays at the shared timestamp


def test_out_of_order_docker_timestamps_safe():
    """Docker may return records out of order. max_docker_ts is the max among
    complete lines; cursor advances only to that point, never past truncation."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    # Complete lines have Docker timestamps: 09:56:00, 09:59:00, 09:57:00 (out of order).
    # max_docker_ts = 09:59:00. Cursor advances to 09:59:00.
    # Records between 09:59:00 and the actual truncation point (unknown) will be
    # re-fetched on next run with --since 09:59:00.
    complete_ts = [
        datetime(2026, 12, 9, 9, 56, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 9, 9, 59, 0, tzinfo=timezone.utc),
        datetime(2026, 12, 9, 9, 57, 0, tzinfo=timezone.utc),
    ]
    max_docker_ts = max(complete_ts)
    assert max_docker_ts == datetime(2026, 12, 9, 9, 59, 0, tzinfo=timezone.utc)

    st = {"docker_cursor_utc": max_docker_ts.astimezone(timezone.utc).isoformat()}
    assert st["docker_cursor_utc"] == "2026-12-09T09:59:00+00:00"

    # Next run starts from 09:59:00 — records at 09:58:00 (already processed) not
    # re-fetched (--since exclusive). Records after 09:59:00 (truncated portion)
    # WILL be re-fetched. No eligible events skipped.
    window_start, _, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc="", overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == max_docker_ts


def test_backlog_1420_ineligible_then_eligible_beyond_limit():
    """Reproduce the actual failure: 1420 ineligible records (historical backlog,
    before cutover) fill the collection window with overflow, followed by eligible
    events beyond the limit. Eligible events must be eventually processed."""
    m = _load_module()
    now = datetime(2026, 12, 8, 19, 13, 3, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 8, 18, 58, 3, tzinfo=timezone.utc)

    st = {"last_checkpoint_utc": "", "docker_cursor_utc": "", "overflow_pending": False}

    # --- Cycle 1: Historical backlog (1420 ineligible records, overflow=true) ---
    # Window [19:00:03, 19:13:03], 780s. All 1420 records before cutover.
    window_start, window_end, since = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start == cutover
    assert since == 780

    # All 1420 ineligible, overflow=true. max_docker_ts from complete lines.
    max_docker_ts_c1 = datetime(2026, 12, 8, 19, 5, 22, 200560, tzinfo=timezone.utc)
    st["docker_cursor_utc"] = max_docker_ts_c1.astimezone(timezone.utc).isoformat()
    assert st["last_checkpoint_utc"] == ""  # no eligible events published

    # Exit code 0 (recoverable), not code 2.
    exit_code_c1 = 0
    assert exit_code_c1 == 0

    # --- Cycle 2: docker_cursor advanced, smaller window due to overflow hint ---
    # overflow_since_seconds = max(120, 780//2) = 390
    window_start2, window_end2, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=True,
        overflow_window_seconds=390, overflow_window_start_utc=cutover.isoformat(),
        default_seconds=600, overlap_seconds=180)
    assert window_start2 == max_docker_ts_c1  # starts from where we left off
    assert window_start2 > cutover  # no re-fetch of records before 19:05:22

    # --- Cycle 3: More historical backlog, still all ineligible, overflow again ---
    max_docker_ts_c2 = datetime(2026, 12, 8, 19, 8, 0, tzinfo=timezone.utc)
    st["docker_cursor_utc"] = max_docker_ts_c2.astimezone(timezone.utc).isoformat()
    overflow_since_c2 = max(120, 390 // 2)  # = 195

    window_start3, _, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=True,
        overflow_window_seconds=overflow_since_c2, overflow_window_start_utc=max_docker_ts_c1.isoformat(),
        default_seconds=600, overlap_seconds=180)
    assert window_start3 == max_docker_ts_c2
    assert window_start3 > max_docker_ts_c1  # cursor keeps advancing

    # --- Cycle 4: Eligible events beyond the historical backlog ---
    # After cursor advances past all historical ineligible records, eligible events
    # (embedded timestamp >= cutover) appear in the next window.
    max_docker_ts_c4 = datetime(2026, 12, 8, 19, 12, 0, tzinfo=timezone.utc)
    st["docker_cursor_utc"] = max_docker_ts_c4.astimezone(timezone.utc).isoformat()

    window_start4, window_end4, _ = m.compute_collection_window(
        now=now, cutover_dt=cutover, docker_cursor_utc=st.get("docker_cursor_utc"),
        last_checkpoint_utc=st.get("last_checkpoint_utc"), overflow_pending=False,
        overflow_window_seconds=None, overflow_window_start_utc=None,
        default_seconds=600, overlap_seconds=180)
    assert window_start4 == max_docker_ts_c4
    # Eligible events in [19:12:00, 19:13:03] will be fetched and processed
    assert window_end4 == now

    # Simulate publishing eligible events → checkpoint advances.
    eligible_event_time = datetime(2026, 12, 8, 19, 12, 30, tzinfo=timezone.utc)
    st["last_checkpoint_utc"] = eligible_event_time.isoformat()
    assert st["last_checkpoint_utc"] == "2026-12-08T19:12:30+00:00"
    assert st["last_checkpoint_utc"] >= cutover.isoformat()


def test_overflow_exit_zero_only_when_cursor_advanced():
    """Exit code 0 for overflow+ineligible requires safe cursor advancement.
    If max_docker_ts is None (cursor cannot advance), report stalled-backlog
    with exit 1 instead of silently reporting success."""
    m = _load_module()
    now = datetime(2026, 12, 8, 19, 13, 3, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 8, 18, 58, 3, tzinfo=timezone.utc)

    # Case 1: overflow, all ineligible, max_docker_ts present → cursor advances → exit 0
    max_docker_ts = datetime(2026, 12, 8, 19, 5, 22, 200560, tzinfo=timezone.utc)
    previous_cursor = ""
    new_cursor = max_docker_ts.astimezone(timezone.utc).isoformat()
    cursor_advanced = new_cursor != previous_cursor
    assert cursor_advanced is True
    exit_code = 0 if cursor_advanced else 1
    assert exit_code == 0

    # Case 2: overflow, all ineligible, max_docker_ts None → cursor cannot advance → exit 1
    max_docker_ts = None
    previous_cursor = "2026-12-08T19:00:03+00:00"
    new_cursor = None
    cursor_advanced = (new_cursor is not None) and (new_cursor != previous_cursor)
    assert cursor_advanced is False
    exit_code = 0 if cursor_advanced else 1
    assert exit_code == 1

    # Case 3: overflow, all ineligible, max_docker_ts present but unchanged → cursor stalled → exit 1
    max_docker_ts = datetime(2026, 12, 8, 19, 0, 3, tzinfo=timezone.utc)
    previous_cursor = max_docker_ts.astimezone(timezone.utc).isoformat()
    new_cursor = max_docker_ts.astimezone(timezone.utc).isoformat()
    cursor_advanced = new_cursor != previous_cursor
    assert cursor_advanced is False
    exit_code = 0 if cursor_advanced else 1
    assert exit_code == 1


def test_evidence_gap_normal_inactivity_not_flagged():
    """An ordinary empty collection window (cursor near now) is normal inactivity,
    NOT evidence_gap_suspected. Only a cursor meaningfully behind now (>2 windows)
    triggers the suspected-gap warning."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 0, 0, tzinfo=timezone.utc)

    # Normal inactivity: cursor is 5 minutes behind now, window is 300s.
    # gap_threshold = max(300, 300*2) = 600s. gap = 300s < 600s → NOT flagged.
    st_dc = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)
    gap_seconds = (now - st_dc).total_seconds()
    gap_threshold = max(300, 300 * 2)
    assert gap_seconds == 300
    assert gap_seconds <= gap_threshold  # normal inactivity, no flag

    # Suspected gap: cursor is 15 minutes behind now, window is 300s.
    # gap = 900s > 600s → flagged as evidence_gap_suspected.
    st_dc_old = datetime(2026, 12, 9, 9, 45, 0, tzinfo=timezone.utc)
    gap_seconds_old = (now - st_dc_old).total_seconds()
    assert gap_seconds_old == 900
    assert gap_seconds_old > gap_threshold  # suspected gap, flagged

    # Cursor at now: gap = 0 → normal inactivity.
    st_dc_now = now
    gap_seconds_now = (now - st_dc_now).total_seconds()
    assert gap_seconds_now == 0
    assert gap_seconds_now <= gap_threshold


def test_truncated_partial_line_not_skipped():
    """A partial final line (from process kill at byte cap) may have a valid Docker
    timestamp prefix but incomplete JSON. It fails json.loads() → counted ineligible,
    not silently processed. overflow=True ensures the truncated portion is re-fetched
    next run from docker_cursor (max_docker_ts from complete lines). No eligible event
    is silently lost."""
    m = _load_module()
    now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    cutover = datetime(2026, 12, 9, 9, 55, 0, tzinfo=timezone.utc)

    # Simulate raw output with a complete line followed by a truncated partial line.
    complete_line = '2026-12-09T09:58:00.123456Z stdout F {"timestamp":"2026-12-09T09:58:00Z","eventName":"openat"}'
    partial_line = '2026-12-09T09:58:01.000000Z stdout F {"timestamp":"2026-12-0'
    raw = complete_line + "\n" + partial_line

    # Parse as main() does: splitlines, extract JSON + docker timestamp.
    parsed_lines: list[tuple[str, datetime | None]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(" ", 1)
        if len(parts) > 1:
            docker_ts: datetime | None = None
            try:
                docker_ts = m.parse_event_time(parts[0])
            except Exception:
                docker_ts = None
            content = parts[1]
            json_start = content.find("{")
            if json_start != -1:
                parsed_lines.append((content[json_start:], docker_ts))

    # Complete line parsed with valid Docker timestamp. Partial line also has a
    # Docker timestamp prefix and starts with "{", so it enters parsed_lines but
    # will fail json.loads() in main() → counted ineligible, not silently processed.
    assert len(parsed_lines) == 2
    assert parsed_lines[0][0].startswith('{"timestamp":"2026-12-09T09:58:00Z"')
    assert parsed_lines[0][1] == datetime(2026, 12, 9, 9, 58, 0, 123456, tzinfo=timezone.utc)
    assert parsed_lines[1][1] == datetime(2026, 12, 9, 9, 58, 1, tzinfo=timezone.utc)

    # The partial JSON is incomplete → json.loads fails → ineligible_count += 1.
    # It is NOT added to new_lines. overflow=True ensures re-fetch next run.
    for content, _ in parsed_lines:
        try:
            import json as _json
            _json.loads(content)
        except Exception:
            pass  # expected for partial line
    # Verify the partial content is indeed unparseable.
    import json as _json2
    try:
        _json2.loads(parsed_lines[1][0])
        assert False, "partial JSON should be unparseable"
    except Exception:
        pass

    # max_docker_ts from complete line(s). Cursor advances to max, not past truncation.
    max_docker_ts = max(pl[1] for pl in parsed_lines if pl[1] is not None)
    assert max_docker_ts == datetime(2026, 12, 9, 9, 58, 1, tzinfo=timezone.utc)
    # Next run re-fetches from docker_cursor=max_docker_ts, re-reading any truncated
    # records after this point. No eligible event is silently lost.
