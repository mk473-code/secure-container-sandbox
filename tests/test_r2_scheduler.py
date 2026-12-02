"""Host-side scheduler lifecycle, heartbeat and duplicate-worker tests."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from r2_archive import scheduler
from r2_archive.config import load_config
from r2_archive.locking import FileLock


class SchedulerTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self.config = load_config(env={
            "SCS_R2_ENABLED": "0",
            "SCS_R2_STATE_DIR": str(self.state_dir),
        }, config_file=self.state_dir / "missing.env")

    def tearDown(self):
        self._tmp.cleanup()

    def test_status_is_stopped_when_no_scheduler_runs(self):
        status = scheduler.status(self.config)
        self.assertFalse(status["running"])
        self.assertIsNone(status["pid"])
        self.assertEqual(status["next_run_at"], "")

    def test_once_runs_a_single_cycle_and_exits_zero(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = scheduler.run(once=True, config=self.config)
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["state"], "disabled")
        self.assertEqual(payload["mode"], "full")
        self.assertIn("config", payload)

    def test_duplicate_scheduler_is_refused(self):
        lock = FileLock(self.state_dir / scheduler.LOCK_FILE)
        self.assertTrue(lock.acquire())
        try:
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = scheduler.run(config=self.config)
            self.assertEqual(code, 3)
            payload = json.loads(buffer.getvalue())
            self.assertEqual(payload["state"], "already_running")
        finally:
            lock.release()

    def test_scheduler_heartbeat_and_graceful_shutdown(self):
        stop = threading.Event()
        errors = []

        def worker():
            try:
                scheduler.run(interval=5, config=self.config,
                              stop_event=stop)
            except Exception as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        deadline = time.time() + 15
        observed_running = False
        while time.time() < deadline:
            if scheduler.status(self.config)["running"]:
                observed_running = True
                break
            time.sleep(0.1)
        self.assertTrue(observed_running, "scheduler never reported running")
        stop.set()
        thread.join(timeout=15)
        self.assertFalse(thread.is_alive(), "scheduler did not shut down")
        self.assertEqual(errors, [])
        final = scheduler.status(self.config)
        self.assertFalse(final["running"])
        state = json.loads(
            (self.state_dir / scheduler.STATE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(state["state"], "stopped")
        self.assertFalse((self.state_dir / scheduler.PID_FILE).exists())

    def test_external_stop_file_requests_graceful_shutdown(self):
        errors = []

        def worker():
            try:
                scheduler.run(interval=5, config=self.config)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        deadline = time.time() + 15
        while time.time() < deadline:
            if scheduler.status(self.config)["running"]:
                break
            time.sleep(0.1)
        (self.state_dir / scheduler.STOP_FILE).write_text("stop",
                                                          encoding="utf-8")
        thread.join(timeout=15)
        self.assertFalse(thread.is_alive(), "scheduler did not stop")
        self.assertEqual(errors, [])
        self.assertFalse(scheduler.status(self.config)["running"])
        self.assertFalse((self.state_dir / scheduler.STOP_FILE).exists())
        self.assertFalse((self.state_dir / scheduler.PID_FILE).exists())

    def test_windows_process_identity_uses_native_pid_and_command_line(self):
        # `ps -p` in Git Bash is not authoritative on Windows. Verify the
        # scheduler's helper uses Win32_Process.CommandLine + CreationDate
        # and checks PID reuse without shelling out to kill/stop.
        with mock.patch("r2_archive.locking.os.name", "nt"), \
             mock.patch("r2_archive.locking.pid_alive", return_value=True), \
             mock.patch("r2_archive.locking.process_command_line",
                        return_value="python.exe -m r2_archive.scheduler"), \
             mock.patch("r2_archive.locking.process_start_token",
                        return_value="CREATED-123"):
            self.assertTrue(scheduler.process_identity_matches(
                1234, scheduler.SCHEDULER_MARKER, "CREATED-123"))
            self.assertFalse(scheduler.process_identity_matches(
                1234, scheduler.SCHEDULER_MARKER, "CREATED-OLD-REUSED-PID"))

    def test_pid_reuse_cannot_impersonate_scheduler(self):
        with mock.patch("r2_archive.locking.pid_alive", return_value=True), \
             mock.patch("r2_archive.locking.process_command_line",
                        return_value="unrelated.exe"), \
             mock.patch("r2_archive.locking.process_start_token",
                        return_value="CREATED-999"):
            self.assertFalse(scheduler.process_identity_matches(
                1234, scheduler.SCHEDULER_MARKER, "CREATED-123"))

    def test_status_running_requires_lock_live_pid_and_identity(self):
        import os
        heartbeat = {
            "pid": os.getpid(),
            "state": "running",
            "started_at": scheduler._utc_now(),
            "updated_at": scheduler._utc_now(),
            "last_cycle_at": scheduler._utc_now(),
            "last_state": "healthy",
            "next_run_at": scheduler._iso_in(60),
            "interval_seconds": 60,
            "process_start_token": "TOKEN",
        }
        scheduler._atomic_write(self.state_dir / scheduler.STATE_FILE,
                                heartbeat)
        with mock.patch.object(scheduler, "is_locked", return_value=True), \
             mock.patch("r2_archive.locking.pid_alive", return_value=True), \
             mock.patch.object(scheduler, "process_identity_matches",
                               return_value=True):
            status = scheduler.status(self.config)
        self.assertTrue(status["running"])
        self.assertEqual(status["state"], "running")
        self.assertTrue(status["lock_held"])
        self.assertTrue(status["pid_alive"])
        self.assertTrue(status["process_identity_verified"])
        self.assertFalse(status["stale"])
        self.assertTrue(status["next_run_at"])
        # scheduler liveness and last-sync state are independent fields.
        self.assertEqual(status["last_state"], "healthy")

    def test_status_not_running_when_lock_is_not_held(self):
        import os
        scheduler._atomic_write(self.state_dir / scheduler.STATE_FILE, {
            "pid": os.getpid(), "state": "running",
            "updated_at": scheduler._utc_now(),
            "next_run_at": scheduler._iso_in(60),
            "interval_seconds": 60,
        })
        with mock.patch.object(scheduler, "is_locked", return_value=False):
            status = scheduler.status(self.config)
        self.assertFalse(status["running"])
        self.assertEqual(status["next_run_at"], "")
        self.assertNotEqual(status["state"], "running")

    def test_lifecycle_logging_is_timestamped_and_credential_free(self):
        stop = threading.Event()
        errors = []

        def worker():
            try:
                scheduler.run(interval=5, config=self.config,
                              stop_event=stop)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        log_path = self.state_dir / scheduler.LIFECYCLE_LOG
        deadline = time.time() + 15
        while time.time() < deadline:
            if log_path.is_file() and "sync_cycle_start" in log_path.read_text(
                    encoding="utf-8"):
                break
            time.sleep(0.1)
        stop.set()
        thread.join(timeout=15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        events = [json.loads(line) for line in
                  log_path.read_text(encoding="utf-8").splitlines()]
        names = {event["event"] for event in events}
        self.assertIn("scheduler_started", names)
        self.assertIn("sync_cycle_start", names)
        self.assertIn("sync_cycle_finished", names)
        self.assertIn("scheduler_stopped", names)
        for event in events:
            self.assertIn("timestamp", event)
            text = json.dumps(event).lower()
            for banned in ("r2_secret_access_key", "r2_access_key_id",
                           "secret_access_key", "authorization"):
                self.assertNotIn(banned, text)

    def test_scheduler_state_file_is_json(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            scheduler.run(once=True, config=self.config)
        # --once does not create a long-running heartbeat, but status must
        # still be valid JSON and never claim running.
        status = scheduler.status(self.config)
        self.assertIn("running", status)
        json.dumps(status)


    def test_windows_task_mode_uses_task_state_and_fresh_heartbeat(self):
        scheduler._atomic_write(self.state_dir / scheduler.STATE_FILE, {
            "pid": 4242, "state": "running", "scheduler_mode": "task",
            "interval_seconds": 60, "updated_at": scheduler._utc_now(),
            "next_run_at": scheduler._iso_in(60), "tick_count": 11,
            "last_state": "healthy", "last_uploaded": 0,
        })
        with mock.patch.object(scheduler, "task_query", return_value={
            "exists": True, "supported": True, "state": "Ready",
            "next_run_at": "27-11-2026 19:00:00", "last_result": "0",
        }), mock.patch.object(scheduler, "_external_stop_requested",
                              return_value=False):
            status = scheduler.status(self.config)
        self.assertTrue(status["running"])
        self.assertEqual(status["scheduler_mode"], "windows_task")
        self.assertEqual(status["state"], "running")
        self.assertFalse(status["stale"])
        self.assertEqual(status["tick_count"], 11)

    def test_windows_task_mode_missing_task_reports_stopped(self):
        scheduler._atomic_write(self.state_dir / scheduler.STATE_FILE, {
            "state": "running", "scheduler_mode": "task",
            "interval_seconds": 60, "updated_at": scheduler._utc_now(),
        })
        with mock.patch.object(scheduler, "task_query", return_value={
            "exists": False, "supported": True, "state": "absent",
        }), mock.patch.object(scheduler, "_external_stop_requested",
                              return_value=False):
            status = scheduler.status(self.config)
        self.assertFalse(status["running"])
        self.assertEqual(status["state"], "stopped")

    def test_task_tick_runs_one_cycle_and_persists_heartbeat(self):
        result = {"ok": True, "state": "healthy", "uploaded": 1,
                  "skipped": 2, "failed": 0, "errors": [],
                  "duration_ms": 12.5}
        with mock.patch.object(scheduler, "run_sync", return_value=result):
            code = scheduler.run_task_tick(config=self.config)
        self.assertEqual(code, 0)
        state = json.loads((self.state_dir / scheduler.STATE_FILE).read_text(
            encoding="utf-8"))
        self.assertEqual(state["scheduler_mode"], "task")
        self.assertEqual(state["tick_count"], 1)
        self.assertEqual(state["last_state"], "healthy")
        self.assertEqual(state["last_uploaded"], 1)
        self.assertFalse((self.state_dir / scheduler.PID_FILE).exists())


if __name__ == "__main__":
    unittest.main()
