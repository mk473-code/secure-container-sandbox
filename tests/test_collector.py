"""Tests for the continuous collector (Falco stream -> detector -> response).

Feeds a realistic event stream through collect() and asserts the whole
pipeline behaves as one running service: alerts logged, fresh alerts
answered (dry-run), stale/duplicate/unknown events handled honestly.
"""

import io
import json
import shlex
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from contextlib import redirect_stderr

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitoring"))

from monitoring import collector  # noqa: E402
import audit  # noqa: E402


def _event(rule, output, *, namespace="secure-container-sandbox",
           event_time=None):
    return json.dumps({
        "rule": rule, "priority": "CRITICAL", "output": output,
        "time": event_time or datetime.now(timezone.utc).isoformat(),
        "output_fields": {"k8s.ns.name": namespace,
                          "k8s.pod.name": "pod-1",
                          "container.name": "sandbox-app"},
    })


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.alert_log = root / "alerts.jsonl"
        self.incident_log = root / "incidents.jsonl"

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, lines, **kwargs):
        return collector.collect(io.StringIO("\n".join(lines)),
                                 self.alert_log, self.incident_log,
                                 dry_run=True, **kwargs)

    def test_fresh_critical_alert_gets_a_dry_run_response(self):
        stats = self._run([_event("Sandbox Shell Spawned", "sh spawned")])
        self.assertEqual(stats["alerts"], 1)
        self.assertEqual(stats["responses"], 1)
        incidents = audit.read_chain(self.incident_log)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["result"], "dry_run_planned")
        self.assertTrue(audit.verify_chain(self.incident_log)["ok"])

    def test_stale_event_is_logged_but_never_answered(self):
        old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        stats = self._run([_event("Sandbox Shell Spawned", "sh spawned",
                                  event_time=old)])
        self.assertEqual(stats["stale_alerts"], 1)
        self.assertEqual(stats["responses"], 0)
        self.assertFalse(self.incident_log.exists())

    def test_unknown_and_malformed_lines_are_ignored(self):
        stats = self._run(["not json at all",
                           json.dumps({"rule": "Unrelated Rule",
                                       "output": "x"})])
        self.assertEqual(stats["ignored_events"], 2)
        self.assertEqual(stats["alerts"], 0)
        self.assertEqual(stats["responses"], 0)

    def test_no_respond_mode_only_detects(self):
        stats = self._run([_event("Sandbox Shell Spawned", "sh spawned")],
                          respond=False)
        self.assertEqual(stats["alerts"], 1)
        self.assertEqual(stats["responses"], 0)
        self.assertFalse(self.incident_log.exists())
        self.assertTrue(self.alert_log.exists())

    def test_on_incident_callback_fires_per_response(self):
        seen = []
        self._run([_event("Sandbox Shell Spawned", "sh spawned")],
                  on_incident=seen.append)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["event_rule"], "Sandbox Shell Spawned")


class SourceErrorSurfacingTest(unittest.TestCase):
    """A source that exits nonzero must surface its stderr, not look like
    a silent stream end (the reconnect-loop footgun)."""

    def test_dead_source_surfaces_stderr(self):
        cmd = shlex.join([sys.executable, "-c",
                          "import sys; sys.stderr.write('boom' + chr(10));"
                          " sys.exit(3)"])
        stream, _proc = collector._popen_stream(cmd)
        with self.assertRaises(RuntimeError) as cm:
            list(stream)
        self.assertIn("boom", str(cm.exception))
        self.assertIn("code 3", str(cm.exception))

    def test_clean_source_streams_lines_without_error(self):
        cmd = shlex.join([sys.executable, "-c", "print(1); print(2)"])
        stream, _proc = collector._popen_stream(cmd)
        self.assertEqual([line.strip() for line in stream], ["1", "2"])

    def test_follow_reports_source_stderr_via_on_reconnect(self):
        cmd = shlex.join([sys.executable, "-c",
                          "import sys; sys.stderr.write('boom' + chr(10));"
                          " sys.exit(3)"])
        messages = []
        collector.follow(lambda: collector._popen_stream(cmd)[0],
                         max_reconnects=1, sleep=lambda _s: None,
                         on_reconnect=messages.append)
        self.assertTrue(any("boom" in m for m in messages))

    def test_stop_during_killed_source_is_quiet(self):
        cmd = shlex.join([sys.executable, "-c",
                          "import sys; sys.stderr.write('boom' + chr(10));"
                          " sys.exit(3)"])
        stream, _proc = collector._popen_stream(cmd, lambda: True)
        self.assertEqual(list(stream), [])




class NoisySourceTest(unittest.TestCase):
    def test_stop_ends_idle_source_without_waiting_for_a_new_event(self):
        import threading
        stopped = threading.Event()
        cmd = shlex.join([sys.executable, "-c", "import time; time.sleep(30)"])
        stream, proc = collector._popen_stream(cmd, stopped.is_set)
        timer = threading.Timer(0.1, stopped.set)
        timer.start()
        try:
            self.assertEqual(list(stream), [])
            self.assertIsNotNone(proc.poll())
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()

    def test_large_stderr_does_not_block_stdout_and_error_tail_is_bounded(self):
        cmd = shlex.join([sys.executable, "-c",
                          "import sys; sys.stderr.write('x'*200000 + 'END'); "
                          "sys.stderr.flush(); print('event'); sys.exit(3)"])
        stream, proc = collector._popen_stream(cmd)
        # A watchdog makes a deadlock a test failure instead of a stuck CI job.
        import threading
        watchdog = threading.Timer(10, proc.kill)
        watchdog.start()
        try:
            with redirect_stderr(io.StringIO()) as diagnostics:
                self.assertEqual(next(stream).strip(), "event")
                with self.assertRaises(RuntimeError) as cm:
                    next(stream)
            self.assertIn("END", str(cm.exception))
            self.assertLess(len(str(cm.exception)), 17000)
            self.assertIn("[source]", diagnostics.getvalue())
        finally:
            watchdog.cancel()

class SourceConfigurationTest(unittest.TestCase):
    def test_follow_main_writes_only_explicit_log_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            alerts, incidents = root / "alerts.jsonl", root / "incidents.jsonl"
            event = _event("Sandbox Shell Spawned", "sh spawned")
            cmd = shlex.join([sys.executable, "-c", "print(" + repr(event) + ")"])
            with mock.patch.object(collector.signal, "signal"), \
                    mock.patch.object(collector.time, "sleep"), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(collector.main([
                    "--follow", "--dry-run", "--max-reconnects", "1",
                    "--source-cmd", cmd, "--alert-log", str(alerts),
                    "--incident-log", str(incidents)]), 0)
            self.assertTrue(alerts.exists())
            self.assertEqual(audit.read_chain(incidents)[0]["result"],
                             "dry_run_planned")
            self.assertTrue((root / "collector-watermark.txt").exists())
            self.assertTrue((root / "collector-heartbeat.json").exists())

    def test_exit_78_stops_without_retry_and_marks_failed(self):
        cmd = shlex.join([sys.executable, "-c",
                          "import sys; sys.stderr.write('bad setup'); sys.exit(78)"])
        calls = []
        with tempfile.TemporaryDirectory() as td:
            heartbeat = Path(td) / "health.json"
            def factory():
                calls.append(True)
                return collector._popen_stream(cmd)[0]
            with self.assertRaises(collector.SourceConfigurationError):
                collector.follow(factory, sleep=lambda _: self.fail("must not sleep"),
                                 heartbeat_path=heartbeat)
            self.assertEqual(len(calls), 1)
            health = json.loads(heartbeat.read_text())
            self.assertEqual(health["source_state"], "failed")
            self.assertIn("bad setup", health["source_error"])

    def test_main_returns_78_and_honors_isolated_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            alerts, incidents = root / "alerts", root / "incidents"
            argv = ["--follow", "--dry-run", "--alert-log", str(alerts),
                    "--incident-log", str(incidents)]
            with mock.patch.object(collector, "follow",
                                   side_effect=collector.SourceConfigurationError("bad setup")) as follow, \
                    mock.patch.object(collector.signal, "signal"), \
                    redirect_stderr(io.StringIO()) as err:
                self.assertEqual(collector.main(argv), 78)
            self.assertEqual(follow.call_args.kwargs["alert_log"], alerts)
            self.assertEqual(follow.call_args.kwargs["incident_log"], incidents)
            self.assertIn("not retrying", err.getvalue())

if __name__ == "__main__":
    unittest.main()
