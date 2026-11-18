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


if __name__ == "__main__":
    unittest.main()

