"""Tests for collector hardening: watermark, heartbeat, reconnect.

Proves the collector never replays already-consumed events into the
response engine after a restart, stamps provenance honestly, publishes
heartbeat evidence of a live feed, surfaces parse errors, and
reconnects a failing/ending source with bounded backoff.
"""

import io
import json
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


class WatermarkTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.alert_log = root / "alerts.jsonl"
        self.incident_log = root / "incidents.jsonl"
        self.watermark = root / "watermark.txt"

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, lines):
        return collector.collect(io.StringIO("\n".join(lines)),
                                 self.alert_log, self.incident_log,
                                 dry_run=True,
                                 watermark_path=self.watermark)

    def test_restart_never_replays_events_into_response(self):
        t0 = datetime.now(timezone.utc)
        lines = [_event("Sandbox Shell Spawned", "sh spawned",
                        event_time=t0.isoformat())]
        first = self._run(lines)
        self.assertEqual(first["alerts"], 1)
        self.assertEqual(first["responses"], 1)
        # Restart: the source replays its whole history (no --since).
        # Equal-timestamp duplicates are caught by the detector
        # fingerprint; strictly older events are skipped as replays.
        # Either way: no new alert, no new incident.
        second = self._run(lines)
        self.assertEqual(second["alerts"], 0)
        self.assertEqual(second["duplicate_alerts"], 1)
        incidents = audit.read_chain(self.incident_log)
        # The response engine's duplicate gate records the replay as
        # skipped_duplicate; the containment is NEVER re-executed.
        self.assertEqual(incidents[-1]["result"], "skipped_duplicate")

    def test_older_events_replayed_newer_events_processed(self):
        t0 = datetime.now(timezone.utc)
        self._run([_event("Sandbox Shell Spawned", "first",
                          event_time=t0.isoformat())])
        t_old = (t0 - timedelta(minutes=1)).isoformat()
        t1 = datetime.now(timezone.utc)
        stats = self._run([
            _event("Sandbox Shell Spawned", "older-than-watermark",
                   event_time=t_old),
            _event("Sandbox Shell Spawned", "second",
                   event_time=t1.isoformat()),
        ])
        self.assertEqual(stats["replayed_events"], 1)
        self.assertEqual(stats["alerts"], 1)
        self.assertEqual(stats["responses"], 1)

    def test_equal_timestamps_do_not_drop_unique_events(self):
        t0 = datetime.now(timezone.utc).isoformat()
        stats = self._run([
            _event("Sandbox Shell Spawned", "first", event_time=t0),
            _event("Sandbox Sensitive File Access", "second",
                   event_time=t0),
        ])
        self.assertEqual(stats["replayed_events"], 0)
        self.assertEqual(stats["alerts"], 2)
        self.assertEqual(stats["responses"], 2)

    def test_failed_processing_does_not_advance_watermark(self):
        import response as resp_mod
        t0 = datetime.now(timezone.utc).isoformat()
        calls = {"n": 0}
        real = resp_mod.execute_response

        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise ConnectionError("kubectl unreachable")
            return real(*a, **k)

        import unittest.mock as mock
        lines = [_event("Sandbox Shell Spawned", "sh spawned",
                        event_time=t0)]
        with mock.patch.object(collector.response, "execute_response",
                               flaky):
            with self.assertRaises(ConnectionError):
                self._run(lines)
            # Retry: watermark was NOT advanced past the failed event.
            stats = self._run(lines)
        self.assertEqual(stats["replayed_events"], 0)
        self.assertEqual(stats["responses"], 1)

    def test_watermark_file_roundtrip(self):
        self.assertIsNone(collector.load_watermark(self.watermark))
        collector.save_watermark(self.watermark, "2026-11-17T10:00:00+00:00")
        self.assertEqual(collector.load_watermark(self.watermark),
                         "2026-11-17T10:00:00+00:00")


class HeartbeatTest(unittest.TestCase):
    def test_collector_writes_heartbeat_and_stamps_falco_origin(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hb = root / "heartbeat.json"
            stats = collector.collect(
                io.StringIO(_event("Sandbox Shell Spawned", "sh spawned")),
                root / "alerts.jsonl", root / "incidents.jsonl",
                dry_run=True, heartbeat_path=hb)
            self.assertEqual(stats["responses"], 1)
            data = json.loads(hb.read_text())
            self.assertEqual(data["source"], "falco_stream")
            self.assertTrue(data["dry_run"])
            self.assertIsNotNone(data["last_event_time"])
            alerts = [json.loads(x) for x in
                      (root / "alerts.jsonl").read_text().splitlines()]
            self.assertEqual(alerts[0].get("origin"), "falco")
            incidents = audit.read_chain(root / "incidents.jsonl")
            self.assertEqual(incidents[0].get("origin"), "falco")


class ErrorSurfaceTest(unittest.TestCase):
    def test_malformed_lines_are_counted_and_reported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            errors = []
            stats = collector.collect(
                io.StringIO("not json\n{bad\n" +
                            _event("Sandbox Shell Spawned", "sh")),
                root / "alerts.jsonl", root / "incidents.jsonl",
                dry_run=True, on_error=lambda msg, line: errors.append(msg))
            self.assertEqual(stats["parse_errors"], 2)
            self.assertEqual(stats["alerts"], 1)
            self.assertEqual(len(errors), 2)


class FollowTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.kwargs = dict(alert_log=root / "alerts.jsonl",
                           incident_log=root / "incidents.jsonl",
                           dry_run=True)

    def tearDown(self):
        self._tmp.cleanup()

    def test_reconnects_after_stream_ends_and_combines_stats(self):
        streams = [[_event("Sandbox Shell Spawned", "one")],
                   [_event("Sandbox Shell Spawned", "two")]]
        sleeps = []

        def factory():
            return iter(streams.pop(0))

        stats = collector.follow(factory, max_reconnects=1,
                                 sleep=sleeps.append, **self.kwargs)
        self.assertEqual(stats["reconnects"], 1)
        self.assertEqual(stats["alerts"], 2)
        self.assertEqual(stats["responses"], 2)
        self.assertEqual(len(sleeps), 1)

    def test_backoff_grows_and_caps(self):
        sleeps = []

        def factory():
            return iter([])

        collector.follow(factory, max_reconnects=5, backoff_initial=1,
                         backoff_max=4, sleep=sleeps.append, **self.kwargs)
        self.assertEqual(sleeps, [1, 2, 4, 4, 4])

    def test_stream_error_triggers_reconnect(self):
        class Failing:
            def __iter__(self):
                raise ConnectionError("kubectl died")

        calls = []

        def factory():
            calls.append(1)
            return Failing()

        stats = collector.follow(factory, max_reconnects=2,
                                 sleep=lambda s: None, **self.kwargs)
        self.assertEqual(stats["reconnects"], 2)
        self.assertEqual(len(calls), 3)

    def test_reconnect_writes_honest_heartbeat(self):
        hb = Path(self._tmp.name) / "heartbeat.json"
        self.kwargs["heartbeat_path"] = hb
        self.kwargs["collection_configured"] = True

        def factory():
            return iter([])

        seen = []

        def on_reconnect(msg):
            seen.append(json.loads(hb.read_text()))

        collector.follow(factory, max_reconnects=1, sleep=lambda s: None,
                         on_reconnect=on_reconnect, **self.kwargs)
        # Mid-reconnect the heartbeat says disconnected-but-running...
        self.assertTrue(seen)
        self.assertEqual(seen[0]["source_state"], "reconnecting")
        self.assertTrue(seen[0]["collection_configured"])
        # ...and after giving up it honestly says ended.
        self.assertEqual(json.loads(hb.read_text())["source_state"],
                         "ended")

    def test_should_stop_ends_follow_without_reconnect(self):
        stats = collector.follow(lambda: iter([_event(
            "Sandbox Shell Spawned", "x")]), should_stop=lambda: True,
            sleep=lambda s: None, **self.kwargs)
        self.assertEqual(stats["reconnects"], 0)



class MalformedEventTest(unittest.TestCase):
    """Valid JSON with wrong field types must never stop the collector."""

    SHAPES = [
        {"rule": ["list"]},
        {"rule": {"a": 1}},
        {"output_fields": 1},
        {"output_fields": ["x"]},
        {"output_fields": "str"},
        {"output_fields": {"k8s.ns.name": 1, "k8s.pod.name": ["p"]}},
        {"output_fields": {"container.name": {"a": 1}}},
        {"container": "str"},
        {"tags": "not-a-list"},
        {"output": {"a": 1}},
        {"time": 12345},
        {"time": ["x"]},
    ]

    def test_malformed_events_do_not_raise_and_good_event_still_alerts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = _event("Sandbox Shell Spawned", "shell")
            lines = []
            for shape in self.SHAPES:
                base = json.loads(good)
                base.update(shape)
                lines.append(json.dumps(base))
            lines.append(good)
            stats = collector.collect(
                lines, alert_log=root / "a.jsonl",
                incident_log=root / "i.jsonl", dry_run=True, respond=True)
            self.assertEqual(stats["events"], len(lines))
            # The well-formed event after the malformed ones is still handled.
            self.assertGreaterEqual(stats["alerts"], 1)

    def test_non_string_identity_fields_are_dropped_not_crashed(self):
        from monitoring import detector
        event = json.loads(_event("Sandbox Shell Spawned", "shell"))
        event["output_fields"]["k8s.ns.name"] = 7
        event["output_fields"]["k8s.pod.name"] = ["p"]
        alert = detector.classify_event(event)
        self.assertIsNone(alert["namespace"])
        self.assertIsNone(alert["pod"])
        self.assertIsNone(alert["workload"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
