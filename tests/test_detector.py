"""Tests for the Module 4 runtime alert detector (monitoring/detector.py).

Uses synthetic Falco JSON events so the detection logic can be verified
without a live cluster. Timestamps are generated fresh at import time so
the freshness logic is exercised honestly; one fixture keeps Falco's real
nanosecond timestamp format. A live end-to-end check is provided by
scripts/demo-runtime-detection.sh.
"""

import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring.detector import (  # noqa: E402
    classify_event,
    exit_code_for,
    max_severity,
    parse_falco_event,
    run,
)


def _ts(delta_seconds=0, nanoseconds=True):
    """A timestamp near now, in Falco's real nanosecond format by default."""
    moment = datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
    base = moment.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.000000000Z" if nanoseconds else f"{base}Z"


def _event(rule, priority, output, container="secure-container-sandbox",
           time=None, **extra):
    payload = {
        "time": time if time is not None else _ts(-30),
        "rule": rule,
        "priority": priority,
        "output": output,
        "container": {"name": container,
                      "image": "secure-container-sandbox:v1"},
        "tags": ["sandbox", "runtime"],
    }
    payload.update(extra)
    return json.dumps(payload)


BANNER = "Fri Aug 28 08:33:10 2026: Falco version 0.42.1 (x86_64)"

SHELL_EVENT = _event("Sandbox Shell Spawned", "CRITICAL",
                     "Shell spawned inside sandbox container (user=appuser proc=sh)",
                     output_fields={"k8s.ns.name": "secure-container-sandbox",
                                    "k8s.pod.name": "sandbox-pod-1"})

SENSITIVE_EVENT = _event("Sandbox Sensitive File Access", "CRITICAL",
                         "Sensitive file opened (file=/etc/shadow)")

PKG_EVENT = _event("Sandbox Package Manager Execution", "WARNING",
                   "Package manager executed (proc=apk)")

TOOLING_EVENT = _event("Sandbox Unexpected Binary Execution", "WARNING",
                       "Unexpected tooling executed (proc=curl)")

# A real Falco event that is NOT one of our sandbox rules (noise).
OTHER_EVENT = _event("Container Drift Detected (chmod)", "WARNING",
                     "Drift detected in some other container",
                     container="coredns")

# Genuinely old events.
STALE_EVENT = _event("Sandbox Shell Spawned", "CRITICAL",
                     "Shell spawned inside sandbox container (user=appuser proc=sh)",
                     time="2020-01-01T00:00:00.000000000Z")


class TestParseFalcoEvent(unittest.TestCase):
    def test_parses_valid_event(self):
        event = parse_falco_event(SHELL_EVENT)
        self.assertIsNotNone(event)
        self.assertEqual(event["rule"], "Sandbox Shell Spawned")

    def test_ignores_empty_lines(self):
        self.assertIsNone(parse_falco_event(""))
        self.assertIsNone(parse_falco_event("   \n"))

    def test_ignores_non_json_banners(self):
        self.assertIsNone(parse_falco_event(BANNER))

    def test_ignores_invalid_json(self):
        self.assertIsNone(parse_falco_event("{not json"))


class TestClassifyEvent(unittest.TestCase):
    def test_shell_event_is_critical(self):
        alert = classify_event(json.loads(SHELL_EVENT))
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertEqual(alert["rule"], "Sandbox Shell Spawned")
        self.assertEqual(alert["container"], "secure-container-sandbox")

    def test_sensitive_file_event_is_critical(self):
        alert = classify_event(json.loads(SENSITIVE_EVENT))
        self.assertEqual(alert["severity"], "CRITICAL")

    def test_package_manager_event_is_warning(self):
        alert = classify_event(json.loads(PKG_EVENT))
        self.assertEqual(alert["severity"], "WARNING")

    def test_tooling_event_is_warning(self):
        alert = classify_event(json.loads(TOOLING_EVENT))
        self.assertEqual(alert["severity"], "WARNING")

    def test_non_sandbox_event_is_ignored(self):
        self.assertIsNone(classify_event(json.loads(OTHER_EVENT)))

    def test_unknown_rule_is_ignored(self):
        self.assertIsNone(classify_event({"rule": "Totally Unknown"}))

    def test_workload_correlation_fields(self):
        alert = classify_event(json.loads(SHELL_EVENT))
        self.assertEqual(alert["namespace"], "secure-container-sandbox")
        self.assertEqual(alert["pod"], "sandbox-pod-1")
        self.assertEqual(alert["workload"], "secure-container-sandbox/sandbox-pod-1")

    def test_project_severity_classification_is_used(self):
        # Even if Falco labelled the event differently, the project's own
        # classification for the rule governs.
        event = json.loads(PKG_EVENT)
        event["priority"] = "NOTICE"
        alert = classify_event(event)
        self.assertEqual(alert["severity"], "WARNING")
        self.assertEqual(alert["falco_priority"], "NOTICE")


class TestFreshness(unittest.TestCase):
    def test_fresh_nanosecond_event_is_fresh(self):
        alert = classify_event(json.loads(SHELL_EVENT))
        self.assertTrue(alert["fresh"])
        self.assertFalse(alert["stale"])

    def test_microsecond_format_also_parsed(self):
        event = json.loads(_event("Sandbox Shell Spawned", "CRITICAL",
                                  "Shell spawned (proc=sh)",
                                  time=_ts(-30, nanoseconds=False)))
        alert = classify_event(event)
        self.assertTrue(alert["fresh"])

    def test_stale_event_is_not_fresh(self):
        alert = classify_event(json.loads(STALE_EVENT))
        self.assertIsNotNone(alert)  # recorded, but observational
        self.assertFalse(alert["fresh"])
        self.assertTrue(alert["stale"])

    def test_unparseable_timestamp_fails_closed(self):
        event = json.loads(SHELL_EVENT)
        event["time"] = "not-a-timestamp"
        alert = classify_event(event)
        self.assertFalse(alert["fresh"])

    def test_missing_timestamp_uses_ingestion_time(self):
        event = json.loads(SHELL_EVENT)
        del event["time"]
        alert = classify_event(event)
        self.assertTrue(alert["fresh"])
        self.assertIn("T", alert["time"])

    def test_ttl_boundary(self):
        recent = _event("Sandbox Shell Spawned", "CRITICAL",
                        "Shell spawned (proc=sh)", time=_ts(-60))
        old = _event("Sandbox Shell Spawned", "CRITICAL",
                     "Shell spawned (proc=sh)", time=_ts(-3600))
        self.assertTrue(classify_event(json.loads(recent))["fresh"])
        self.assertFalse(classify_event(json.loads(old))["fresh"])


class TestSeverityAndExitCodes(unittest.TestCase):
    def test_no_alerts_exit_zero(self):
        self.assertEqual(exit_code_for([]), 0)

    def test_warning_only_exit_two(self):
        alerts = [classify_event(json.loads(PKG_EVENT))]
        self.assertEqual(exit_code_for(alerts), 2)

    def test_critical_exit_one(self):
        alerts = [classify_event(json.loads(SHELL_EVENT))]
        self.assertEqual(exit_code_for(alerts), 1)

    def test_mixed_severities_critical_wins(self):
        alerts = [classify_event(json.loads(e))
                  for e in (PKG_EVENT, SHELL_EVENT, TOOLING_EVENT)]
        self.assertEqual(exit_code_for(alerts), 1)
        self.assertEqual(max_severity(alerts), "CRITICAL")

    def test_sensitive_file_beats_warning(self):
        alerts = [classify_event(json.loads(e))
                  for e in (PKG_EVENT, SENSITIVE_EVENT)]
        self.assertEqual(exit_code_for(alerts), 1)


class TestRunPipeline(unittest.TestCase):
    def test_run_writes_alerts_and_returns_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "alerts.jsonl"
            stream = io.StringIO("\n".join(
                [BANNER, SHELL_EVENT, PKG_EVENT, OTHER_EVENT, ""]) + "\n")
            code, alerts = run(stream, log_path)
            self.assertEqual(code, 1)  # fresh CRITICAL present
            self.assertEqual(len(alerts), 2)  # other event filtered out
            lines = log_path.read_text().strip().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["rule"],
                             "Sandbox Shell Spawned")

    def test_run_clean_stream_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "alerts.jsonl"
            stream = io.StringIO(BANNER + "\n" + OTHER_EVENT + "\n")
            code, alerts = run(stream, log_path)
            self.assertEqual(code, 0)
            self.assertEqual(alerts, [])
            self.assertFalse(log_path.exists())

    def test_stale_event_never_triggers(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "alerts.jsonl"
            stream = io.StringIO(STALE_EVENT + "\n")
            code, alerts = run(stream, log_path)
            self.assertEqual(code, 0)  # stale CRITICAL must not trigger
            self.assertEqual(len(alerts), 1)  # but it is recorded
            self.assertFalse(alerts[0]["fresh"])

    def test_allow_stale_readmits_for_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "alerts.jsonl"
            stream = io.StringIO(STALE_EVENT + "\n")
            code, alerts = run(stream, log_path, reject_stale=False)
            self.assertEqual(code, 1)
            self.assertTrue(alerts[0]["stale_override"])

    def test_duplicate_within_window_suppressed(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "alerts.jsonl"
            stream = io.StringIO(SHELL_EVENT + "\n" + SHELL_EVENT + "\n")
            code, alerts = run(stream, log_path)
            self.assertEqual(code, 1)
            self.assertEqual(len(alerts), 1)

    def test_repeat_after_window_is_new_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "alerts.jsonl"
            # Seed the log with the same alert detected an hour ago.
            old_alert = classify_event(json.loads(SHELL_EVENT))
            old_alert["detection_time"] = (
                datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(old_alert) + "\n")
            stream = io.StringIO(SHELL_EVENT + "\n")
            code, alerts = run(stream, log_path)
            self.assertEqual(code, 1)
            self.assertEqual(len(alerts), 1)


if __name__ == "__main__":
    unittest.main()
