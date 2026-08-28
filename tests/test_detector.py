"""Tests for the Module 4 runtime alert detector (monitoring/detector.py).

Uses synthetic Falco JSON events so the detection logic can be verified
without a live cluster. A live end-to-end check is provided by
scripts/demo-runtime-detection.sh.
"""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring.detector import (  # noqa: E402
    classify_event,
    exit_code_for,
    max_severity,
    parse_falco_event,
    run,
)

BANNER = "Fri Aug 28 08:33:10 2026: Falco version 0.42.1 (x86_64)"

SHELL_EVENT = json.dumps({
    "time": "2026-08-28T08:40:00.000000000Z",
    "rule": "Sandbox Shell Spawned",
    "priority": "CRITICAL",
    "output": "Shell spawned inside sandbox container (user=appuser proc=sh)",
    "container": {"name": "secure-container-sandbox",
                  "image": "secure-container-sandbox:v1"},
    "tags": ["sandbox", "runtime", "shell"],
})

SENSITIVE_EVENT = json.dumps({
    "time": "2026-08-28T08:41:00.000000000Z",
    "rule": "Sandbox Sensitive File Access",
    "priority": "CRITICAL",
    "output": "Sensitive file opened (file=/etc/shadow)",
    "container": {"name": "secure-container-sandbox"},
    "tags": ["sandbox", "runtime", "sensitive-file"],
})

PKG_EVENT = json.dumps({
    "time": "2026-08-28T08:42:00.000000000Z",
    "rule": "Sandbox Package Manager Execution",
    "priority": "WARNING",
    "output": "Package manager executed (proc=apk)",
    "container": {"name": "secure-container-sandbox"},
    "tags": ["sandbox", "runtime", "package-management"],
})

TOOLING_EVENT = json.dumps({
    "time": "2026-08-28T08:43:00.000000000Z",
    "rule": "Sandbox Unexpected Binary Execution",
    "priority": "WARNING",
    "output": "Unexpected tooling executed (proc=curl)",
    "container": {"name": "secure-container-sandbox"},
    "tags": ["sandbox", "runtime", "tooling"],
})

# A real Falco event that is NOT one of our sandbox rules (noise).
OTHER_EVENT = json.dumps({
    "time": "2026-08-28T08:44:00.000000000Z",
    "rule": "Container Drift Detected (chmod)",
    "priority": "WARNING",
    "output": "Drift detected in some other container",
    "container": {"name": "coredns"},
    "tags": ["drift"],
})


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
            self.assertEqual(code, 1)  # CRITICAL present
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


if __name__ == "__main__":
    unittest.main()
