"""Focused tests for the CloudWatch --log-events argument built by
scripts/sync-to-aws.ps1. AWS rejects float timestamps (e.g. 1788010042522.81)
and malformed JSON, so the argument must be a JSON array whose timestamp
entry is an integer and whose message stays a valid JSON string."""

import json
import unittest


class TestLogEventsArgument(unittest.TestCase):
    def _script_text(self):
        with open("scripts/sync-to-aws.ps1", "r", encoding="utf-8") as f:
            return f.read()

    def test_timestamp_is_cast_to_integer(self):
        # [int64] cast before *1000 guarantees no fractional milliseconds.
        self.assertRegex(
            self._script_text(),
            r"\[int64\]\[double\]::Parse\(\(Get-Date -UFormat %s\)\) \* 1000",
        )

    def test_log_events_is_json_array_of_timestamp_message(self):
        # Replicate the construction and verify the AWS CLI contract:
        # [{"timestamp": <int>, "message": "<valid JSON string>"}]
        epoch = 1788010042522  # integer milliseconds
        summary = json.dumps(
            {"region": "ap-south-1", "bucket": "b", "artifacts": 1,
             "ts": "2026-08-29T07:57:02Z"},
            separators=(",", ":"), sort_keys=True,
        )
        arg = json.dumps([{"timestamp": epoch, "message": summary}],
                         separators=(",", ":"))
        parsed = json.loads(arg)
        self.assertIsInstance(parsed, list)
        self.assertEqual(len(parsed), 1)
        self.assertIsInstance(parsed[0]["timestamp"], int)
        self.assertNotIn(".", str(parsed[0]["timestamp"]))
        self.assertIsInstance(parsed[0]["message"], str)
        json.loads(parsed[0]["message"])  # embedded summary stays valid JSON

    def test_script_creates_log_stream_before_put(self):
        # PutLogEvents never auto-creates streams; create-log-stream must be
        # called (idempotently) before put-log-events.
        text = self._script_text()
        self.assertIn("--log-group-name $LogGroup --log-stream-name $stream", text)
        self.assertLess(
            text.index("create-log-stream"),
            text.index("put-log-events"),
        )
        self.assertIn("ResourceAlreadyExistsException", text)

    def test_script_uses_temp_file_for_log_events(self):
        # PS 5.1 strips quotes from inline JSON args, so the payload must be
        # written to a UTF-8-no-BOM temp file and passed via file://.
        text = self._script_text()
        self.assertNotIn("timestamp=$epoch,message=$summary", text)
        self.assertIn('--log-events "file://$tmpFile"', text)
        self.assertIn("UTF8Encoding($false)", text)  # no BOM
        self.assertIn("Remove-Item -LiteralPath $tmpFile", text)  # cleanup in finally


if __name__ == "__main__":
    unittest.main()

"""Tests for the Module 5 automated response handler (monitoring/response.py).

All cluster commands are mocked; no live cluster is required. A live
end-to-end demonstration is provided by scripts/demo-automated-response.sh.
"""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring import response  # noqa: E402
from monitoring.response import (  # noqa: E402
    execute_response,
    read_alerts,
    response_action_for,
    workload_scope,
)

SANDBOX_ALERT = {
    "time": "2026-08-28T10:00:00Z",
    "rule": "Sandbox Shell Spawned",
    "severity": "CRITICAL",
    "output": "Shell spawned inside sandbox container (proc=sh)",
    "container": "sandbox-app",
    "namespace": "secure-container-sandbox",
    "deployment": "secure-container-sandbox",
    "pod": "secure-container-sandbox-689cb7864d-lkzq2",
    "tags": ["sandbox", "runtime", "shell"],
}

WARNING_ALERT = {
    **SANDBOX_ALERT,
    "rule": "Sandbox Package Manager Execution",
    "severity": "WARNING",
}

UNKNOWN_ALERT = {
    **SANDBOX_ALERT,
    "rule": "Some Other Rule We Do Not Know",
    "severity": "CRITICAL",
}

FOREIGN_ALERT = {
    **SANDBOX_ALERT,
    "namespace": "kube-system",
    "deployment": "coredns",
}


def run_response(alert, tmp_dir, dry_run=False, kubectl_side_effect=None):
    """Run execute_response with a temp incident log (kubectl mocked)."""
    log_path = Path(tmp_dir) / "incident-log.jsonl"

    def default_kubectl(args, timeout=60):
        joined = " ".join(args)
        fragments = {
            "runAsNonRoot": "true",
            "allowPrivilegeEscalation": "false",
            "capabilities.drop[0]": "ALL",
            "readOnlyRootFilesystem": "true",
            "seccompProfile.type": "RuntimeDefault",
        }
        for fragment, value in fragments.items():
            if fragment in joined:
                return 0, value
        return 0, "ok"

    with mock.patch.object(response, "kubectl") as mk, \
            mock.patch.object(response.subprocess, "run") as mrun:
        if kubectl_side_effect is not None:
            mk.side_effect = kubectl_side_effect
        else:
            mk.side_effect = default_kubectl
        # Mock the curl health check used inside check_health.
        mrun.return_value = mock.Mock(returncode=0,
                                      stdout='{"status":"healthy"}',
                                      stderr="")
        code, incident = execute_response(alert, dry_run, log_path)
    return code, incident, log_path, mk


class TestPolicyDecisions(unittest.TestCase):
    def test_critical_maps_to_isolate_and_replace(self):
        self.assertEqual(response_action_for("CRITICAL"), "isolate_and_replace")

    def test_warning_maps_to_observe(self):
        self.assertEqual(response_action_for("WARNING"), "observe")

    def test_unknown_severity_maps_to_none(self):
        self.assertEqual(response_action_for("SOMETHING_ELSE"), "none")


class TestWorkloadScoping(unittest.TestCase):
    def test_sandbox_alert_is_in_scope(self):
        scope = workload_scope(SANDBOX_ALERT)
        self.assertEqual(scope["namespace"], "secure-container-sandbox")
        self.assertEqual(scope["deployment"], "secure-container-sandbox")

    def test_foreign_namespace_is_refused(self):
        self.assertIsNone(workload_scope(FOREIGN_ALERT))

    def test_foreign_deployment_is_refused(self):
        alert = {**SANDBOX_ALERT, "deployment": "some-other-app"}
        self.assertIsNone(workload_scope(alert))


class TestCriticalResponse(unittest.TestCase):
    def test_legacy_critical_response_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, log_path, mk = run_response(SANDBOX_ALERT, tmp)
            self.assertEqual(code, 4)
            self.assertEqual(incident['result'], 'legacy_enforcement_disabled')
            mk.assert_not_called()
            self.assertEqual(json.loads(log_path.read_text())['result'], 'legacy_enforcement_disabled')


class TestWarningBehavior(unittest.TestCase):
    def test_warning_is_observed_not_destructive(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, log_path, mk = run_response(WARNING_ALERT, tmp)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "observed_only")
            mk.assert_not_called()  # no cluster command executed
            self.assertEqual(log_path.read_text().strip().count("\n"), 0)


class TestUnknownEventHandling(unittest.TestCase):
    def test_unknown_rule_gets_no_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, _, mk = run_response(UNKNOWN_ALERT, tmp)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "no_action_required")
            mk.assert_not_called()


class TestOutOfScopeHandling(unittest.TestCase):
    def test_foreign_workload_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, log_path, mk = run_response(FOREIGN_ALERT, tmp)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "skipped_out_of_scope")
            mk.assert_not_called()
            # Incident still recorded for audit purposes.
            rec = json.loads(log_path.read_text().strip())
            self.assertEqual(rec["result"], "skipped_out_of_scope")


class TestDryRun(unittest.TestCase):
    def test_dry_run_plans_without_cluster_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, log_path, mk = run_response(SANDBOX_ALERT, tmp,
                                                        dry_run=True)
            self.assertEqual(code, 1)
            self.assertEqual(incident["result"], "dry_run_planned")
            self.assertTrue(incident["dry_run"])
            mk.assert_not_called()  # no cluster command executed
            steps = [s["step"] for s in incident["steps"]]
            self.assertEqual(steps, ["isolate", "replace", "rollout",
                                     "health_check", "security_controls"])
            # Incident still fully recorded for audit.
            rec = json.loads(log_path.read_text().strip())
            self.assertEqual(rec["dry_run"], True)


class TestReplacementVerification(unittest.TestCase):
    def test_no_environment_override_restores_legacy_effects(self):
        import os
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'SCS_ENABLE_ENFORCEMENT': '1'}):
            code, incident, _, mk = run_response(SANDBOX_ALERT, tmp)
        self.assertEqual(code, 4)
        self.assertEqual(incident['result'], 'legacy_enforcement_disabled')
        mk.assert_not_called()

    def test_low_level_legacy_kubectl_is_retired(self):
        with mock.patch.object(response.subprocess, 'run') as run:
            code, detail = response.kubectl(['scale', 'deployment/x', '--replicas=0'])
        self.assertEqual(code, 4)
        self.assertIn('retired', detail)
        run.assert_not_called()

    def _test_bash(self):
        import shutil
        import sys
        from pathlib import Path
        bash = shutil.which('bash')
        if sys.platform == 'win32':
            # Windows PATH can select the WSL launcher, not this Git Bash.
            git = shutil.which('git')
            candidates = [] if not git else [
                root / suffix for root in Path(git).parents
                for suffix in ('bin/bash.exe', 'usr/bin/bash.exe')
            ]
            bash = next((str(p) for p in candidates if p.is_file()), None)
            self.assertIsNotNone(bash, 'Git for Windows bash.exe not found beside git.exe')
        elif not bash:
            self.skipTest('bash unavailable; historical shell-demo guard not executed')
        return bash

    def test_legacy_demo_stops_before_any_command(self):
        import subprocess
        import shutil
        import sys
        from pathlib import Path
        bash = self._test_bash()
        result = subprocess.run([bash, 'scripts/demo-automated-response.sh', '--dry-run'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 4, f'bash={bash!r}; stderr={result.stderr!r}; stdout={result.stdout!r}')
        self.assertIn('no commands executed', result.stderr)

    def test_retired_demo_contains_no_cluster_or_attack_body(self):
        from pathlib import Path
        script = Path('scripts/demo-automated-response.sh').read_text()
        self.assertNotIn('kubectl', script)
        self.assertNotIn('curl', script)
        self.assertNotIn('response.py', script)
        self.assertEqual(len(script.splitlines()), 3)

    def test_retired_guard_remains_safe_with_windows_line_endings(self):
        import shutil
        import subprocess
        from pathlib import Path
        bash = self._test_bash()
        script = Path('scripts/demo-automated-response.sh').read_text()
        # Pass exact CRLF bytes to bash, rather than Python's newline conversion.
        result = subprocess.run([bash], input=script.replace('\n', '\r\n').encode(), capture_output=True)
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertIn(b'no commands executed', result.stderr)


class TestAlertReading(unittest.TestCase):
    def test_read_alerts_parses_json_lines(self):
        stream = io.StringIO(json.dumps(SANDBOX_ALERT) + "\nnot-json\n")
        alerts = read_alerts(stream)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "Sandbox Shell Spawned")


if __name__ == "__main__":
    unittest.main()
