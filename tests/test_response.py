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
    def test_critical_response_runs_all_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, log_path, mk = run_response(SANDBOX_ALERT, tmp)
            self.assertEqual(code, 1)
            self.assertEqual(incident["result"], "response_complete")
            self.assertEqual(incident["replacement_status"], "ready")
            self.assertEqual(incident["verification"],
                             "all Module 3 security controls intact")
            steps = [s["step"] for s in incident["steps"]]
            self.assertEqual(
                steps, ["isolate", "replace", "rollout", "health_check",
                        "security_controls"])
            # Scale commands must target exactly our deployment.
            scale0 = mk.call_args_list[0].args[0]
            self.assertIn("deployment/secure-container-sandbox", scale0)
            self.assertIn("--replicas=0", scale0)
            scale1 = mk.call_args_list[1].args[0]
            self.assertIn("deployment/secure-container-sandbox", scale1)
            self.assertIn("--replicas=1", scale1)
            # Incident written to the audit log.
            lines = log_path.read_text().strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["result"],
                             "response_complete")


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
    def test_health_check_failure_fails_response(self):
        def kubectl_ok(args, timeout=60):
            return 0, "ok"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_ok), \
                    mock.patch.object(response.subprocess, "run") as mrun:
                mrun.return_value = mock.Mock(returncode=1, stdout="",
                                              stderr="connection refused")
                code, incident = execute_response(SANDBOX_ALERT, False,
                                                  log_path)
            self.assertEqual(code, 4)
            self.assertEqual(incident["result"], "response_failed")
            details = {s["step"]: s["status"] for s in incident["steps"]}
            self.assertEqual(details["health_check"], "failed")

    def test_security_control_regression_fails_response(self):
        def kubectl_then(args, timeout=60):
            if "jsonpath=" in " ".join(args):
                # Simulate a security control that regressed.
                return 0, "false"
            return 0, "ok"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_then), \
                    mock.patch.object(response.subprocess, "run") as mrun:
                # Health check succeeds (mocked); the simulated regression
                # comes from the security jsonpath returning "false".
                mrun.return_value = mock.Mock(returncode=0,
                                              stdout='{"status":"healthy"}',
                                              stderr="")
                code, incident = execute_response(SANDBOX_ALERT, False,
                                                  log_path)
            self.assertEqual(code, 4)
            self.assertEqual(incident["result"], "response_failed")
            details = {s["step"]: s["status"] for s in incident["steps"]}
            self.assertEqual(details["security_controls"], "failed")

    def test_isolation_failure_aborts_before_replacement(self):
        def kubectl_fail_first(args, timeout=60):
            return 1, "error scaling"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_fail_first):
                code, incident = execute_response(SANDBOX_ALERT, False,
                                                  log_path)
            self.assertEqual(code, 4)
            self.assertEqual(incident["result"], "response_failed")
            steps = [s["step"] for s in incident["steps"]]
            self.assertEqual(steps, ["isolate", "abort"])


class TestAlertReading(unittest.TestCase):
    def test_read_alerts_parses_json_lines(self):
        stream = io.StringIO(json.dumps(SANDBOX_ALERT) + "\nnot-json\n")
        alerts = read_alerts(stream)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "Sandbox Shell Spawned")


if __name__ == "__main__":
    unittest.main()


