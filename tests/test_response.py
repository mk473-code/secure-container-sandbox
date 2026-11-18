"""Tests for the Module 5 automated response handler (monitoring/response.py).

All cluster commands are mocked; no live cluster is required. A live
end-to-end demonstration is provided by scripts/demo-automated-response.sh.

Covers the safety gates added in Phase 2 stage 3:
- stale/historical alerts can never trigger a response (the responder
  validates freshness itself; an embedded ``fresh`` flag is not trusted)
- duplicate prevention (a completed response is not re-executed inside
  the duplicate window; failed responses may be retried)
- rollback (a failed response after isolation attempts to restore the
  workload and records the outcome)
"""

import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from monitoring import detector, response  # noqa: E402
from monitoring.response import (  # noqa: E402
    execute_response,
    read_alerts,
    response_action_for,
    workload_scope,
)


def _ts(seconds_ago=0):
    """ISO-8601 UTC timestamp `seconds_ago` in the past."""
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
            ).isoformat().replace("+00:00", "Z")


SANDBOX_ALERT = {
    "time": _ts(5),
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


def run_response(alert, tmp_dir, dry_run=False, kubectl_side_effect=None,
                 health_ok=True):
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
        if health_ok:
            mrun.return_value = mock.Mock(returncode=0,
                                          stdout='{"status":"healthy"}',
                                          stderr="")
        else:
            mrun.return_value = mock.Mock(returncode=1, stdout="",
                                          stderr="connection refused")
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

    def test_incident_carries_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, incident, _, _ = run_response(SANDBOX_ALERT, tmp)
            self.assertEqual(incident["fingerprint"],
                             response.alert_fingerprint(SANDBOX_ALERT))
            # Matches the detector's fingerprint for the same event keys.
            self.assertEqual(incident["fingerprint"], detector._fingerprint({
                "rule": SANDBOX_ALERT["rule"],
                "container": SANDBOX_ALERT["container"],
                "image": SANDBOX_ALERT.get("image") or "",
                "namespace": SANDBOX_ALERT["namespace"],
                "output": SANDBOX_ALERT["output"],
            }))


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


class TestStaleAlertHandling(unittest.TestCase):
    def test_stale_alert_is_rejected(self):
        alert = {**SANDBOX_ALERT, "time": _ts(600)}  # 10 minutes old
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, log_path, mk = run_response(alert, tmp)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "skipped_stale")
            mk.assert_not_called()  # stale events never touch the cluster
            rec = json.loads(log_path.read_text().strip())
            self.assertEqual(rec["result"], "skipped_stale")

    def test_missing_time_is_rejected(self):
        alert = {k: v for k, v in SANDBOX_ALERT.items() if k != "time"}
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, _, mk = run_response(alert, tmp)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "skipped_stale")
            mk.assert_not_called()

    def test_unparseable_time_is_rejected(self):
        alert = {**SANDBOX_ALERT, "time": "not a timestamp"}
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, _, mk = run_response(alert, tmp)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "skipped_stale")
            mk.assert_not_called()

    def test_embedded_fresh_flag_is_never_trusted(self):
        # An alert may claim fresh=true; the responder validates the event
        # time itself, so a stale alert with a lying flag is still rejected.
        alert = {**SANDBOX_ALERT, "time": _ts(600), "fresh": True}
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, _, mk = run_response(alert, tmp)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "skipped_stale")
            mk.assert_not_called()


class TestDuplicatePrevention(unittest.TestCase):
    def test_repeated_alert_within_window_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            code1, incident1, _, _ = run_response(SANDBOX_ALERT, tmp)
            self.assertEqual(code1, 1)
            self.assertEqual(incident1["result"], "response_complete")
            # Same alert again: the completed response must not be repeated.
            code2, incident2, log_path, mk2 = run_response(SANDBOX_ALERT, tmp)
            self.assertEqual(code2, 0)
            self.assertEqual(incident2["result"], "skipped_duplicate")
            mk2.assert_not_called()
            # Both decisions are in the audit log.
            lines = log_path.read_text().strip().splitlines()
            self.assertEqual(len(lines), 2)

    def test_failed_response_can_be_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Pre-seed the log run_response will use with a FAILED response
            # for the same fingerprint.
            prior = {
                "time": _ts(30),
                "fingerprint": response.alert_fingerprint(SANDBOX_ALERT),
                "result": "response_failed",
            }
            (Path(tmp) / "incident-log.jsonl").write_text(
                json.dumps(prior) + "\n")
            code, incident, _, _ = run_response(SANDBOX_ALERT, tmp)
            self.assertEqual(code, 1)
            self.assertEqual(incident["result"], "response_complete")

    def test_different_fingerprint_is_not_a_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            code1, _, _, _ = run_response(SANDBOX_ALERT, tmp)
            self.assertEqual(code1, 1)
            other = {**SANDBOX_ALERT,
                     "rule": "Sandbox Sensitive File Access",
                     "output": "Sensitive file opened (/etc/shadow)"}
            code2, incident2, _, _ = run_response(other, tmp)
            self.assertEqual(code2, 1)
            self.assertEqual(incident2["result"], "response_complete")


class TestRollback(unittest.TestCase):
    def test_rollback_restores_after_health_failure(self):
        def kubectl_ok(args, timeout=60):
            return 0, "ok"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_ok) as mk, \
                    mock.patch.object(response.subprocess, "run") as mrun:
                mrun.return_value = mock.Mock(returncode=1, stdout="",
                                              stderr="connection refused")
                code, incident = execute_response(SANDBOX_ALERT, False,
                                                  log_path)
            self.assertEqual(code, 4)
            self.assertEqual(incident["result"], "response_failed")
            self.assertEqual(incident["rollback"], "restored")
            details = {s["step"]: s["status"] for s in incident["steps"]}
            self.assertEqual(details["health_check"], "failed")
            self.assertEqual(details["rollback"], "ok")
            # Rollback scaled the deployment back to 1.
            scale_backs = [c.args[0] for c in mk.call_args_list
                           if "--replicas=1" in " ".join(c.args[0])]
            self.assertTrue(scale_backs)

    def test_rollback_failure_is_recorded(self):
        def kubectl_scale_up_fails(args, timeout=60):
            joined = " ".join(args)
            if "--replicas=1" in joined:
                return 1, "error scaling back"
            return 0, "ok"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_scale_up_fails):
                code, incident = execute_response(SANDBOX_ALERT, False,
                                                  log_path)
            self.assertEqual(code, 4)
            self.assertEqual(incident["result"], "response_failed")
            # Replacement failed, and so did the rollback; both recorded.
            self.assertEqual(incident["rollback"], "rollback_failed")
            steps = [s["step"] for s in incident["steps"]]
            self.assertEqual(steps, ["isolate", "replace", "rollback",
                                     "abort"])

    def test_dry_run_never_rolls_back(self):
        # Dry-run makes no changes, so even a simulated failure path would
        # have nothing to roll back; success path has no rollback step.
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, _, mk = run_response(SANDBOX_ALERT, tmp,
                                                 dry_run=True)
            self.assertEqual(code, 1)
            self.assertIsNone(incident["rollback"])
            steps = [s["step"] for s in incident["steps"]]
            self.assertNotIn("rollback", steps)
            mk.assert_not_called()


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


class KubectlContextTest(unittest.TestCase):
    """SCS_KUBECTL_CONTEXT pins every responder kubectl call to a context."""

    def _capture(self, env_value):
        env = {}
        if env_value is not None:
            env["SCS_KUBECTL_CONTEXT"] = env_value
        with mock.patch.dict(os.environ, env, clear=False):
            if env_value is None:
                os.environ.pop("SCS_KUBECTL_CONTEXT", None)
            with mock.patch.object(response.subprocess, "run") as mrun:
                mrun.return_value = mock.Mock(returncode=0, stdout="ok",
                                              stderr="")
                response.kubectl(["get", "pods"])
        return mrun.call_args[0][0]

    def test_context_prepended_when_set(self):
        cmd = self._capture("kind-scs")
        self.assertEqual(cmd[:3], ["kubectl", "--context", "kind-scs"])
        self.assertEqual(cmd[3:], ["get", "pods"])

    def test_no_context_flag_when_unset(self):
        cmd = self._capture(None)
        self.assertEqual(cmd[:2], ["kubectl", "get"])
        self.assertNotIn("--context", cmd)


if __name__ == "__main__":
    unittest.main()

