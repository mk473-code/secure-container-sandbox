"""Tests for the Module 5 automated response handler (monitoring/response.py).

All cluster commands are mocked; no live cluster is required. A live
end-to-end demonstration is provided by scripts/demo-automated-response.sh.
"""

import io
import json
import os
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

from datetime import datetime, timezone, timedelta

FRESH_TIME = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat().replace('+00:00', 'Z')

SANDBOX_ALERT = {
    "time": FRESH_TIME,
    "rule": "Sandbox Shell Spawned",
    "severity": "CRITICAL",
    "output": "Shell spawned inside sandbox container (proc=sh)",
    "container": "sandbox-app",
    "container_name": "sandbox-app",
    "namespace": "secure-container-sandbox",
    "deployment": "secure-container-sandbox",
    "pod": "secure-container-sandbox-689cb7864d-lkzq2",
    "pod_uid": "pod-uid-123",
    "container_id": "containerd://abc123",
    "sensor": "tracee",
    "tags": ["sandbox", "runtime", "shell"],
}

LEGACY_ALERT = {
    "time": FRESH_TIME,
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



def make_base_kubectl_ok(state=None):
    state = state or {"scaled_down": False, "scaled_up": False}
    def _fn(args, timeout=60, require_identity=True):
        joined = " ".join(args)
        if "--replicas=0" in joined:
            state["scaled_down"] = True
            state["scaled_up"] = False
        if "--replicas=1" in joined:
            state["scaled_up"] = True
        fragments = {"runAsNonRoot":"true","allowPrivilegeEscalation":"false","capabilities.drop[0]":"ALL","readOnlyRootFilesystem":"true","seccompProfile.type":"RuntimeDefault"}
        for fragment, value in fragments.items():
            if fragment in joined: return 0, value
        if "deployment/secure-container-sandbox" in joined and "metadata.uid" in joined: return 0, "dep-uid-1"
        if "jsonpath={.metadata.uid}" in joined and "pod/secure-container-sandbox-689cb7864d-lkzq2" in joined: return 0, "pod-uid-123"
        if "ownerReferences[0].kind" in joined and "pod/secure-container-sandbox-689cb7864d-lkzq2" in joined: return 0, "ReplicaSet"
        if "ownerReferences[0].name" in joined and "pod/secure-container-sandbox-689cb7864d-lkzq2" in joined: return 0, "secure-container-sandbox-rs1"
        if "ownerReferences[0].uid" in joined and "pod/secure-container-sandbox-689cb7864d-lkzq2" in joined: return 0, "rs-uid-1"
        if "{.status.phase}" in joined and "pod/secure-container-sandbox-689cb7864d-lkzq2" in joined: return 0, "Running"
        if joined.endswith("-o json") and "pod/secure-container-sandbox-689cb7864d-lkzq2" in joined:
            if state["scaled_down"]:
                return 1, "not found"
            return 0, json.dumps({"metadata":{"name":"secure-container-sandbox-689cb7864d-lkzq2","uid":"pod-uid-123"},"status":{"phase":"Running","containerStatuses":[{"name":"sandbox-app","containerID":"containerd://abc123"}]},"spec":{"securityContext":{"runAsNonRoot":True,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"sandbox-app","securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}}]}})
        if "jsonpath={.metadata.uid}" in joined and "pod/" in joined: return 0, "pod-uid-123"
        if "ownerReferences[0].kind" in joined and "pod/" in joined: return 0, "ReplicaSet"
        if "ownerReferences[0].name" in joined and "pod/" in joined: return 0, "secure-container-sandbox-rs1"
        if "ownerReferences[0].uid" in joined and "pod/" in joined: return 0, "rs-uid-1"
        if "replicaset/secure-container-sandbox-rs1" in joined and "metadata.uid" in joined: return 0, "rs-uid-1"
        if "replicaset/secure-container-sandbox-rs1" in joined and "ownerReferences[0].kind" in joined: return 0, "Deployment"
        if "replicaset/secure-container-sandbox-rs1" in joined and "ownerReferences[0].name" in joined: return 0, "secure-container-sandbox"
        if "replicaset/secure-container-sandbox-rs1" in joined and "ownerReferences[0].uid" in joined: return 0, "dep-uid-1"
        if "get pods" in joined and "-l app=secure-container-sandbox" in joined and "-o json" in joined:
            if state["scaled_down"] and not state.get("scaled_up"):
                return 0, json.dumps({"items":[]})
            if state.get("scaled_up"):
                return 0, json.dumps({"items":[{
                    "metadata":{"name":"secure-container-sandbox-newpod","uid":"pod-uid-new"},
                    "status":{"phase":"Running","containerStatuses":[{"name":"sandbox-app","containerID":"containerd://new123"}],"conditions":[{"type":"Ready","status":"True"}]},
                    "spec":{"securityContext":{"runAsNonRoot":True,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"sandbox-app","securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}}]}
                }]})
            return 0, json.dumps({"items":[{
                "metadata":{"name":"secure-container-sandbox-689cb7864d-lkzq2","uid":"pod-uid-123"},
                "status":{"phase":"Running","containerStatuses":[{"name":"sandbox-app","containerID":"containerd://abc123"}],"conditions":[{"type":"Ready","status":"True"}]},
                "spec":{"securityContext":{"runAsNonRoot":True,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"sandbox-app","securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}}]}
            }]})
        if joined.endswith("-o json") and "pod/secure-container-sandbox-newpod" in joined:
            return 0, json.dumps({"metadata":{"name":"secure-container-sandbox-newpod","uid":"pod-uid-new"},"status":{"phase":"Running","containerStatuses":[{"name":"sandbox-app","containerID":"containerd://new123"}],"conditions":[{"type":"Ready","status":"True"}]},"spec":{"securityContext":{"runAsNonRoot":True,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"sandbox-app","securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}}]}})
        if joined.endswith("-o json") and "pod/" in joined:
            return 0, json.dumps({"status":{"phase":"Running","containerStatuses":[{"name":"sandbox-app","containerID":"containerd://abc123"}]}})
        if "jsonpath={.status.phase}" in joined and "pod/" in joined: return 0, "Running"
        return 0, "ok"
    return _fn

def base_kubectl_ok(args, timeout=60, require_identity=True):
    return make_base_kubectl_ok()(args, timeout, require_identity)
def run_response(alert, tmp_dir, dry_run=False, kubectl_side_effect=None):
    """Run execute_response with a temp incident log (kubectl mocked)."""
    log_path = Path(tmp_dir) / "incident-log.jsonl"
    cutover_path = Path(tmp_dir) / "cutover.json"
    cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")

    default_kubectl = make_base_kubectl_ok()

    with mock.patch.object(response, "kubectl") as mk, \
            mock.patch.object(response.subprocess, "run") as mrun, \
            mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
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
            self.assertIn("all Module 3 security controls intact", incident["verification"])
            steps = [s["step"] for s in incident["steps"]]
            self.assertEqual(
                steps, ["alert_time_validation", "target_validation", "isolate", "isolation_verified", "replace", "rollout",
                        "replacement_identity", "health_check", "security_controls"])
            # Scale commands must target exactly our deployment.
            calls = [" ".join(c.args[0]) for c in mk.call_args_list]
            scale0 = next(c for c in calls if "--replicas=0" in c)
            self.assertIn("deployment/secure-container-sandbox", scale0)
            scale1 = next(c for c in calls if "--replicas=1" in c)
            self.assertIn("deployment/secure-container-sandbox", scale1)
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
            self.assertEqual(incident["replacement_status"], "planned")
            # Dry-run performs READ-ONLY validation; must not mutate workload.
            calls = [" ".join(c.args[0]) for c in mk.call_args_list]
            self.assertTrue(any("target_validation" == s["step"] for s in incident["steps"]))
            self.assertFalse(any("--replicas=" in c for c in calls))
            self.assertFalse(any("rollout" in c and "status" in c for c in calls))
            steps = [s["step"] for s in incident["steps"]]
            self.assertEqual(steps, ["alert_time_validation", "target_validation", "isolate", "isolation_verified", "replace", "rollout",
                                     "replacement_identity", "health_check", "security_controls"])
            # Incident still fully recorded for audit.
            rec = json.loads(log_path.read_text().strip())
            self.assertEqual(rec["dry_run"], True)


class TestReplacementVerification(unittest.TestCase):
    def test_health_check_failure_fails_response(self):
        kubectl_ok = make_base_kubectl_ok()

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_ok), \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                mrun.return_value = mock.Mock(returncode=1, stdout="",
                                              stderr="connection refused")
                code, incident = execute_response(SANDBOX_ALERT, False,
                                                  log_path)
            self.assertEqual(code, 4)
            self.assertEqual(incident["result"], "response_failed")
            details = {s["step"]: s["status"] for s in incident["steps"]}
            self.assertEqual(details["health_check"], "failed")

    def test_security_control_regression_fails_response(self):
        base = make_base_kubectl_ok()
        def kubectl_then(args, timeout=60, require_identity=True):
            joined = " ".join(args)
            if "jsonpath=" in joined and "deployment/secure-container-sandbox" in joined and ("runAsNonRoot" in joined or "allowPrivilegeEscalation" in joined or "capabilities.drop" in joined or "readOnlyRootFilesystem" in joined or "seccompProfile.type" in joined):
                return 0, "false"
            return base(args, timeout, require_identity)

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_then), \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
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
        base = make_base_kubectl_ok()
        def kubectl_fail_first(args, timeout=60, require_identity=True):
            joined = " ".join(args)
            if "--replicas=0" in joined:
                return 1, "error scaling"
            return base(args, timeout, require_identity)

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl",
                                   side_effect=kubectl_fail_first), \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                code, incident = execute_response(SANDBOX_ALERT, False,
                                                  log_path)
            self.assertEqual(code, 4)
            self.assertEqual(incident["result"], "response_failed")
            steps = [s["step"] for s in incident["steps"]]
            self.assertEqual(steps, ["alert_time_validation", "target_validation", "isolate", "abort", "actual_state"])


class TestAlertReading(unittest.TestCase):
    def test_read_alerts_parses_json_lines(self):
        stream = io.StringIO(json.dumps(SANDBOX_ALERT) + "\nnot-json\n")
        alerts = read_alerts(stream)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "Sandbox Shell Spawned")


if __name__ == "__main__":
    unittest.main()




class TestIdempotentResponse(unittest.TestCase):
    def _kubectl_ok(self, args, timeout=60, require_identity=True):
        return make_base_kubectl_ok()(args, timeout, require_identity)

    def _write_completed_incident(self, log_path, alert, fingerprint=None):
        rec = {
            "time": "2026-12-04T04:38:25+00:00",
            "event_rule": alert.get("rule"),
            "event_output": (alert.get("output") or "")[:300],
            "severity": alert.get("severity"),
            "fingerprint": fingerprint,
            "namespace": alert.get("namespace"),
            "deployment": alert.get("deployment"),
            "pod": alert.get("pod"),
            "response_action": "isolate_and_replace",
            "dry_run": False,
            "steps": [{"step": "isolate", "status": "ok", "detail": "ok"}],
            "replacement_status": "ready",
            "verification": "all Module 3 security controls intact",
            "result": "response_complete",
        }
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    def test_already_remediated_fingerprint_skips_replacement(self):
        alert = {**SANDBOX_ALERT, "fingerprint": "fp-fixed-1"}
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            self._write_completed_incident(log_path, alert, fingerprint="fp-fixed-1")
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl", side_effect=make_base_kubectl_ok()) as mk, \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                mrun.return_value = mock.Mock(returncode=0, stdout='{"status":"healthy"}', stderr="")
                code, incident = execute_response(alert, False, log_path)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "already_remediated")
            # No scale/destructive commands: only security-control reads may occur
            for c in mk.call_args_list:
                joined = " ".join(c.args[0])
                self.assertNotIn("--replicas=0", joined)
                self.assertNotIn("--replicas=1", joined)
            # Health and 5 security controls checked
            self.assertTrue(any("security_controls" in " ".join(c.args[0]) or "jsonpath=" in " ".join(c.args[0]) for c in mk.call_args_list))
            self.assertGreaterEqual(mrun.call_count, 1)

    def test_genuinely_new_fingerprint_not_suppressed(self):
        alert = {**SANDBOX_ALERT, "fingerprint": "fp-new-1"}
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            self._write_completed_incident(log_path, {**SANDBOX_ALERT, "fingerprint": "fp-old-1"}, fingerprint="fp-old-1")
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl", side_effect=make_base_kubectl_ok()) as mk, \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                mrun.return_value = mock.Mock(returncode=0, stdout='{"status":"healthy"}', stderr="")
                code, incident = execute_response(alert, False, log_path)
            self.assertEqual(code, 1)
            self.assertEqual(incident["result"], "response_complete")
            joined = [" ".join(c.args[0]) for c in mk.call_args_list]
            self.assertTrue(any("--replicas=0" in j for j in joined))

    def test_same_fingerprint_but_unhealthy_does_not_skip(self):
        alert = {**SANDBOX_ALERT, "fingerprint": "fp-unhealthy-1"}
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            self._write_completed_incident(log_path, alert, fingerprint="fp-unhealthy-1")
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl", side_effect=make_base_kubectl_ok()) as mk, \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                # First health check (idempotency) fails, remediation health check passes
                mrun.side_effect = [
                    mock.Mock(returncode=1, stdout="", stderr="down"),
                    mock.Mock(returncode=0, stdout='{"status":"healthy"}', stderr=""),
                ]
                code, incident = execute_response(alert, False, log_path)
            self.assertEqual(code, 1)
            self.assertEqual(incident["result"], "response_complete")
            joined = [" ".join(c.args[0]) for c in mk.call_args_list]
            self.assertTrue(any("--replicas=0" in j for j in joined))

    def test_same_fingerprint_but_security_control_failed_does_not_skip(self):
        alert = {**SANDBOX_ALERT, "fingerprint": "fp-secfail-1"}
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            self._write_completed_incident(log_path, alert, fingerprint="fp-secfail-1")
            calls = {"sec": 0}
            base = make_base_kubectl_ok()
            def kubectl_side(args, timeout=60, require_identity=True):
                joined = " ".join(args)
                if "jsonpath=" in joined and "deployment/secure-container-sandbox" in joined and ("runAsNonRoot" in joined or "allowPrivilegeEscalation" in joined or "capabilities.drop" in joined or "readOnlyRootFilesystem" in joined or "seccompProfile.type" in joined):
                    calls["sec"] += 1
                    # first 5 checks (idempotency) include one failure; later checks pass
                    if calls["sec"] == 3:
                        return 0, "false"
                return base(args, timeout, require_identity)
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl", side_effect=kubectl_side) as mk, \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                mrun.return_value = mock.Mock(returncode=0, stdout='{"status":"healthy"}', stderr="")
                code, incident = execute_response(alert, False, log_path)
            self.assertEqual(code, 1)
            self.assertEqual(incident["result"], "response_complete")
            joined = [" ".join(c.args[0]) for c in mk.call_args_list]
            self.assertTrue(any("--replicas=0" in j for j in joined))


    def test_new_fingerprinted_alert_not_suppressed_by_legacy_no_fingerprint_incident(self):
        # Legacy incident has no fingerprint; new alert has fingerprint - must NOT suppress
        alert = {**SANDBOX_ALERT, "fingerprint": "fp-new-2"}
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            self._write_completed_incident(log_path, {**SANDBOX_ALERT}, fingerprint=None)
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl", side_effect=make_base_kubectl_ok()) as mk, \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                mrun.return_value = mock.Mock(returncode=0, stdout='{"status":"healthy"}', stderr="")
                code, incident = execute_response(alert, False, log_path)
            self.assertEqual(code, 1)
            self.assertEqual(incident["result"], "response_complete")
            joined = [" ".join(c.args[0]) for c in mk.call_args_list]
            self.assertTrue(any("--replicas=0" in j for j in joined))

    def test_legacy_no_fingerprint_alert_matches_legacy_completed_incident(self):
        # Both sides lack fingerprint: fallback match allowed only with same rule+output+pod
        alert = {k: v for k, v in SANDBOX_ALERT.items() if k != "fingerprint"}
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "inc.jsonl"
            self._write_completed_incident(log_path, alert, fingerprint=None)
            cutover_path = Path(tmp) / "cutover.json"
            cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
            with mock.patch.object(response, "kubectl", side_effect=make_base_kubectl_ok()) as mk, \
                    mock.patch.object(response.subprocess, "run") as mrun, \
                    mock.patch.dict(os.environ, {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"}):
                mrun.return_value = mock.Mock(returncode=0, stdout='{"status":"healthy"}', stderr="")
                code, incident = execute_response(alert, False, log_path)
            self.assertEqual(code, 0)
            self.assertEqual(incident["result"], "already_remediated")
            joined = [" ".join(c.args[0]) for c in mk.call_args_list]
            self.assertFalse(any("--replicas=0" in j for j in joined))


class TestPhase2Hardening(unittest.TestCase):
    def _ok(self, args, timeout=60, require_identity=True):
        joined = " ".join(args)
        fragments = {"runAsNonRoot":"true","allowPrivilegeEscalation":"false","capabilities.drop[0]":"ALL","readOnlyRootFilesystem":"true","seccompProfile.type":"RuntimeDefault"}
        for fragment, value in fragments.items():
            if fragment in joined: return 0, value
        if "deployment/secure-container-sandbox" in joined and "metadata.uid" in joined: return 0, "dep-uid-1"
        if "jsonpath={.metadata.uid}" in joined and "pod/" in joined: return 0, "pod-uid-123"
        if "ownerReferences[0].kind" in joined and "pod/" in joined: return 0, "ReplicaSet"
        if "ownerReferences[0].name" in joined and "pod/" in joined: return 0, "secure-container-sandbox-rs1"
        if "ownerReferences[0].uid" in joined and "pod/" in joined: return 0, "rs-uid-1"
        if "replicaset/secure-container-sandbox-rs1" in joined and "metadata.uid" in joined: return 0, "rs-uid-1"
        if "replicaset/secure-container-sandbox-rs1" in joined and "ownerReferences[0].kind" in joined: return 0, "Deployment"
        if "replicaset/secure-container-sandbox-rs1" in joined and "ownerReferences[0].name" in joined: return 0, "secure-container-sandbox"
        if "replicaset/secure-container-sandbox-rs1" in joined and "ownerReferences[0].uid" in joined: return 0, "dep-uid-1"
        if joined.endswith("-o json") and "pod/" in joined:
            return 0, json.dumps({"status":{"phase":"Running","containerStatuses":[{"name":"sandbox-app","containerID":"containerd://abc123"}]}})
        if "jsonpath={.status.phase}" in joined and "pod/" in joined: return 0, "Running"
        return 0, "unexpected"

    def _run(self, alert, tmp, kubectl_side_effect=None, dry_run=False, cutover=True):
        log_path = Path(tmp) / "inc.jsonl"
        cutover_path = Path(tmp) / "cutover.json"
        cutover_path.write_text(json.dumps({"cutover_time": "2026-01-01T00:00:00Z"}), encoding="utf-8")
        env = {"RESPONSE_CUTOVER_FILE": str(cutover_path), "RESPONSE_HEALTH_RETRIES": "1", "RESPONSE_HEALTH_RETRY_DELAY_SECONDS": "0"} if cutover else {}
        with mock.patch.object(response, "kubectl", side_effect=kubectl_side_effect or self._ok) as mk, \
                mock.patch.object(response.subprocess, "run") as mrun, \
                mock.patch.dict(os.environ, env, clear=False):
            mrun.return_value = mock.Mock(returncode=0, stdout='{"status":"healthy"}', stderr="")
            code, incident = execute_response(alert, dry_run, log_path)
        return code, incident, mk

    def test_phase2_missing_scope_rejected(self):
        alert = {**SANDBOX_ALERT}
        alert.pop("namespace", None)
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(alert, tmp)
        self.assertEqual(incident["result"], "skipped_out_of_scope")

    def test_phase2_missing_container_name_rejected(self):
        alert = {**SANDBOX_ALERT}
        alert.pop("container_name", None)
        alert["container"] = ""
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(alert, tmp)
        self.assertEqual(incident["result"], "skipped_stale_or_invalid_target")
        self.assertTrue(any("missing_container_name" in s.get("detail","") for s in incident["steps"]))

    def test_phase2_invalid_pod_phase_rejected(self):
        def bad_phase(args, timeout=60, require_identity=True):
            joined = " ".join(args)
            if "jsonpath={.status.phase}" in joined and "pod/" in joined:
                return 0, "ok"
            return self._ok(args, timeout, require_identity)
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(SANDBOX_ALERT, tmp, kubectl_side_effect=bad_phase)
        self.assertEqual(incident["result"], "skipped_stale_or_invalid_target")
        self.assertTrue(any("pod_not_running" in s.get("detail","") for s in incident["steps"]))

    def test_ownership_uid_mismatch_rejected(self):
        def bad_uid(args, timeout=60, require_identity=True):
            joined = " ".join(args)
            if "replicaset/secure-container-sandbox-rs1" in joined and "ownerReferences[0].uid" in joined:
                return 0, "wrong-dep-uid"
            return self._ok(args, timeout, require_identity)
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(SANDBOX_ALERT, tmp, kubectl_side_effect=bad_uid)
        self.assertEqual(incident["result"], "skipped_stale_or_invalid_target")
        self.assertTrue(any("deployment_uid_mismatch" in s.get("detail","") for s in incident["steps"]))

    def test_container_id_mismatch_rejected(self):
        def bad_container(args, timeout=60, require_identity=True):
            joined = " ".join(args)
            if joined.endswith("-o json") and "pod/" in joined:
                return 0, json.dumps({"status":{"phase":"Running","containerStatuses":[{"name":"sandbox-app","containerID":"containerd://other"}]}})
            return self._ok(args, timeout, require_identity)
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(SANDBOX_ALERT, tmp, kubectl_side_effect=bad_container)
        self.assertEqual(incident["result"], "skipped_stale_or_invalid_target")
        self.assertTrue(any("container_id_mismatch" in s.get("detail","") for s in incident["steps"]))

    def test_stale_alert_rejected(self):
        old = {**SANDBOX_ALERT, "time": "2020-01-01T00:00:00Z"}
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(old, tmp)
        self.assertEqual(incident["result"], "skipped_stale_or_invalid_target")
        self.assertTrue(any("stale_alert_time" in s.get("detail","") for s in incident["steps"]))

    def test_missing_cutover_rejected_for_phase2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(SANDBOX_ALERT, tmp, cutover=False)
        self.assertEqual(incident["result"], "skipped_stale_or_invalid_target")
        self.assertTrue(any("missing_or_invalid_cutover_checkpoint" in s.get("detail","") for s in incident["steps"]))

    def test_dry_run_is_read_only_and_planned(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, incident, mk = self._run(SANDBOX_ALERT, tmp, dry_run=True)
        self.assertEqual(code, 1)
        self.assertEqual(incident["result"], "dry_run_planned")
        self.assertTrue(incident["dry_run"])
        calls = [" ".join(c.args[0]) for c in mk.call_args_list]
        self.assertFalse(any("--replicas=" in c for c in calls))
        self.assertFalse(any(" rollout " in f" {c} " and "status" in c for c in calls))
        self.assertFalse(any(" delete " in f" {c} " for c in calls))
        self.assertTrue(any(s["step"] == "target_validation" and s["status"] == "ok" for s in incident["steps"]))
