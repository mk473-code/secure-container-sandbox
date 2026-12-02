"""Automated tests for the Phase 1 read-only dashboard API (app/api.py).

Uses Python's standard-library ``unittest`` (no extra dependencies), the
same convention as the existing test suite. Run with:

    PYTHONPATH=. python -m unittest discover -s tests -v

Coverage:
    - every /api/* endpoint responds correctly (200 / 400 / 503 paths)
    - missing log files behave gracefully
    - malformed / non-JSON JSONL records are skipped, never raised
    - query parameters (limit, severity) are validated
    - secrets (credentials, tokens, kubeconfig) are never returned
    - the endpoints never trigger Module 5 (response) behaviour
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app.api as api_module
from app.app import create_app


def _record(severity, rule, **extra):
    rec = {"time": "2026-08-28T08:40:00.000000000Z", "rule": rule,
           "severity": severity}
    rec.update(extra)
    return rec


VALID_ALERT = _record("CRITICAL", "Sandbox Shell Spawned",
                      container="secure-container-sandbox")
VALID_INCIDENT = _record("CRITICAL", "Sandbox Shell Spawned",
                         result="response_complete",
                         response_action="isolate_and_replace")


class ApiReadOnlyTestCase(unittest.TestCase):
    """Runs against a real Flask app with the API blueprint registered.

    get_sandbox_status() and the module-level log paths are stubbed and
    redirected to a throwaway directory so tests run without a cluster or
    touching real artifacts.
    """

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()
        self.client.testing = True
        self._tmp = tempfile.TemporaryDirectory()
        self._tmp_path = Path(self._tmp.name)

        self._sandbox_patch = mock.patch.object(
            api_module, "get_sandbox_status",
            return_value={"available": False,
                          "namespace": "secure-container-sandbox",
                          "deployment": "secure-container-sandbox",
                          "reason": "cluster_unreachable"})
        self._sandbox_patch.start()

        self._router = mock.patch.object(
            api_module, "ALERT_LOG", self._tmp_path / "alert-log.jsonl")
        self._router_inc = mock.patch.object(
            api_module, "INCIDENT_LOG", self._tmp_path / "incident-log.jsonl")
        self._router.start()
        self._router_inc.start()

        self._security_scan_patch = mock.patch.object(
            api_module, "SECURITY_SCAN_REPORT",
            self._tmp_path / "vulnerability-report.json")
        self._security_scan_patch.start()

        self._ai_analysis_patch = mock.patch.object(
            api_module, "AI_ANALYSIS_LOG",
            self._tmp_path / "analysis-log.jsonl")
        self._ai_analysis_patch.start()

        self._ai_reports_patch = mock.patch.object(
            api_module, "AI_REPORTS_DIR",
            self._tmp_path / "reports")
        self._ai_reports_patch.start()

    def tearDown(self):
        self._router_inc.stop()
        self._router.stop()
        self._sandbox_patch.stop()
        self._security_scan_patch.stop()
        self._ai_analysis_patch.stop()
        self._ai_reports_patch.stop()
        self._tmp.cleanup()

    def _write(self, name, lines):
        (self._tmp_path / name).write_text(
            "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    # ---------------- /api/health -------------
    def test_health_ok(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "healthy")

    # ---------------- /api/modules -------------
    def test_modules_ok(self):
        resp = self.client.get("/api/modules")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual({m["id"] for m in data["modules"]},
                         {1, 2, 3, 4, 5, 6, 7})

    def test_modules_never_claim_running_without_proof(self):
        resp = self.client.get("/api/modules")
        for m in resp.get_json()["modules"]:
            self.assertIn(m["status"], ("implemented", "missing"))

    # ---------------- /api/sandbox (no cluster) -------------
    def test_sandbox_unavailable_without_cluster(self):
        resp = self.client.get("/api/sandbox")
        self.assertEqual(resp.status_code, 503)
        data = resp.get_json()
        self.assertFalse(data["available"])
        self.assertIn("reason", data)

    def test_sandbox_never_exposes_kubeconfig(self):
        resp = self.client.get("/api/sandbox")
        text = resp.get_data(as_text=True)
        self.assertNotIn("kubeconfig", text)
        self.assertNotIn(".kube", text)

    # ---------------- /api/detections -------------
    def test_detections_missing_log(self):
        resp = self.client.get("/api/detections")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertFalse(data["available"])
        self.assertEqual(data["records"], [])

    def test_detections_reads_valid_log(self):
        self._write("alert-log.jsonl", [json.dumps(VALID_ALERT)])
        data = self.client.get("/api/detections").get_json()
        self.assertTrue(data["available"])
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["records"][0]["rule"], "Sandbox Shell Spawned")

    def test_detections_malformed_records_skipped(self):
        self._write("alert-log.jsonl", [
            json.dumps(VALID_ALERT),
            "{not valid json",
            "just a banner line",
            "[]",  # valid JSON but not a dict
            json.dumps(VALID_ALERT),
        ])
        data = self.client.get("/api/detections").get_json()
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["skipped_invalid"], 3)

    def test_detections_limit_enforced(self):
        self._write("alert-log.jsonl",
                    [json.dumps(_record("WARNING", "rule-{0}".format(i),
                                        container="c")) for i in range(10)])
        data = self.client.get("/api/detections?limit=3").get_json()
        self.assertEqual(data["count"], 3)

    def test_detections_bad_limit(self):
        for bad in ("abc", "0", "99999"):
            resp = self.client.get("/api/detections?limit={0}".format(bad))
            self.assertEqual(resp.status_code, 400)

    def test_detections_severity_filter(self):
        self._write("alert-log.jsonl", [
            json.dumps(_record("WARNING", "Warn", container="c")),
            json.dumps(_record("CRITICAL", "Crit", container="c")),
        ])
        data = self.client.get(
            "/api/detections?severity=CRITICAL").get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["records"][0]["severity"], "CRITICAL")

    def test_detections_bad_severity(self):
        resp = self.client.get("/api/detections?severity=nonsense")
        self.assertEqual(resp.status_code, 400)

    # ---------------- /api/incidents -------------
    def test_incidents_missing_log(self):
        resp = self.client.get("/api/incidents")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.get_json()["available"])

    def test_incidents_reads_valid_log(self):
        self._write("incident-log.jsonl", [json.dumps(VALID_INCIDENT)])
        data = self.client.get("/api/incidents").get_json()
        self.assertTrue(data["available"])
        self.assertEqual(data["count"], 1)

    def test_incidents_does_not_trigger_module5(self):
        # The log must be unchanged by the read, and Module 5's
        # execute_response must never be invoked by this endpoint.
        import monitoring.response as response_mod
        with mock.patch.object(response_mod, "execute_response") as exec_patch:
            self._write("incident-log.jsonl", [json.dumps(VALID_INCIDENT)])
            before = (self._tmp_path / "incident-log.jsonl").read_text("utf-8")
            resp = self.client.get("/api/incidents")
            after = (self._tmp_path / "incident-log.jsonl").read_text("utf-8")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(before, after)
            exec_patch.assert_not_called()

    def test_incidents_malformed_skipped(self):
        self._write("incident-log.jsonl",
                    ["{broken", json.dumps(VALID_INCIDENT)])
        data = self.client.get("/api/incidents").get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["skipped_invalid"], 1)

    # ---------------- /api/config -------------
    def test_config_ok(self):
        resp = self.client.get("/api/config")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertTrue(data["capabilities"]["read_status"])
        self.assertFalse(data["capabilities"]["trigger_response"])
        self.assertFalse(data["capabilities"]["trigger_scan"])
        self.assertFalse(data["capabilities"]["trigger_ai"])

    def test_config_never_exposes_secrets_env(self):
        # Even if the process environment holds credential-shaped variable
        # names, they must not leak into the response.
        with mock.patch.dict(os.environ, {
            "AWS_SECRET_ACCESS_KEY": "supersecretvalue",
            "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE",
            "KUBECONFIG": "/secret/kubeconfig",
        }):
            resp = self.client.get("/api/config")
        text = json.dumps(resp.get_json())
        for banned in ("supersecretvalue", "AKIAEXAMPLE",
                       "/secret/kubeconfig", "aws_secret_access_key"):
            self.assertNotIn(banned, text)

    # ---------------- /api/security/scan -------------
    def test_security_scan_report_exists(self):
        report = {"ArtifactName": "secure-container-sandbox:v1",
                  "Results": []}
        self._write("vulnerability-report.json",
                    [json.dumps(report)])
        data = self.client.get("/api/security/scan").get_json()
        self.assertTrue(data["ok"])
        self.assertTrue(data["available"])
        self.assertIsNotNone(data["report"])
        self.assertEqual(data["report"]["ArtifactName"],
                         "secure-container-sandbox:v1")

    def test_security_scan_missing_report(self):
        data = self.client.get("/api/security/scan").get_json()
        self.assertTrue(data["ok"])
        self.assertFalse(data["available"])
        self.assertEqual(data["error"], "report_not_found")
        self.assertIsNone(data["report"])

    def test_security_scan_malformed_json(self):
        self._write("vulnerability-report.json", ["{not valid json"])
        data = self.client.get("/api/security/scan").get_json()
        self.assertTrue(data["ok"])
        self.assertFalse(data["available"])
        self.assertEqual(data["error"], "report_unreadable")
        self.assertIsNone(data["report"])

    # ---------------- /api/ai/analysis -------------
    def test_ai_analysis_empty_log(self):
        data = self.client.get("/api/ai/analysis").get_json()
        self.assertTrue(data["ok"])
        self.assertFalse(data["available"])
        self.assertEqual(data["records"], [])
        self.assertTrue(data["advisory_only"])

    def test_ai_analysis_valid_records(self):
        rec = _record("WARNING", "Sandbox Unexpected Binary",
                      container="secure-container-sandbox")
        self._write("analysis-log.jsonl", [json.dumps(rec)])
        data = self.client.get("/api/ai/analysis").get_json()
        self.assertTrue(data["ok"])
        self.assertTrue(data["available"])
        self.assertEqual(data["count"], 1)
        self.assertTrue(data["advisory_only"])
        self.assertEqual(data["records"][0]["rule"],
                         "Sandbox Unexpected Binary")

    def test_ai_analysis_malformed_lines_skipped(self):
        self._write("analysis-log.jsonl", [
            "{broken",
            json.dumps(_record("NOTICE", "Rule", container="c")),
            "not json",
        ])
        data = self.client.get("/api/ai/analysis").get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["skipped_invalid"], 2)

    # ---------------- /api/ai/reports -------------
    def test_ai_reports_empty_directory(self):
        data = self.client.get("/api/ai/reports").get_json()
        self.assertTrue(data["ok"])
        self.assertFalse(data["available"])
        self.assertEqual(data["reports"], [])

    def test_ai_reports_with_files(self):
        (self._tmp_path / "reports").mkdir(parents=True, exist_ok=True)
        (self._tmp_path / "reports" / "analysis-2026-08-29.md") \
            .write_text("# Report", encoding="utf-8")
        (self._tmp_path / "reports" / "analysis-2026-08-30.md") \
            .write_text("# Report 2", encoding="utf-8")
        data = self.client.get("/api/ai/reports").get_json()
        self.assertTrue(data["ok"])
        self.assertTrue(data["available"])
        self.assertEqual(len(data["reports"]), 2)
        names = [r["name"] for r in data["reports"]]
        self.assertIn("analysis-2026-08-29.md", names)
        self.assertIn("analysis-2026-08-30.md", names)

    # ---------------- secrets not exposed by new endpoints -------------
    def test_new_endpoints_never_expose_secrets(self):
        with mock.patch.dict(os.environ, {
            "AWS_SECRET_ACCESS_KEY": "supersecretvalue",
            "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE",
            "KUBECONFIG": "/secret/kubeconfig",
        }):
            for endpoint in ("/api/security/scan", "/api/ai/analysis",
                             "/api/ai/reports"):
                resp = self.client.get(endpoint)
                text = resp.get_data(as_text=True)
                for banned in ("supersecretvalue", "AKIAEXAMPLE",
                               "/secret/kubeconfig",
                               "aws_secret_access_key"):
                    self.assertNotIn(banned, text,
                                     msg="secret leaked in " + endpoint)

    # ---------------- CORS -------------
    def test_cors_disabled_by_default(self):
        resp = self.client.get("/api/health",
                               headers={"Origin": "https://evil.example"})
        self.assertNotIn("Access-Control-Allow-Origin", resp.headers)

    def test_cors_exact_origin_enabled(self):
        with mock.patch.dict(os.environ,
                             {"SCS_CORS_ORIGINS": "https://good.example"}):
            resp = self.client.get(
                "/api/health", headers={"Origin": "https://good.example"})
            self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"),
                             "https://good.example")
            resp = self.client.get(
                "/api/health", headers={"Origin": "https://evil.example"})
            self.assertNotIn("Access-Control-Allow-Origin", resp.headers)


class HardeningTestCase(unittest.TestCase):
    """Phase 7 hardening tests: bearer-token auth, rate limiting, exact-origin
    CORS, and structured access logging. Self-contained - no live cluster, no
    remote services, no secrets, and rate-limit buckets are reset between tests.
    """

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()
        self.client.testing = True
        api_module._reset_rate_limits()

    def tearDown(self):
        api_module._reset_rate_limits()

    # ---------------- Authentication ----------------
    def test_mutating_requires_token(self):
        with mock.patch.dict(os.environ, {"SCS_ADMIN_TOKEN": "sekret"}):
            resp = self.client.post("/api/security/scan",
                                    json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.get_json()["error"], "unauthorized")

    def test_mutating_rejects_wrong_token(self):
        with mock.patch.dict(os.environ, {"SCS_ADMIN_TOKEN": "sekret"}):
            resp = self.client.post(
                "/api/security/scan", json={"image": "secure-container-sandbox:v1"},
                headers={"Authorization": "Bearer wrong-token"})
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.get_json()["error"], "unauthorized")

    def test_mutating_fails_closed_when_unconfigured(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            resp = self.client.post("/api/security/scan",
                                    json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(resp.get_json()["error"], "auth_not_configured")

    def test_scan_requires_token(self):
        with mock.patch.dict(os.environ, {"SCS_ADMIN_TOKEN": "sekret"}):
            resp = self.client.post("/api/security/scan",
                                    json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 401)

    def test_read_only_endpoint_open_without_token(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)

    def test_valid_token_allows_mutation(self):
        with mock.patch.dict(os.environ, {"SCS_ADMIN_TOKEN": "sekret"}), \
                mock.patch.object(api_module, "run_trivy_scan",
                                  return_value=(0, '{"Results": []}', "")):
            resp = self.client.post(
                "/api/security/scan", json={"image": "secure-container-sandbox:v1"},
                headers={"Authorization": "Bearer sekret"})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json()["ok"])

# ---------------- Rate limiting ----------------
    def test_rate_limit_reads_429(self):
        with mock.patch.dict(os.environ, {"SCS_RATE_LIMIT_READS": "2"}):
            for _ in range(2):
                r = self.client.get(
                    "/api/health", environ_base={"REMOTE_ADDR": "10.99.99.99"})
                self.assertEqual(r.status_code, 200)
            r = self.client.get(
                "/api/health", environ_base={"REMOTE_ADDR": "10.99.99.99"})
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.get_json()["error"], "rate_limited")
        # 429 responses must tell a legitimate client when the window resets
        # so it can back off cleanly instead of retrying immediately.
        self.assertIn("Retry-After", r.headers)

    def test_dashboard_read_burst_not_rejected(self):
        """Reproduces the dashboard's normal traffic pattern: each page load
        fires one concurrent burst of every read-only GET endpoint, and a
        manual Refresh repeats it. Under the default limits none of these
        requests may ever be rejected with 429 (regression test for the
        dashboard showing 'Backend Unavailable' / HTTP 429 on load).
        Mutating endpoints keep their separate, stricter budget.
        """
        dashboard_gets = [
            "/api/config", "/api/health", "/api/modules", "/api/sandbox",
            "/api/detections", "/api/incidents",
            "/api/security/scan", "/api/ai/analysis", "/api/ai/reports",
        ]
        # Default limits (no env override): initial load + two manual
        # refreshes back to back, exactly as the dashboard issues them.
        for _ in range(3):
            for p in dashboard_gets:
                r = self.client.get(
                    p, environ_base={"REMOTE_ADDR": "10.66.66.66"})
                if p == "/api/sandbox":
                    # 503 is the honest, documented degraded state when no
                    # Kubernetes cluster is reachable (cluster_unreachable);
                    # it is a legitimate response, never a rate-limit reject.
                    self.assertIn(r.status_code, (200, 503), p)
                    self.assertNotEqual(r.get_json().get("error"),
                                        "rate_limited", p)
                else:
                    self.assertEqual(
                        r.status_code, 200,
                        "dashboard GET %s was rate limited" % p)
        # The separate write budget is untouched: POST /api/security/scan
        # without a token is still rejected on auth, not silently allowed.
        with mock.patch.dict(os.environ, {"SCS_ADMIN_TOKEN": "sekret"}):
            r = self.client.post("/api/security/scan",
                                 json={"image": "secure-container-sandbox:v1"},
                                 environ_base={"REMOTE_ADDR": "10.66.66.66"})
        self.assertEqual(r.status_code, 401)

    def test_rate_limit_scoped_by_token(self):
        with mock.patch.dict(os.environ, {"SCS_RATE_LIMIT_READS": "2"}):
            headers = {"Authorization": "Bearer rate-tok-1"}
            for _ in range(2):
                self.assertEqual(self.client.get(
                    "/api/health", headers=headers,
                    environ_base={"REMOTE_ADDR": "10.77.77.77"})
                    .status_code, 200)
            # Third call for that token exceeds the per-token limit.
            self.assertEqual(self.client.get(
                "/api/health", headers=headers,
                environ_base={"REMOTE_ADDR": "10.77.77.77"})
                .status_code, 429)
            # An unrelated client (different IP, no token) is unaffected.
            self.assertEqual(self.client.get(
                "/api/health", environ_base={"REMOTE_ADDR": "10.88.88.88"})
                .status_code, 200)

    def test_rate_limit_bucket_memory_is_bounded(self):
        """Unique bearer tokens cannot grow the bucket map without bound."""
        with mock.patch.dict(os.environ, {"SCS_RATE_LIMIT_READS": "1000"}), \
                mock.patch.object(api_module, "RATE_LIMIT_MAX_BUCKETS", 8):
            for i in range(60):
                self.client.get(
                    "/api/health",
                    headers={"Authorization": "Bearer flood-token-%d" % i},
                    environ_base={"REMOTE_ADDR": "10.1.2.3"})
            self.assertLessEqual(len(api_module.RATE_LIMIT_BUCKETS), 8)
            # Keys are digests: the raw credential is never retained.
            self.assertFalse(any("flood-token" in key
                                 for key in api_module.RATE_LIMIT_BUCKETS))

    # ---------------- Exact-origin CORS ----------------
    def test_cors_loopback_disabled_by_default(self):
        env = {k: v for k, v in os.environ.items()
               if k != "SCS_CORS_DEV_LOOPBACK"}
        env["SCS_CORS_ORIGINS"] = ""
        with mock.patch.dict(os.environ, env, clear=True):
            resp = self.client.options(
                "/api/health", headers={"Origin": "http://localhost:5500"})
        self.assertEqual(resp.status_code, 204)
        self.assertNotIn("Access-Control-Allow-Origin", resp.headers)

    def test_cors_loopback_opt_in(self):
        with mock.patch.dict(os.environ, {"SCS_CORS_DEV_LOOPBACK": "1",
                                          "SCS_CORS_ORIGINS": ""}):
            resp = self.client.options(
                "/api/health", headers={"Origin": "http://localhost:5500"})
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"),
                         "http://localhost:5500")

    def test_cors_preflight_allowed(self):
        with mock.patch.dict(os.environ,
                             {"SCS_CORS_ORIGINS": "https://good.example"}):
            resp = self.client.options(
                "/api/security/scan",
                headers={"Origin": "https://good.example",
                         "Access-Control-Request-Method": "POST"})
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"),
                         "https://good.example")
        self.assertIn("POST", resp.headers.get(
            "Access-Control-Allow-Methods", ""))
        self.assertIn("Content-Type", resp.headers.get(
            "Access-Control-Allow-Headers", ""))

    def test_cors_preflight_disallowed(self):
        with mock.patch.dict(os.environ,
                             {"SCS_CORS_ORIGINS": "https://good.example"}):
            resp = self.client.options(
                "/api/security/scan", headers={"Origin": "https://evil.example"})
        self.assertEqual(resp.status_code, 204)
        self.assertNotIn("Access-Control-Allow-Origin", resp.headers)

    def test_cors_exact_origin_never_wildcard(self):
        with mock.patch.dict(os.environ,
                             {"SCS_CORS_ORIGINS": "https://good.example"}), \
                mock.patch.object(api_module, "run_trivy_scan",
                                  return_value=(0, '{"Results": []}', "")), \
                mock.patch.dict(os.environ, {"SCS_ADMIN_TOKEN": "t"}):
            resp = self.client.post(
                "/api/security/scan", json={"image": "secure-container-sandbox:v1"},
                headers={"Origin": "https://good.example",
                         "Authorization": "Bearer t"})
        self.assertEqual(resp.status_code, 200)
        acao = resp.headers.get("Access-Control-Allow-Origin")
        self.assertEqual(acao, "https://good.example")
        self.assertNotEqual(acao, "*")

    # ---------------- Structured access logging ----------------
    def test_access_log_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            logp = os.path.join(tmp, "access.jsonl")
            with mock.patch.dict(os.environ, {"SCS_ACCESS_LOG": logp}):
                self.client.get("/api/health")
            with open(logp, encoding="utf-8") as fh:
                rec = json.loads(fh.read().splitlines()[0])
        self.assertEqual(rec["method"], "GET")
        self.assertEqual(rec["path"], "/api/health")
        self.assertEqual(rec["status"], 200)
        self.assertIn("duration_ms", rec)
        self.assertIn("client", rec)
        self.assertIn("ts", rec)

    def test_access_log_marks_anonymous_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            logp = os.path.join(tmp, "access.jsonl")
            with mock.patch.dict(os.environ, {"SCS_ACCESS_LOG": logp}):
                self.client.get("/api/health")
            with open(logp, encoding="utf-8") as fh:
                rec = json.loads(fh.read().splitlines()[0])
        self.assertFalse(rec["auth"])

    def test_access_log_never_logs_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            logp = os.path.join(tmp, "access.jsonl")
            with mock.patch.dict(os.environ, {"SCS_ACCESS_LOG": logp}):
                self.client.post(
                    "/api/security/scan", json={"image": "secure-container-sandbox:v1"},
                    headers={"Authorization": "Bearer super-secret-token"})
            with open(logp, encoding="utf-8") as fh:
                text = fh.read()
        self.assertNotIn("super-secret-token", text)
        self.assertNotIn("authorization", text.lower())

class KubeApiFallbackTestCase(unittest.TestCase):
    """Read-only ServiceAccount fallback for the optional sandbox diagnostic."""

    def test_deployment_call_is_translated_to_read_only_api(self):
        payload = {"spec": {"replicas": 1}}
        with mock.patch.object(api_module, "_kube_api_get",
                               return_value=(payload, None)) as get:
            out, err = api_module._read_kube_api(
                ["get", "deployment", "secure-container-sandbox",
                 "-n", "secure-container-sandbox", "-o", "json"], 5)
        self.assertIsNone(err)
        self.assertEqual(json.loads(out), payload)
        self.assertIn("/apis/apps/v1/namespaces/secure-container-sandbox/"
                      "deployments/secure-container-sandbox", get.call_args[0][0])

    def test_pods_call_is_translated_to_read_only_api(self):
        with mock.patch.object(api_module, "_kube_api_get",
                               return_value=({"items": []}, None)) as get:
            out, err = api_module._read_kube_api(
                ["get", "pods", "-n", "secure-container-sandbox", "-o", "json"], 5)
        self.assertIsNone(err)
        self.assertEqual(json.loads(out), {"items": []})
        self.assertIn("/api/v1/namespaces/secure-container-sandbox/pods",
                      get.call_args[0][0])

    def test_unsupported_calls_fail_closed(self):
        out, err = api_module._read_kube_api(["delete", "pod", "x"], 5)
        self.assertIsNone(out)
        self.assertEqual(err, "kubectl_not_available")


if __name__ == "__main__":
    unittest.main()
