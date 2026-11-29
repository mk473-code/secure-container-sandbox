"""
Tests for the Module 2 security gate logic.

Tests use Python's standard-library unittest framework (no extra
dependencies). Run with:

    PYTHONPATH=. python -m unittest discover -s tests -v

Two test classes:
  - SecurityGateLogicTestCase : fast unit tests with synthetic reports
  - SecurityGateIntegrationTestCase : real Trivy scans (requires Docker)
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from security.gate import (
    DEFAULT_IMAGE,
    TRIVY_IMAGE,
    VULNERABILITY_SEVERITY_THRESHOLD,
    evaluate_report,
    evaluate_report_file,
    run_trivy_scan,
    save_report,
)

import app.api as api_module
import app.app as app_module


class SecurityGateLogicTestCase(unittest.TestCase):
    """Unit tests for gate evaluation logic using synthetic Trivy reports.

    These tests are fast and require no Docker. They demonstrate both
    the PASS path (no HIGH/CRITICAL vulns) and the BLOCK path
    (HIGH/CRITICAL vulns present) in a safe, controlled manner.
    """

    def test_severity_threshold_is_high_and_critical(self):
        """Verify the project policy uses HIGH and CRITICAL as the threshold."""
        self.assertEqual(
            set(VULNERABILITY_SEVERITY_THRESHOLD), {"HIGH", "CRITICAL"}
        )

    def test_gate_passes_no_vulnerabilities(self):
        """Gate should pass when no vulnerabilities are reported at all."""
        report = {"Results": []}
        result = evaluate_report(report)
        self.assertTrue(result["pass"])
        self.assertEqual(result["total_vulns"], 0)
        self.assertEqual(result["all_vulns_count"], 0)

    def test_gate_blocks_high_vulnerability(self):
        """Gate should fail when a HIGH vulnerability is present."""
        report = {
            "Results": [
                {
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-HIGH-001",
                            "Severity": "HIGH",
                            "Title": "Test HIGH vulnerability",
                            "PkgName": "test-pkg",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "2.0.0",
                        }
                    ]
                }
            ]
        }
        result = evaluate_report(report)
        self.assertFalse(result["pass"])
        self.assertEqual(result["total_vulns"], 1)
        self.assertEqual(result["by_severity"]["HIGH"], 1)

    def test_gate_blocks_critical_vulnerability(self):
        """Gate should fail when a CRITICAL vulnerability is present."""
        report = {
            "Results": [
                {
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-CRIT-001",
                            "Severity": "CRITICAL",
                            "Title": "Test CRITICAL vulnerability",
                            "PkgName": "test-pkg",
                            "InstalledVersion": "1.0.0",
                        }
                    ]
                }
            ]
        }
        result = evaluate_report(report)
        self.assertFalse(result["pass"])
        self.assertEqual(result["total_vulns"], 1)
        self.assertEqual(result["by_severity"]["CRITICAL"], 1)

    def test_gate_passes_low_and_medium_only(self):
        """Gate should pass when only LOW/MEDIUM are present (below threshold)."""
        report = {
            "Results": [
                {
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2023-LOW-001", "Severity": "LOW", "Title": "Low"},
                        {"VulnerabilityID": "CVE-2023-MED-001", "Severity": "MEDIUM", "Title": "Medium"},
                        {"VulnerabilityID": "CVE-2023-UNK-001", "Severity": "UNKNOWN", "Title": "Unknown"},
                    ]
                }
            ]
        }
        result = evaluate_report(report)
        self.assertTrue(result["pass"])
        self.assertEqual(result["total_vulns"], 0)
        self.assertEqual(result["all_vulns_count"], 3)

    def test_gate_blocks_mixed_severities(self):
        """Gate should fail when HIGH is present alongside LOW/MEDIUM."""
        report = {
            "Results": [
                {
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2023-LOW-001", "Severity": "LOW", "Title": "Low"},
                        {"VulnerabilityID": "CVE-2023-HIGH-001", "Severity": "HIGH", "Title": "High"},
                        {"VulnerabilityID": "CVE-2023-MED-001", "Severity": "MEDIUM", "Title": "Medium"},
                    ]
                }
            ]
        }
        result = evaluate_report(report)
        self.assertFalse(result["pass"])
        self.assertEqual(result["total_vulns"], 1)
        self.assertEqual(result["all_vulns_count"], 3)
        self.assertEqual(result["by_severity"]["HIGH"], 1)

    def test_save_and_evaluate_report_file(self):
        """Test save_report + evaluate_report_file round-trip with CRITICAL vuln."""
        report = {
            "Results": [
                {
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-CRIT-002",
                            "Severity": "CRITICAL",
                            "Title": "Critical test vuln",
                            "PkgName": "test-pkg",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "2.0.0",
                        }
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = os.path.join(tmpdir, "report.json")
            json_str = json.dumps(report)
            save_report(json_str, report_path)
            self.assertTrue(os.path.exists(report_path))
            result = evaluate_report_file(report_path)
            self.assertFalse(result["pass"])
            self.assertEqual(result["total_vulns"], 1)



class SecurityGateIntegrationTestCase(unittest.TestCase):
    """Integration tests that run the actual Trivy scanner.

    These tests require Docker and the image named by ``DEFAULT_IMAGE``
    (``secure-container-sandbox:v5``). They are skipped if Docker or the
    image is unavailable.
    """

    @classmethod
    def setUpClass(cls):
        """Check if Docker is available."""
        try:
            subprocess.run(["docker", "info"], capture_output=True, timeout=10)
            cls.docker_available = True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            cls.docker_available = False

    def _image_exists(self, image_ref):
        result = subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
            capture_output=True, text=True,
        )
        return image_ref in result.stdout

    def test_docker_is_available(self):
        """Verify Docker daemon is reachable."""
        if not self.docker_available:
            self.skipTest("Docker is not available")
        self.assertTrue(True)

    def test_trivy_image_available(self):
        """Verify the official Trivy container image is present."""
        if not self.docker_available:
            self.skipTest("Docker is not available")
        self.assertTrue(self._image_exists(TRIVY_IMAGE))

    def test_project_image_available(self):
        """Verify the Module 1 image exists."""
        if not self.docker_available:
            self.skipTest("Docker is not available")
        self.assertTrue(self._image_exists(DEFAULT_IMAGE))

    def test_real_scan_produces_valid_report(self):
        """Run a real Trivy scan and verify the JSON report is valid."""
        if not self.docker_available:
            self.skipTest("Docker is not available")
        if not self._image_exists(DEFAULT_IMAGE):
            self.skipTest(f"{DEFAULT_IMAGE} not built")
        exit_code, json_output, stderr_log = run_trivy_scan(
            image=DEFAULT_IMAGE,
            severity=["CRITICAL", "HIGH"],
        )
        self.assertIn(exit_code, [0, 1])
        self.assertTrue(json_output.strip())
        report = json.loads(json_output)
        self.assertIn("Results", report)

    def test_real_image_has_high_or_critical_vulns(self):
        """The current image has HIGH vulns — gate blocks (exit code 1).

        This demonstrates the BLOCK path with a real scan. If the image
        is later fixed to remove all HIGH/CRITICAL vulns, update this
        test accordingly.
        """
        if not self.docker_available:
            self.skipTest("Docker is not available")
        if not self._image_exists(DEFAULT_IMAGE):
            self.skipTest(f"{DEFAULT_IMAGE} not built")
        exit_code, json_output, stderr_log = run_trivy_scan(
            image=DEFAULT_IMAGE,
            severity=["CRITICAL", "HIGH"],
        )
        self.assertEqual(exit_code, 1)
        report = json.loads(json_output)
        result = evaluate_report(report)
        self.assertFalse(result["pass"])
        self.assertGreater(result["total_vulns"], 0)

    def test_synthetic_pass_demonstrates_gate_logic(self):
        """Demonstrate the PASS path via synthetic report (controlled test).

        Rather than claiming blocking is proven, this test shows the gate
        logic can correctly distinguish pass from fail using synthetic data
        — without weakening the real security policy.
        """
        clean_report = {"Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-2023-LOW-001", "Severity": "LOW", "Title": "Low"}
        ]}]}
        self.assertTrue(evaluate_report(clean_report)["pass"])

        blocked_report = {"Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-2023-HIGH-001", "Severity": "HIGH", "Title": "High"}
        ]}]}
        self.assertFalse(evaluate_report(blocked_report)["pass"])


class SecurityScanAPITestCase(unittest.TestCase):
    """Focused unit tests for POST /api/security/scan using mocks.

    These tests do not require Docker or Trivy. They mock run_trivy_scan
    and evaluate_report to exercise the API endpoint logic directly.
    """

    def setUp(self):
        self.app = app_module.app.test_client()
        self.app.testing = True
        # Phase 7: mutating endpoints require a bearer token; configure the
        # admin token and authenticate the POST helper.
        self._token = patch.dict(os.environ,
                                 {"SCS_ADMIN_TOKEN": "test-admin-token"})
        self._token.start()
        api_module._reset_rate_limits()

    def tearDown(self):
        api_module._reset_rate_limits()
        self._token.stop()

    def _post(self, path, **kw):
        """POST /api/security/scan with the valid admin bearer token."""
        headers = dict(kw.pop("headers", {}))
        headers["Authorization"] = "Bearer test-admin-token"
        return self.app.post(path, headers=headers, **kw)

    @patch("app.api.run_trivy_scan")
    @patch("app.api.evaluate_report")
    def test_valid_image_pass(self, mock_evaluate, mock_scan):
        """Valid image with no HIGH/CRITICAL vulns returns PASS."""
        mock_scan.return_value = (0, '{"Results": []}', "")
        mock_evaluate.return_value = {
            "pass": True, "total_vulns": 0, "all_vulns_count": 0,
            "by_severity": {}, "details": [],
        }
        resp = self._post("/api/security/scan",
                             json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["result"], "PASS")
        self.assertEqual(data["total_vulns"], 0)

    @patch("app.api.run_trivy_scan")
    @patch("app.api.evaluate_report")
    def test_valid_image_block(self, mock_evaluate, mock_scan):
        """Valid image with HIGH/CRITICAL vulns returns BLOCK."""
        mock_scan.return_value = (1, '{"Results": [{"Vulnerabilities": ['
                                     '{"VulnerabilityID": "CVE-2023-HIGH-001",'
                                     ' "Severity": "HIGH"}]}]}', "")
        mock_evaluate.return_value = {
            "pass": False, "total_vulns": 1, "all_vulns_count": 1,
            "by_severity": {"HIGH": 1}, "details": [],
        }
        resp = self._post("/api/security/scan",
                             json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["result"], "BLOCK")
        self.assertEqual(data["total_vulns"], 1)

    def test_missing_image_400(self):
        """Missing image field returns 400."""
        resp = self._post("/api/security/scan", json={})
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertFalse(data["ok"])
        self.assertIn("image", data["error"].lower())

    def test_invalid_image_400(self):
        """Invalid image reference returns 400."""
        resp = self._post("/api/security/scan",
                             json={"image": "invalid; rm -rf /"})
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertFalse(data["ok"])

    def test_shell_metacharacters_400(self):
        """Shell metacharacters in image reference return 400."""
        for bad in ["foo$(whoami)", "foo`id`", "foo|cat", "foo&",
                     "foo\nrm", "foo\"drop", "foo'drop"]:
            resp = self._post("/api/security/scan", json={"image": bad})
            self.assertEqual(resp.status_code, 400,
                             f"Expected 400 for {bad!r}")

    @patch("app.api.run_trivy_scan")
    def test_docker_missing_503(self, mock_scan):
        """FileNotFoundError from run_trivy_scan returns 503."""
        mock_scan.side_effect = FileNotFoundError("docker not found")
        resp = self._post("/api/security/scan",
                             json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 503)
        data = resp.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "dependency_unavailable")

    @patch("app.api.run_trivy_scan")
    def test_timeout_504(self, mock_scan):
        """subprocess.TimeoutExpired returns 504."""
        mock_scan.side_effect = subprocess.TimeoutExpired(
            cmd=["docker"], timeout=300)
        resp = self._post("/api/security/scan",
                             json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 504)
        data = resp.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "scan_timeout")

    @patch("app.api.run_trivy_scan")
    def test_scan_failure_502(self, mock_scan):
        """Non-success exit code with no JSON output returns 502."""
        mock_scan.return_value = (2, "", "some error")
        resp = self._post("/api/security/scan",
                             json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 502)
        data = resp.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "scan_failed")

    @patch("app.api.run_trivy_scan")
    def test_malformed_result_502(self, mock_scan):
        """Malformed JSON output returns 502."""
        mock_scan.return_value = (0, "not valid json {{{", "")
        resp = self._post("/api/security/scan",
                             json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 502)
        data = resp.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "malformed_scan_result")

    @patch("app.api.run_trivy_scan")
    @patch("app.api.evaluate_report")
    def test_no_secret_leakage(self, mock_evaluate, mock_scan):
        """Response must not contain secrets, env vars, or kubeconfig paths."""
        mock_scan.return_value = (0, '{"Results": []}', "")
        mock_evaluate.return_value = {
            "pass": True, "total_vulns": 0, "all_vulns_count": 0,
            "by_severity": {}, "details": [],
        }
        resp = self._post("/api/security/scan",
                             json={"image": "secure-container-sandbox:v1"})
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        for secret in ["AWS", "KUBECONFIG", "SECRET", "CREDENTIAL",
                        ".env", "password", "token", "api_key"]:
            self.assertNotIn(secret, body,
                             f"Secret leakage detected: {secret}")

class TrivyNetworkOptionsTestCase(unittest.TestCase):
    """Blocked-DNS support. No Docker or Trivy needed."""

    def setUp(self):
        for k in ("SCS_TRIVY_DNS", "SCS_TRIVY_DB_REPOSITORY", "SCS_TRIVY_SKIP_DB_UPDATE"):
            os.environ.pop(k, None)

    def test_defaults_add_nothing(self):
        from security import gate
        self.assertEqual(gate.trivy_network_options(), ([], []))

    def test_dns_repo_and_skip_flags(self):
        from security import gate
        docker_args, trivy_args = gate.trivy_network_options(
            dns="1.1.1.1", db_repository="ghcr.io/aquasecurity/trivy-db", skip_db_update=True)
        self.assertEqual(docker_args, ["--dns", "1.1.1.1"])
        self.assertEqual(trivy_args, ["--db-repository", "ghcr.io/aquasecurity/trivy-db", "--skip-db-update"])

    def test_environment_defaults(self):
        from security import gate
        os.environ["SCS_TRIVY_DNS"] = "8.8.8.8"
        os.environ["SCS_TRIVY_SKIP_DB_UPDATE"] = "1"
        try:
            self.assertEqual(gate.trivy_network_options(), (["--dns", "8.8.8.8"], ["--skip-db-update"]))
        finally:
            os.environ.pop("SCS_TRIVY_DNS"); os.environ.pop("SCS_TRIVY_SKIP_DB_UPDATE")

    def test_rejects_unsafe_values(self):
        from security import gate
        with self.assertRaises(ValueError):
            gate.trivy_network_options(dns="1.1.1.1; rm -rf /")
        with self.assertRaises(ValueError):
            gate.trivy_network_options(db_repository="x y;z")

    def test_detects_db_download_failure(self):
        from security import gate
        self.assertTrue(gate.is_db_download_failure("dial tcp: lookup mirror.gcr.io: no such host"))
        self.assertFalse(gate.is_db_download_failure("1 vulnerability found"))

    def test_scan_command_carries_options(self):
        from security import gate
        captured = {}

        def fake_run(cmd, **kw):
            captured["cmd"] = cmd
            class R:
                returncode = 2
                stdout = ""
                stderr = "no such host"
            return R()
        with patch.object(gate.subprocess, "run", fake_run):
            code, out, err = gate.run_trivy_scan("img:1", dns="1.1.1.1", skip_db_update=True)
        cmd = captured["cmd"]
        self.assertEqual(code, 2)
        self.assertEqual(cmd[cmd.index("--dns") + 1], "1.1.1.1")
        self.assertIn("--skip-db-update", cmd)
        self.assertLess(cmd.index("--dns"), cmd.index(gate.TRIVY_IMAGE))
        self.assertLess(cmd.index(gate.TRIVY_IMAGE), cmd.index("--skip-db-update"))

    def test_main_reports_scan_not_performed_on_scanner_error(self):
        import io, contextlib, tempfile
        from security import gate
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(gate, "run_trivy_scan", lambda **kw: (2, "", "db_download_timeout: no such host")), \
                patch.object(sys, "argv", ["gate", "--report-dir", tmp]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = gate.main()
        self.assertEqual(code, 2)
        self.assertIn("SCAN NOT PERFORMED", buf.getvalue())
        self.assertIn("--dns", buf.getvalue())



if __name__ == "__main__":
    unittest.main()
