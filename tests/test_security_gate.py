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
import tempfile
import unittest

from security.gate import (
    DEFAULT_IMAGE,
    VULNERABILITY_SEVERITY_THRESHOLD,
    evaluate_report,
    evaluate_report_file,
    run_trivy_scan,
    save_report,
)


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

    These tests require Docker and the secure-container-sandbox:v1 image.
    They are skipped if Docker or the image is unavailable.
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
        self.assertTrue(self._image_exists("aquasec/trivy:latest"))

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



if __name__ == "__main__":
    unittest.main()

