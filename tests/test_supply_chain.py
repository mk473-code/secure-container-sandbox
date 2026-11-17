"""Tests for the Layer 1 supply-chain modules (supply_chain/).

All tests are stdlib-only and need no Docker, network or cluster; Docker
calls are mocked. Covers the stage 4 fixes: the secret scanner's broken
regexes (they could never match), the deterministic project SBOM, static
Dockerfile checks and the honest run-all summary.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from supply_chain import (  # noqa: E402
    dependency_scan,
    dockerfile_check,
    image_integrity,
    sbom,
    secret_scan,
)
from supply_chain.run_all import run_all_checks  # noqa: E402


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class TestSecretScanPatterns(unittest.TestCase):
    """Regression: patterns with double-escaped classes never matched."""

    def _find(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            f = _write(Path(tmp), "config.py", text)
            return secret_scan.scan_file(f, Path(tmp))

    def test_password_assignment_is_found(self):
        findings = self._find('DB_PASSWORD = "supersecretvalue123"')  # secret-scan: ignore
        self.assertTrue(any(f["pattern_name"] == "Password"
                            for f in findings), findings)

    def test_api_key_is_found(self):
        findings = self._find('api_key: "abc123XYZlongkeyvalue"')  # secret-scan: ignore
        self.assertTrue(any(f["pattern_name"] == "API Key"
                            for f in findings), findings)

    def test_bearer_token_is_found(self):
        findings = self._find("Authorization: Bearer abcdef1234567890token")  # secret-scan: ignore
        self.assertTrue(any(f["pattern_name"] == "Bearer token"
                            for f in findings), findings)

    def test_aws_access_key_is_critical(self):
        findings = self._find("key = AKIAIOSFODNN7EXAMPLE")
        # Contains 'example' -> treated as placeholder documentation.
        self.assertFalse(any(f["pattern_name"] == "AWS Access Key ID"
                             for f in findings), findings)
        real = self._find("key = AKIAIOSFODNN7REALKEY")  # secret-scan: ignore
        self.assertTrue(any(f["pattern_name"] == "AWS Access Key ID"
                            and f["severity"] == "CRITICAL"
                            for f in real), real)

    def test_private_key_block_is_critical(self):
        findings = self._find("-----BEGIN RSA PRIVATE KEY-----")  # secret-scan: ignore
        self.assertTrue(any(f["pattern_name"] == "Private key block"
                            and f["severity"] == "CRITICAL"
                            for f in findings), findings)

    def test_placeholders_are_skipped(self):
        findings = self._find('password = "changeme-placeholder"')
        self.assertEqual(findings, [])

    def test_matches_are_redacted(self):
        findings = self._find('DB_PASSWORD = "supersecretvalue123"')  # secret-scan: ignore
        for f in findings:
            self.assertNotIn("supersecretvalue123", f["matched"])


    def test_ignore_marker_skips_line(self):
        findings = self._find(
            'password = "supersecretvalue123"  # secret-scan: ignore')
        self.assertEqual(findings, [])

    def test_file_outside_root_is_scanned(self):
        # scan_file must not raise ValueError for paths outside the root.
        with tempfile.TemporaryDirectory() as tmp1, \
                tempfile.TemporaryDirectory() as tmp2:
            f = _write(Path(tmp1), "x.txt", 'password = "supersecretvalue123"')  # secret-scan: ignore
            findings = secret_scan.scan_file(f, Path(tmp2))
            self.assertTrue(findings)


class TestSecretScanRepository(unittest.TestCase):
    def test_scan_repository_finds_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "app/config.py", 'token = "abcdef1234567890secret"')  # secret-scan: ignore
            _write(root, "clean.py", "x = 1")
            _write(root, ".git/ignored.py", 'password = "supersecretvalue1"')  # secret-scan: ignore
            report = secret_scan.scan_repository(root)
            self.assertEqual(report["files_scanned"], 2)  # .git skipped
            self.assertGreaterEqual(report["total_findings"], 1)
            self.assertFalse(report["passed"])  # HIGH finding present

    def test_clean_repo_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(Path(tmp), "main.py", "print('hello')")
            report = secret_scan.scan_repository(Path(tmp))
            self.assertTrue(report["passed"])
            self.assertEqual(report["total_findings"], 0)


class TestSbom(unittest.TestCase):
    def test_requirements_become_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = _write(Path(tmp), "requirements.txt",
                         "# comment\nFlask==3.0.3\nrequests>=2.0\nnumpy\n")
            components = sbom.read_requirements(req)
            self.assertEqual([c["name"] for c in components],
                             ["Flask", "requests", "numpy"])
            self.assertEqual(components[0]["purl"], "pkg:pypi/Flask@3.0.3")
            self.assertEqual(components[1]["version"], "unpinned")
            self.assertEqual(components[1]["purl"], "pkg:pypi/requests")

    def test_project_sbom_is_deterministic_no_pip(self):
        # Default mode must not consult the environment: patch pip list to
        # explode; project SBOM must still work.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "requirements.txt", "Flask==3.0.3\n")
            out = root / "reports" / "sbom.json"
            with mock.patch.object(sbom, "list_python_packages",
                                   side_effect=AssertionError("pip called")):
                doc = sbom.generate_sbom(output_path=out,
                                         requirements_path=root
                                         / "requirements.txt")
            self.assertEqual(doc["component_count"], 1)
            self.assertEqual(doc["source"], "requirements.txt")
            self.assertTrue(out.exists())

    def test_installed_mode_adds_scope(self):
        fake = [{"name": "x", "version": "1.0", "type": "python",
                 "scope": "installed", "purl": "pkg:pypi/x@1.0"}]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "requirements.txt", "Flask==3.0.3\n")
            with mock.patch.object(sbom, "list_python_packages",
                                   return_value=fake):
                doc = sbom.generate_sbom(
                    output_path=root / "sbom.json",
                    include_installed=True,
                    requirements_path=root / "requirements.txt")
            self.assertEqual(doc["component_count"], 2)
            scopes = {c["scope"] for c in doc["components"]}
            self.assertEqual(scopes, {"declared", "installed"})

    def test_load_sbom_handles_missing_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(sbom.load_sbom(Path(tmp) / "nope.json"))
            bad = _write(Path(tmp), "bad.json", "not json{")
            self.assertIsNone(sbom.load_sbom(bad))
            arr = _write(Path(tmp), "arr.json", "[1, 2]")
            self.assertIsNone(sbom.load_sbom(arr))


class TestDependencyScan(unittest.TestCase):
    def test_requirement_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = _write(Path(tmp), "requirements.txt",
                         "# c\nFlask==3.0.3\nrequests>=2.0\nnumpy\n")
            deps = dependency_scan.read_requirements(req)
            self.assertEqual(len(deps), 3)
            self.assertEqual(deps[0]["pinned"], "true")
            self.assertEqual(deps[1]["pinned"], "false")
            self.assertEqual(deps[2]["version"], "unspecified")

    def test_unpinned_dependencies_are_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = _write(Path(tmp), "requirements.txt",
                         "Flask==3.0.3\nrequests>=2.0\n")
            with mock.patch.object(dependency_scan.subprocess, "run",
                                   side_effect=FileNotFoundError):
                report = dependency_scan.scan_dependencies(req)
            self.assertEqual(report["unpinned_dependencies"], 1)
            self.assertEqual(report["pinned_dependencies"], 1)
            self.assertFalse(report["safety_available"])
            self.assertEqual(report["findings"][0]["issue"],
                             "unpinned_dependency")
            # MEDIUM findings do not fail the scan.
            self.assertTrue(report["passed"])

    def test_safety_vulnerabilities_are_reported(self):
        payload = json.dumps([{"package": "flask", "severity": "HIGH",
                               "advisory": "demo", "id": "12345"}])
        with tempfile.TemporaryDirectory() as tmp:
            req = _write(Path(tmp), "requirements.txt", "Flask==3.0.3\n")
            proc = mock.Mock(returncode=0, stdout=payload)
            with mock.patch.object(dependency_scan.subprocess, "run",
                                   return_value=proc):
                report = dependency_scan.scan_dependencies(req)
            self.assertTrue(report["safety_available"])
            self.assertEqual(report["findings"][0]["issue"],
                             "known_vulnerability")
            self.assertFalse(report["passed"])  # HIGH severity fails


class TestDockerfileCheck(unittest.TestCase):
    def test_repo_dockerfile_passes(self):
        repo_dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile")
        report = dockerfile_check.check_dockerfile(repo_dockerfile)
        self.assertTrue(report["available"])
        self.assertTrue(report["checks"]["base_image_pinned"]["passed"],
                        report["checks"])
        self.assertTrue(report["checks"]["non_root_user"]["passed"],
                        report["checks"])
        self.assertTrue(report["checks"]["no_secrets_in_env_arg"]["passed"],
                        report["checks"])
        self.assertTrue(report["passed"], report["checks"])

    def test_insecure_dockerfile_fails(self):
        bad = "\n".join([
            "FROM ubuntu:latest",
            "ENV API_KEY=abcdef1234567890secretkey",  # secret-scan: ignore
            "USER root",
            "CMD [\"/bin/bash\"]",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            df = _write(Path(tmp), "Dockerfile", bad)
            report = dockerfile_check.check_dockerfile(df)
            self.assertFalse(report["checks"]["base_image_pinned"]["passed"])
            self.assertFalse(report["checks"]["non_root_user"]["passed"])
            self.assertFalse(
                report["checks"]["no_secrets_in_env_arg"]["passed"])
            self.assertFalse(report["passed"])

    def test_local_add_and_unverified_remote_add_flagged(self):
        text = "\n".join([
            "FROM python:3.11-slim",
            "ADD app/ /app/",
            "ADD https://example.com/tool /usr/local/bin/tool",
            "USER appuser",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            df = _write(Path(tmp), "Dockerfile", text)
            report = dockerfile_check.check_dockerfile(df)
            self.assertFalse(report["checks"]["copy_for_local_files"]
                             ["passed"])
            self.assertFalse(report["checks"]["remote_add_verified"]
                             ["passed"])
            # MEDIUM findings do not fail the overall check.
            self.assertTrue(report["passed"])

    def test_line_continuations_and_comments(self):
        text = "\\".join(["FROM python:3.11-slim\nRUN addgroup --system a ",
                          "  && adduser --system b\nUSER b\n"])
        with tempfile.TemporaryDirectory() as tmp:
            df = _write(Path(tmp), "Dockerfile", text)
            instructions = dockerfile_check.parse_instructions(
                df.read_text())
            keywords = [kw for _, kw, _ in instructions]
            self.assertEqual(keywords, ["FROM", "RUN", "USER"])

    def test_missing_dockerfile(self):
        report = dockerfile_check.check_dockerfile(
            Path("/nonexistent/Dockerfile"))
        self.assertFalse(report["available"])
        self.assertFalse(report["passed"])


class TestImageIntegrity(unittest.TestCase):
    INSPECT = json.dumps([{
        "Id": "sha256:abc",
        "RepoDigests": ["img@sha256:def"],
        "Size": 123,
        "Architecture": "amd64",
        "Os": "linux",
        "Created": "2026-01-01T00:00:00Z",
        "Config": {"User": "appuser", "Env": [], "ExposedPorts":
                   {"5000/tcp": {}}, "Volumes": {},
                   "Entrypoint": None, "Cmd": ["python", "app/app.py"]},
        "RootFS": {"Type": "layers", "Layers": ["a", "b"]},
    }])

    def test_security_checks_from_inspect(self):
        with mock.patch.object(image_integrity, "_docker",
                               return_value=(0, self.INSPECT, "")):
            report = image_integrity.check_image_security("img:test")
        self.assertTrue(report["available"])
        self.assertTrue(report["checks"]["non_root_user"]["passed"])
        self.assertTrue(report["passed"])

    def test_root_image_fails_non_root(self):
        data = json.loads(self.INSPECT)
        data[0]["Config"]["User"] = ""
        with mock.patch.object(image_integrity, "_docker",
                               return_value=(0, json.dumps(data), "")):
            report = image_integrity.check_image_security("img:test")
        self.assertFalse(report["checks"]["non_root_user"]["passed"])
        self.assertFalse(report["passed"])

    def test_unavailable_image_is_not_passed(self):
        with mock.patch.object(image_integrity, "_docker",
                               return_value=(1, "", "no such image")):
            report = image_integrity.check_image_security("img:missing")
        self.assertFalse(report["available"])
        self.assertFalse(report["passed"])


class TestRunAll(unittest.TestCase):
    def test_summary_is_honest_and_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            reports = Path(tmp) / "reports"
            _write(root, "requirements.txt", "Flask==3.0.3\n")
            _write(root, "Dockerfile",
                   "FROM python:3.11-slim\nUSER appuser\n"
                   "CMD [\"python\", \"app.py\"]\n")
            _write(root, "app/main.py", "print('ok')")
            summary = run_all_checks(project_root=root, reports_dir=reports)
            self.assertTrue((reports / "supply-chain-summary.json").exists())
            tools = summary["tools"]
            self.assertEqual(tools["sbom"]["status"], "passed")
            self.assertEqual(tools["secret_scan"]["status"], "passed")
            self.assertEqual(tools["dockerfile_check"]["status"], "passed")
            # No image given and no docker here: skipped, never passed.
            self.assertEqual(tools["image_integrity"]["status"], "skipped")
            self.assertIn("no image name given",
                          tools["image_integrity"]["detail"])
            self.assertTrue(summary["passed"])

    def test_secret_finding_fails_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            reports = Path(tmp) / "reports"
            _write(root, "requirements.txt", "Flask==3.0.3\n")
            _write(root, "Dockerfile",
                   "FROM python:3.11-slim\nUSER appuser\n")
            _write(root, "app/config.py", 'password = "supersecretvalue123"')  # secret-scan: ignore
            summary = run_all_checks(project_root=root, reports_dir=reports)
            self.assertEqual(summary["tools"]["secret_scan"]["status"],
                             "failed")
            self.assertFalse(summary["passed"])
            self.assertIn("secret_scan", summary["failed_tools"])


if __name__ == "__main__":
    unittest.main()
