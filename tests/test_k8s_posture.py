"""Tests for the Layer 3 Kubernetes posture assessment
(security/k8s_posture.py).

Both directions are covered: the repository's real k8s/ manifests must
pass, and deliberately weakened manifests must fail the matching rule.
No cluster is required; manifests are parsed from disk.
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from security import k8s_posture  # noqa: E402

REPO_K8S = Path(__file__).resolve().parents[1] / "k8s"


def _copy_manifests(dst: Path) -> None:
    for f in REPO_K8S.glob("*.yaml"):
        shutil.copy(f, dst / f.name)


def _assess(tmp: str) -> dict:
    return k8s_posture.assess(Path(tmp))


class TestRealManifestsPass(unittest.TestCase):
    def test_repo_manifests_pass_all_critical_high(self):
        report = k8s_posture.assess(REPO_K8S)
        self.assertEqual(report["failed_checks"], [], report)
        self.assertTrue(report["passed"])

    def test_repo_deployment_checks_all_pass(self):
        report = k8s_posture.assess(REPO_K8S)
        self.assertTrue(report["deployment"]["available"])
        for name, check in report["deployment"]["checks"].items():
            self.assertTrue(check["passed"], f"{name}: {check['detail']}")


class _BrokenBase(unittest.TestCase):
    """Copy the real manifests, then break one property."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        _copy_manifests(self.dir)

    def tearDown(self):
        self._tmp.cleanup()

    def _rewrite(self, name: str, old: str, new: str) -> None:
        path = self.dir / name
        text = path.read_text(encoding="utf-8")
        assert old in text, f"{old!r} not in {name}"
        path.write_text(text.replace(old, new), encoding="utf-8")


class TestNamespaceRules(_BrokenBase):
    def test_missing_restricted_label_fails(self):
        self._rewrite("namespace.yaml",
                      "pod-security.kubernetes.io/enforce: restricted",
                      "pod-security.kubernetes.io/enforce: baseline")
        report = _assess(str(self.dir))
        self.assertIn("namespace_pod_security", report["failed_checks"])
        self.assertFalse(report["passed"])


class TestDeploymentRules(_BrokenBase):
    def test_root_user_fails(self):
        self._rewrite("deployment.yaml", "runAsUser: 100", "runAsUser: 0")
        report = _assess(str(self.dir))
        self.assertIn("deployment.run_as_non_root", report["failed_checks"])

    def test_privilege_escalation_fails(self):
        self._rewrite("deployment.yaml",
                      "allowPrivilegeEscalation: false",
                      "allowPrivilegeEscalation: true")
        report = _assess(str(self.dir))
        self.assertIn("deployment.no_privilege_escalation",
                      report["failed_checks"])

    def test_writable_root_fs_fails(self):
        self._rewrite("deployment.yaml",
                      "readOnlyRootFilesystem: true",
                      "readOnlyRootFilesystem: false")
        report = _assess(str(self.dir))
        self.assertIn("deployment.read_only_root_fs",
                      report["failed_checks"])

    def test_missing_capability_drop_fails(self):
        self._rewrite("deployment.yaml",
                      "capabilities:\n              drop:\n"
                      "                - ALL",
                      "capabilities:\n              add:\n"
                      "                - SYS_ADMIN")
        report = _assess(str(self.dir))
        self.assertIn("deployment.drop_all_capabilities",
                      report["failed_checks"])

    def test_missing_seccomp_fails(self):
        self._rewrite("deployment.yaml",
                      "seccompProfile:\n          type: RuntimeDefault\n",
                      "")
        report = _assess(str(self.dir))
        self.assertIn("deployment.seccomp_runtime_default",
                      report["failed_checks"])

    def test_host_path_volume_fails(self):
        path = self.dir / "deployment.yaml"
        text = path.read_text(encoding="utf-8")
        text += ("\n        - name: docker-sock\n"
                 "          hostPath:\n"
                 "            path: /var/run/docker.sock\n")
        # Indent into the volumes list: append after existing volumes block.
        path.write_text(text, encoding="utf-8")
        docs = k8s_posture.load_manifests(self.dir)
        result = k8s_posture.check_deployment(docs)
        self.assertIn("no_host_path_volumes",
                      [n for n, c in result["checks"].items()
                       if not c["passed"]])


class TestRbacRules(_BrokenBase):
    def test_write_verb_fails(self):
        self._rewrite("rbac.yaml", 'verbs: ["get", "list"]',
                      'verbs: ["get", "list", "delete"]')
        report = _assess(str(self.dir))
        self.assertIn("rbac_least_privilege", report["failed_checks"])

    def test_wildcard_verb_fails(self):
        self._rewrite("rbac.yaml", 'verbs: ["get", "list"]',
                      'verbs: ["*"]')
        report = _assess(str(self.dir))
        self.assertIn("rbac_least_privilege", report["failed_checks"])

    def test_wildcard_resource_fails(self):
        self._rewrite("rbac.yaml", 'resources: ["pods"]',
                      'resources: ["*"]')
        report = _assess(str(self.dir))
        self.assertIn("rbac_least_privilege", report["failed_checks"])


class TestNetworkPolicyRules(_BrokenBase):
    def test_missing_default_deny_fails(self):
        (self.dir / "network-policy.yaml").write_text(
            "apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n  name: only-ingress\n"
            "spec:\n  podSelector: {}\n"
            "  policyTypes: [Ingress]\n"
            "  ingress:\n    - ports:\n        - port: 5000\n",
            encoding="utf-8")
        report = _assess(str(self.dir))
        self.assertIn("network_policies", report["failed_checks"])

    def test_no_network_policy_fails(self):
        (self.dir / "network-policy.yaml").unlink()
        report = _assess(str(self.dir))
        self.assertIn("network_policies", report["failed_checks"])


class TestServiceRules(_BrokenBase):
    def test_nodeport_fails(self):
        self._rewrite("service.yaml", "type: LoadBalancer",
                      "type: NodePort")
        report = _assess(str(self.dir))
        self.assertIn("service_exposure", report["failed_checks"])


class TestLoading(unittest.TestCase):
    def test_load_manifests_reads_all_documents(self):
        docs = k8s_posture.load_manifests(REPO_K8S)
        kinds = {d["kind"] for d in docs}
        self.assertIn("Namespace", kinds)
        self.assertIn("Deployment", kinds)
        self.assertIn("Service", kinds)
        self.assertIn("Role", kinds)
        self.assertIn("ClusterRole", kinds)
        self.assertIn("NetworkPolicy", kinds)
        # Multi-document files (rbac.yaml, network-policy.yaml) fully read.
        self.assertGreaterEqual(
            len([d for d in docs if d["kind"] == "NetworkPolicy"]), 2)

    def test_empty_directory_fails_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = k8s_posture.assess(Path(tmp))
            self.assertFalse(report["passed"])
            self.assertIn("namespace_pod_security", report["failed_checks"])
            self.assertIn("rbac_least_privilege", report["failed_checks"])
            self.assertIn("network_policies", report["failed_checks"])
            self.assertIn("deployment", report["failed_checks"])


if __name__ == "__main__":
    unittest.main()
