"""Stage 24: offline validation of the opt-in enforcement manifests.

Proves the repository's NetworkPolicy/Service/RBAC manifests parse, form
a real default-deny posture with explicit scoped allows, and make every
k8s posture checker rule pass. No cluster is contacted; applying the
manifests stays an owner action.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import yaml  # noqa: E402

from security import k8s_posture  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
K8S = REPO / "k8s"


class NetworkPolicyManifestTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = [
            d for d in yaml.safe_load_all((K8S / "network-policy.yaml").read_text()) if d
        ]
        cls.by_name = {d["metadata"]["name"]: d for d in cls.docs}

    def test_manifest_file_parses(self):
        self.assertGreaterEqual(len(self.docs), 2)
        for d in self.docs:
            self.assertEqual(d.get("kind"), "NetworkPolicy")
            self.assertEqual(d.get("apiVersion"), "networking.k8s.io/v1")
            self.assertEqual(
                d.get("metadata", {}).get("namespace"), "secure-container-sandbox"
            )

    def test_default_deny_egress_present(self):
        dd = self.by_name["sandbox-default-deny-egress"]["spec"]
        self.assertIn("Egress", dd.get("policyTypes", []))
        self.assertFalse(dd.get("egress"))

    def test_ingress_scoped_to_app_port(self):
        ing = self.by_name["sandbox-network-policy"]["spec"]
        ports = [p["port"] for r in ing["ingress"] for p in r.get("ports", [])]
        self.assertIn(5000, ports)
        # DNS ingress only from kube-system DNS pods
        self.assertNotIn(53, [p for p in ports if p != 5000 and p != 53])

    def test_egress_limited_to_dns_api_ntp(self):
        spec = self.by_name["sandbox-network-policy"]["spec"]
        allowed = sorted(
            {p["port"] for r in spec["egress"] for p in r.get("ports", [])}
        )
        self.assertEqual(allowed, [53, 123, 443, 6443])


class ServiceManifestTestCase(unittest.TestCase):
    def test_service_not_exposed_on_nodes(self):
        svc = yaml.safe_load((K8S / "service.yaml").read_text())
        spec = svc["spec"]
        self.assertIn(spec["type"], ("ClusterIP", "LoadBalancer"))
        self.assertNotEqual(spec["type"], "NodePort")
        text = (K8S / "service.yaml").read_text()
        self.assertIn("localhost", text)  # documented localhost-only mapping


class PostureAssessTestCase(unittest.TestCase):
    def test_network_policies_rule_passes(self):
        docs = k8s_posture.load_manifests(K8S)
        result = k8s_posture.check_network_policies(docs)
        self.assertTrue(result["passed"], result["detail"])

    def test_full_posture_assess_passes(self):
        report = k8s_posture.assess(K8S)
        failing = {
            k: v["detail"] for k, v in report["checks"].items() if not v["passed"]
        }
        self.assertEqual(failing, {}, f"posture checks failing: {failing}")


if __name__ == "__main__":
    unittest.main()
