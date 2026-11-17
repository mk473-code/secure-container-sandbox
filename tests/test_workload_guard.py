"""Tests for unauthorized-deployment detection (security/workload_guard.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from security import workload_guard  # noqa: E402

ALLOW = {"allowed_namespaces": ["secure-container-sandbox", "monitoring"],
         "allowed_images": ["secure-container-sandbox", "falco"],
         "allowed_workloads": [{"namespace": "other", "name": "known-job"}]}


def _dep(ns, name, images):
    return {"namespace": ns, "name": name, "images": images}


class EvaluateTest(unittest.TestCase):
    def test_clean_fleet_passes(self):
        deps = [_dep("secure-container-sandbox", "app",
                     ["secure-container-sandbox:v1"]),
                _dep("monitoring", "falco", ["falco:latest"])]
        self.assertEqual(workload_guard.evaluate(deps, ALLOW), [])

    def test_unknown_namespace_and_image_flagged_with_reasons(self):
        deps = [_dep("default", "crypto", ["crypto-miner:latest"])]
        v = workload_guard.evaluate(deps, ALLOW)
        self.assertEqual(len(v), 1)
        self.assertEqual(len(v[0]["reasons"]), 2)
        self.assertIn("namespace", v[0]["reasons"][0])
        self.assertIn("crypto-miner", v[0]["reasons"][1])

    def test_image_prefix_with_tag_allowed_exact_family_only(self):
        deps = [_dep("monitoring", "x", ["falco:1.2.3"])]
        self.assertEqual(workload_guard.evaluate(deps, ALLOW), [])
        deps = [_dep("monitoring", "x", ["falco-evil:1"])]
        self.assertEqual(len(workload_guard.evaluate(deps, ALLOW)), 1)

    def test_explicit_workload_exception(self):
        deps = [_dep("other", "known-job", ["custom:1"])]
        self.assertEqual(workload_guard.evaluate(deps, ALLOW), [])

    def test_kubectl_export_shape_loads(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "s.json"
            p.write_text(json.dumps({"items": [{
                "metadata": {"namespace": "default", "name": "bad"},
                "spec": {"template": {"spec": {
                    "containers": [{"image": "nginx:latest"}]}}}}]}))
            deps = workload_guard.load_state(p)
            self.assertEqual(deps, [{"namespace": "default", "name": "bad",
                                     "images": ["nginx:latest"]}])

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            s = Path(td) / "s.json"
            a = Path(td) / "a.json"
            s.write_text(json.dumps({"items": []}))
            a.write_text(json.dumps(ALLOW))
            self.assertEqual(workload_guard.main(
                ["--state", str(s), "--allowlist", str(a)]), 0)


if __name__ == "__main__":
    unittest.main()
