"""Tests for RBAC on the Phase 2 API (app/rbac.py + api_phase2 hook).

Proves: disabled-by-default keeps the API open; enabled config requires
a valid token; plaintext tokens never appear in config; unknown roles
fail closed; an unreadable enabled config denies rather than opens.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.api_phase2 as api_phase2  # noqa: E402
from app import rbac  # noqa: E402


class RbacUnitTest(unittest.TestCase):
    def test_absent_config_is_disabled(self):
        cfg = rbac.RbacConfig("/nonexistent/rbac.json")
        self.assertFalse(cfg.enabled)
        self.assertIsNone(rbac.check_request(cfg, {}))

    def test_hash_token_is_sha256(self):
        import hashlib
        self.assertEqual(rbac.hash_token("secret"),
                         hashlib.sha256(b"secret").hexdigest())

    def test_unreadable_enabled_config_denies(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rbac.json"
            p.write_text("{ not json", encoding="utf-8")
            cfg = rbac.RbacConfig(p)
            self.assertTrue(cfg.enabled)
            denied = rbac.check_request(cfg, {rbac.TOKEN_HEADER: "x"})
            self.assertEqual(denied[0], 403)

    def test_unknown_role_denied(self):
        cfg = rbac.RbacConfig("/nonexistent")
        cfg.enabled = True
        cfg.tokens = {rbac.hash_token("tok"): "superadmin"}
        denied = rbac.check_request(cfg, {rbac.TOKEN_HEADER: "tok"})
        self.assertEqual(denied[0], 403)

    def test_viewer_token_allowed(self):
        cfg = rbac.RbacConfig("/nonexistent")
        cfg.enabled = True
        cfg.tokens = {rbac.hash_token("tok"): "viewer"}
        self.assertIsNone(
            rbac.check_request(cfg, {rbac.TOKEN_HEADER: "tok"}))
        denied = rbac.check_request(cfg, {rbac.TOKEN_HEADER: "wrong"})
        self.assertEqual(denied[0], 401)
        denied = rbac.check_request(cfg, {})
        self.assertEqual(denied[0], 401)


class RbacApiTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.config = root / "rbac.json"
        from flask import Flask
        self.flask_app = Flask(__name__)
        api_phase2.register_phase2_api(self.flask_app)
        self.client = self.flask_app.test_client()
        self._patch = mock.patch.object(api_phase2, "RBAC_CONFIG",
                                        self.config)
        self._patch.start()

    def tearDown(self):
        self._patch.stop()
        self._tmp.cleanup()

    def test_no_config_means_open(self):
        resp = self.client.get("/api/phase2/live-status")
        self.assertEqual(resp.status_code, 200)

    def test_enabled_config_requires_token(self):
        self.config.write_text(json.dumps(
            {"enabled": True,
             "tokens": {rbac.hash_token("good"): "viewer"}}))
        self.assertEqual(self.client.get("/api/phase2/audit").status_code,
                         401)
        self.assertEqual(self.client.get(
            "/api/phase2/audit",
            headers={rbac.TOKEN_HEADER: "bad"}).status_code, 401)
        self.assertEqual(self.client.get(
            "/api/phase2/audit",
            headers={rbac.TOKEN_HEADER: "good"}).status_code, 200)

    def test_disabled_config_stays_open(self):
        self.config.write_text(json.dumps(
            {"enabled": False, "tokens": {}}))
        self.assertEqual(self.client.get("/api/phase2/audit").status_code,
                         200)


if __name__ == "__main__":
    unittest.main()
