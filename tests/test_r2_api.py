"""API authentication, authorization, SSRF/path and redaction tests."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

from app.api import _reset_rate_limits
from app.app import create_app

ACCOUNT = "0123456789abcdef0123456789abcdef"
ENDPOINT = "https://{}.r2.cloudflarestorage.com".format(ACCOUNT)
TOKEN = "r2-api-test-token"


class R2ApiTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.app = create_app()
        self.client = self.app.test_client()
        _reset_rate_limits()
        self.env = {
            "SCS_ADMIN_TOKEN": TOKEN,
            "SCS_R2_STATE_DIR": self._tmp.name,
            "SCS_R2_ENABLED": "0",
        }

    def tearDown(self):
        _reset_rate_limits()
        self._tmp.cleanup()

    def _get(self, path, token=None):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        return self.client.get(path, headers=headers)

    def _post(self, path, body=None, token=None):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        return self.client.post(path, json=body or {}, headers=headers)

    # ---------------- open status endpoints ----------------
    def test_status_is_readable_without_token(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/status")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["state"], "disabled")
        self.assertFalse(data["integration"]["enabled"])
        self.assertFalse(data["integration"]["configured"])

    def test_stats_is_readable_without_token(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/stats")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        for key in ("metrics", "scheduler", "categories", "local"):
            self.assertIn(key, data)

    def test_health_reports_disabled_without_claiming_online(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["connection"]["state"], "disabled")

    # ---------------- protected reads ----------------
    def test_objects_requires_token(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/objects")
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.get_json()["error"], "unauthorized")

    def test_pending_requires_token(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/pending")
        self.assertEqual(resp.status_code, 401)

    def test_download_requires_token(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/download?key=secure-container-sandbox/x")
        self.assertEqual(resp.status_code, 401)

    def test_objects_with_token_returns_ledger_inventory(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/objects", token=TOKEN)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["source"], "ledger")
        self.assertEqual(data["objects"], [])

    def test_pending_with_token_is_empty_and_honest(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get("/api/r2/pending", token=TOKEN)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["pending_count"], 0)
        self.assertEqual(data["failed_count"], 0)

    # ---------------- path and key safety ----------------
    def test_download_rejects_traversal_keys(self):
        for key in ("../../etc/passwd", "/etc/passwd", "..%2fsecret",
                    "secure/../../secret", "a b"):
            with mock.patch.dict(os.environ, self.env, clear=False):
                resp = self._get("/api/r2/download?key=" + key, token=TOKEN)
            self.assertEqual(resp.status_code, 400, key)

    def test_download_valid_key_with_disabled_integration_is_503(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._get(
                "/api/r2/download?key=secure-container-sandbox/evidence/x.jsonl",
                token=TOKEN)
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(resp.get_json()["error"], "not_configured")

    # ---------------- sync ----------------
    def test_sync_requires_token(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._post("/api/r2/sync", {"mode": "full"})
        self.assertEqual(resp.status_code, 401)

    def test_sync_rejects_invalid_mode(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._post("/api/r2/sync", {"mode": "delete-all"},
                              token=TOKEN)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()["error"], "invalid_mode")

    def test_sync_disabled_is_honest_503(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            resp = self._post("/api/r2/sync", {"mode": "full"}, token=TOKEN)
        self.assertEqual(resp.status_code, 503)
        data = resp.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "disabled")

    # ---------------- SSRF / endpoint hardening ----------------
    def test_custom_endpoint_is_not_reported_as_configured(self):
        env = dict(self.env)
        env.update({
            "SCS_R2_ENABLED": "1",
            "R2_ENDPOINT": "https://169.254.169.254",
            "R2_ACCESS_KEY_ID": "AKIAR2TESTACCESSKEY",
            "R2_SECRET_ACCESS_KEY": "r2-test-secret-value-0123456789",
        })
        with mock.patch.dict(os.environ, env, clear=False):
            resp = self._get("/api/r2/status")
        data = resp.get_json()
        self.assertFalse(data["integration"]["configured"])
        self.assertEqual(data["state"], "unconfigured")
        self.assertIn("endpoint_not_cloudflare_r2",
                      data["integration"]["problems"])

    def test_http_endpoint_is_reported_as_problem(self):
        env = dict(self.env)
        env.update({
            "SCS_R2_ENABLED": "1",
            "R2_ENDPOINT": "http://{}.r2.cloudflarestorage.com".format(ACCOUNT),
            "R2_ACCESS_KEY_ID": "AKIAR2TESTACCESSKEY",
            "R2_SECRET_ACCESS_KEY": "r2-test-secret-value-0123456789",
        })
        with mock.patch.dict(os.environ, env, clear=False):
            resp = self._get("/api/r2/status")
        data = resp.get_json()
        self.assertIn("endpoint_not_https", data["integration"]["problems"])

    # ---------------- credential redaction ----------------
    def test_status_never_returns_credentials(self):
        secret = "sentinel-r2-secret-value-0123456789"
        access = "AKIAR2SENTINELACCESS"
        env = dict(self.env)
        env.update({
            "SCS_R2_ENABLED": "1",
            "R2_ENDPOINT": ENDPOINT,
            "R2_ACCESS_KEY_ID": access,
            "R2_SECRET_ACCESS_KEY": secret,
        })
        with mock.patch.dict(os.environ, env, clear=False):
            responses = [
                self._get("/api/r2/status"),
                self._get("/api/r2/stats"),
            ]
        text = json.dumps([r.get_json() for r in responses])
        self.assertNotIn(secret, text)
        self.assertNotIn(access, text)
        self.assertNotIn("sentinel", text.lower())

    def test_sync_result_never_returns_credentials(self):
        secret = "sentinel-r2-secret-value-0123456789"
        env = dict(self.env)
        env.update({
            "SCS_R2_ENABLED": "1",
            "R2_ENDPOINT": ENDPOINT,
            "R2_ACCESS_KEY_ID": "AKIAR2TESTACCESSKEY",
            "R2_SECRET_ACCESS_KEY": secret,
        })
        with mock.patch.dict(os.environ, env, clear=False):
            resp = self._post("/api/r2/sync", {"mode": "full"}, token=TOKEN)
        text = json.dumps(resp.get_json())
        self.assertNotIn(secret, text)
        self.assertNotIn("sentinel", text.lower())

    # ---------------- rate limiting still applies ----------------
    def test_protected_inventory_consumes_rate_limit(self):
        env = dict(self.env)
        env.update({"SCS_RATE_LIMIT_READS": "1",
                    "SCS_RATE_LIMIT_WRITES": "1"})
        with mock.patch.dict(os.environ, env, clear=False):
            first = self._get("/api/r2/objects", token=TOKEN)
            second = self._get("/api/r2/objects", token=TOKEN)
        self.assertIn(first.status_code, (200, 429))
        if first.status_code == 200:
            self.assertEqual(second.status_code, 429)


if __name__ == "__main__":
    unittest.main()
