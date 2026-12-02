"""API-level tests for the Phase 2 SOC backend: auth, RBAC and real data."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("SCS_PHASE2_STATE_DIR", tempfile.mkdtemp(prefix="phase2-api-env-"))
os.environ.setdefault("SCS_PHASE2_SECRET_KEY", "unit-test-phase2-api-key")

from app.app import create_app
from phase2 import auth as auth_mod
from phase2 import api as phase2_api_mod


PASSWORD = "Str0ng!Passphrase123"


class Phase2ApiTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._env_root = tempfile.mkdtemp(prefix="phase2-api-env-")
        os.environ["SCS_PHASE2_STATE_DIR"] = cls._env_root
        os.environ["SCS_PHASE2_SECRET_KEY"] = "unit-test-phase2-api-key"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="phase2-api-test-")
        self.root = Path(self.tmp.name)
        self.store = auth_mod.AuthStore(self.tmp.name)
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["PHASE2_AUTH_STORE"] = self.store
        phase2_api_mod.PHASE2_STATE = self.root
        phase2_api_mod.CONCERN_LOG = self.root / "user-concerns.jsonl"
        phase2_api_mod.RECOVERY_DIR = self.root / "recovered"
        phase2_api_mod.REPORT_DIR = self.root / "reports"
        phase2_api_mod.RECOVERY_LOG = self.root / "recovery-history.jsonl"
        self.client = self.app.test_client()

        self.admin, self.admin_totp_secret = self.store.create_admin(
            "admin", "admin@example.test", PASSWORD)
        self.store.confirm_totp(self.admin["id"])
        self.admin_session = self.store.create_session(
            self.admin["id"], "admin-csrf", ip="127.0.0.1")
        self.admin_headers = {
            "Authorization": "Bearer " + self.admin_session["token"],
            "X-CSRF-Token": "admin-csrf",
        }

        self.user = self.store.register_user(
            "alice", "alice@example.test", PASSWORD)
        self.store.approve_user(self.user["id"])
        self.user_session = self.store.create_session(
            self.user["id"], "user-csrf", ip="127.0.0.1")
        self.user_headers = {
            "Authorization": "Bearer " + self.user_session["token"],
            "X-CSRF-Token": "user-csrf",
        }

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _get(self, path, headers=None):
        return self.client.get(path, headers=headers or {})

    def _post(self, path, payload, headers=None):
        return self.client.post(path, json=payload, headers=headers or {})

    def test_unauthenticated_access_is_denied(self):
        response = self._get("/api/phase2/overview")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["error"], "unauthorized")

    def test_user_without_permission_is_denied(self):
        response = self._get("/api/phase2/overview", self.user_headers)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["error"], "forbidden")

    def test_user_with_permission_sees_real_overview(self):
        self.store.set_permissions(self.user["id"], ["metrics:read"])
        response = self._get("/api/phase2/overview", self.user_headers)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()["data"]
        self.assertIn("risk_score", data)
        self.assertIn("scheduler", data)
        self.assertIn("r2_metrics", data)

    def test_user_can_submit_concern_but_not_admin_action(self):
        response = self._post("/api/phase2/incidents", {
            "concern": "Unusual shell activity in sandbox",
            "severity": "WARNING", "workload": "secure-container-sandbox"},
            self.user_headers)
        self.assertEqual(response.status_code, 201)
        self.assertTrue(phase2_api_mod.CONCERN_LOG.exists())
        denied = self._post("/api/phase2/r2", {"action": "full"},
                            self.user_headers)
        self.assertEqual(denied.status_code, 403)

    def test_admin_read_endpoints_return_real_data(self):
        paths = [
            "/api/phase2/risk", "/api/phase2/correlation",
            "/api/phase2/mitre", "/api/phase2/supply-chain",
            "/api/phase2/incidents", "/api/phase2/timeline",
            "/api/phase2/response", "/api/phase2/compliance",
            "/api/phase2/ai", "/api/phase2/evidence",
            "/api/phase2/r2", "/api/phase2/fim",
            "/api/phase2/audit", "/api/phase2/notifications",
            "/api/phase2/health", "/api/phase2/users",
            "/api/phase2/settings",
        ]
        for path in paths:
            with self.subTest(path=path):
                response = self._get(path, self.admin_headers)
                self.assertEqual(response.status_code, 200, path)
                self.assertTrue(response.get_json()["ok"], path)

    def test_admin_actions_are_real_and_bounded(self):
        plan = self._post("/api/phase2/response", {
            "action": "plan", "severity": "CRITICAL"}, self.admin_headers)
        self.assertEqual(plan.status_code, 200)
        self.assertFalse(plan.get_json()["data"]["executed"])

        baseline = self._post("/api/phase2/fim", {"action": "baseline"},
                              self.admin_headers)
        self.assertEqual(baseline.status_code, 200)
        check = self._post("/api/phase2/fim", {"action": "check"},
                           self.admin_headers)
        self.assertEqual(check.status_code, 200)

        verify = self._post("/api/phase2/audit", {"action": "verify"},
                            self.admin_headers)
        self.assertEqual(verify.status_code, 200)

        report = self._post("/api/phase2/reports", {"action": "generate"},
                            self.admin_headers)
        self.assertEqual(report.status_code, 200)
        names = [item for item in
                 report.get_json()["data"].values() if isinstance(item, str)]
        self.assertTrue(any(name and name.endswith(".pdf") for name in names))
        self.assertTrue(any(name and name.endswith(".json") for name in names))

        notification = self._post("/api/phase2/notifications",
                                  {"action": "test"}, self.admin_headers)
        self.assertEqual(notification.status_code, 200)
        self.assertIn("external_channels", notification.get_json()["data"])

    def test_profile_update_does_not_change_role(self):
        response = self._post("/api/phase2/settings", {
            "email": "alice.new@example.test",
            "display_name": "Alice"}, self.user_headers)
        self.assertEqual(response.status_code, 200)
        user = response.get_json()["data"]["user"]
        self.assertEqual(user["role"], "user")
        self.assertEqual(user["display_name"], "Alice")

    def test_csrf_is_required_for_writes(self):
        headers = dict(self.admin_headers)
        headers.pop("X-CSRF-Token")
        response = self._post("/api/phase2/reports", {"action": "generate"},
                              headers)
        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main()
