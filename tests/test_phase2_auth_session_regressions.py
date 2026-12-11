"""Targeted Phase 2 auth regressions (isolated test DBs only).

Covers account switching, session isolation, logout, and RBAC/MFA enforcement.
No production DB access, no network, no credentials printed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import tempfile
import time
import unittest

from flask import Flask

from phase2 import auth as auth_mod
from phase2.auth_api import phase2_auth_bp

PASSWORD = "Str0ng!Passphrase123"
ADMIN_PASSWORD = "Adm1n!Passphrase2026"


def totp_code(secret: str, at_time: float) -> str:
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int(at_time // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset: offset + 4])[0] & 0x7FFFFFFF
    return str(value % 1000000).zfill(6)


class Phase2AuthSessionRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._state_root = tempfile.mkdtemp(prefix="phase2-auth-reg-env-")
        os.environ["SCS_PHASE2_STATE_DIR"] = cls._state_root
        os.environ["SCS_PHASE2_SECRET_KEY"] = "unit-test-signing-key-not-for-production"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="phase2-auth-reg-")
        self.store = auth_mod.AuthStore(self.tmp.name)
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, PHASE2_AUTH_STORE=self.store)
        self.app.register_blueprint(phase2_auth_bp)
        self.client = self.app.test_client()
        self.csrf = self._fetch_csrf()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _fetch_csrf(self) -> str:
        payload = self.client.get("/api/auth/me").get_json()
        return payload["csrf_token"]

    def _post(self, path, payload=None, csrf=True, csrf_value=None, headers=None):
        request_headers = dict(headers or {})
        if csrf:
            request_headers["X-CSRF-Token"] = self.csrf if csrf_value is None else csrf_value
        return self.client.post(path, json=payload or {}, headers=request_headers)

    def _login(self, username, password):
        resp = self._post("/api/auth/login", {"username": username, "password": password})
        payload = resp.get_json() or {}
        if resp.status_code == 200 and payload.get("data", {}).get("token"):
            self.csrf = payload["csrf_token"]
        return resp

    def _make_admin(self, username="rootadmin", email="root@example.test"):
        user, secret = self.store.create_admin(username, email, ADMIN_PASSWORD)
        response = self._login(username, ADMIN_PASSWORD)
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        token = payload["data"]["token"]
        csrf = payload["csrf_token"]
        enrollment = self._post("/api/auth/totp/verify", {"code": totp_code(secret, time.time())},
                                csrf_value=csrf, headers={"Authorization": "Bearer " + token})
        self.assertEqual(enrollment.status_code, 200, enrollment.get_json())
        return {"user": user, "secret": secret, "token": token,
                "csrf": enrollment.get_json()["csrf_token"] or csrf}

    def _approved_user(self, username="alice", email="alice@example.test"):
        reg = self._post("/api/auth/register", {"username": username, "email": email, "password": PASSWORD})
        self.assertEqual(reg.status_code, 201, reg.get_json())
        user_id = reg.get_json()["data"]["user"]["id"]
        admin = self._make_admin()
        approve = self._post(f"/api/auth/admin/approve/{user_id}", {}, csrf_value=admin["csrf"],
                             headers={"Authorization": "Bearer " + admin["token"]})
        self.assertEqual(approve.status_code, 200, approve.get_json())
        return user_id

    def test_regular_user_gets_403_from_admin_users(self):
        self._approved_user("alice", "alice@example.test")
        login = self._login("alice", PASSWORD)
        self.assertEqual(login.status_code, 200, login.get_json())
        token = login.get_json()["data"]["token"]
        resp = self.client.get("/api/auth/admin/users", headers={"Authorization": "Bearer " + token})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.get_json()["error"], "forbidden")

    def test_failed_regular_login_does_not_keep_admin_session(self):
        admin = self._make_admin()
        # admin session is active
        me_admin = self.client.get("/api/auth/me", headers={"Authorization": "Bearer " + admin["token"]})
        self.assertEqual(me_admin.status_code, 200)
        self.assertTrue(me_admin.get_json()["data"]["is_admin"])

        # failed login attempt as unknown/regular user while admin session exists in same browser client
        bad = self._post("/api/auth/login", {"username": "alice", "password": "wrong-password"})
        self.assertEqual(bad.status_code, 401)

        # browser cookie must be cleared by failed login attempt (prevents stale privileged UI/session carryover)
        me_cookie = self.client.get("/api/auth/me")
        self.assertEqual(me_cookie.status_code, 401)

        # successful login as different regular user replaces context and gets non-admin session
        reg = self._post("/api/auth/register", {"username": "alice_sw", "email": "alice_sw@example.test", "password": PASSWORD})
        self.assertEqual(reg.status_code, 201)
        user_id = reg.get_json()["data"]["user"]["id"]
        self.store.approve_user(user_id)

        admin_client = self.app.test_client()
        csrf1 = admin_client.get("/api/auth/me").get_json()["csrf_token"]
        admin_login = admin_client.post("/api/auth/login", json={"username": "rootadmin", "password": ADMIN_PASSWORD},
                                        headers={"X-CSRF-Token": csrf1})
        self.assertEqual(admin_login.status_code, 200)
        mfa = admin_login.get_json()["data"]
        csrf2 = admin_login.get_json()["csrf_token"]
        admin_login2 = admin_client.post("/api/auth/login", json={"mfa_token": mfa["mfa_token"], "code": totp_code(admin["secret"], time.time())},
                                         headers={"X-CSRF-Token": csrf2})
        self.assertEqual(admin_login2.status_code, 200)
        csrf3 = admin_login2.get_json()["csrf_token"]
        reg_login = admin_client.post("/api/auth/login", json={"username": "alice_sw", "password": PASSWORD},
                                      headers={"X-CSRF-Token": csrf3})
        self.assertEqual(reg_login.status_code, 200)
        me_after_switch = admin_client.get("/api/auth/me")
        self.assertEqual(me_after_switch.status_code, 200)
        self.assertFalse(me_after_switch.get_json()["data"]["is_admin"])
        self.assertEqual(me_after_switch.get_json()["data"]["user"]["role"], "user")

    def test_successful_regular_login_has_non_admin_session_only(self):
        self._approved_user("alice2", "alice2@example.test")
        login = self._login("alice2", PASSWORD)
        self.assertEqual(login.status_code, 200, login.get_json())
        data = login.get_json()["data"]
        self.assertFalse(data["user"]["role"] == "admin")
        me = self.client.get("/api/auth/me", headers={"Authorization": "Bearer " + data["token"]})
        self.assertEqual(me.status_code, 200)
        me_data = me.get_json()["data"]
        self.assertFalse(me_data["is_admin"])
        self.assertEqual(me_data["user"]["role"], "user")

    def test_logout_revokes_session(self):
        self._approved_user("alice3", "alice3@example.test")
        login = self._login("alice3", PASSWORD)
        token = login.get_json()["data"]["token"]
        csrf = login.get_json()["csrf_token"]
        out = self._post("/api/auth/logout", {}, csrf_value=csrf, headers={"Authorization": "Bearer " + token})
        self.assertEqual(out.status_code, 200)
        me = self.client.get("/api/auth/me", headers={"Authorization": "Bearer " + token})
        self.assertEqual(me.status_code, 401)

    def test_admin_without_totp_cannot_access_admin_users_but_can_enroll(self):
        user, secret = self.store.create_admin("enrolladmin", "enroll@example.test", ADMIN_PASSWORD)
        # login without totp verify - enrollment session issued
        login = self._login("enrolladmin", ADMIN_PASSWORD)
        self.assertEqual(login.status_code, 200, login.get_json())
        payload = login.get_json()["data"]
        token = payload["token"]
        csrf = login.get_json()["csrf_token"]
        self.assertTrue(payload.get("mfa_enrollment_required"))

        # cannot access admin endpoint before MFA enrollment
        denied = self.client.get("/api/auth/admin/users", headers={"Authorization": "Bearer " + token})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.get_json()["error"], "mfa_enrollment_required")

        # can enroll/verify TOTP
        verify = self._post("/api/auth/totp/verify", {"code": totp_code(secret, time.time())},
                            csrf_value=csrf, headers={"Authorization": "Bearer " + token})
        self.assertEqual(verify.status_code, 200, verify.get_json())

        # after enrollment verified, admin API accessible
        ok = self.client.get("/api/auth/admin/users", headers={"Authorization": "Bearer " + token})
        self.assertEqual(ok.status_code, 200)

    def test_admin_with_totp_requires_mfa_and_then_gets_200(self):
        user, secret = self.store.create_admin("mfaadmin", "mfa@example.test", ADMIN_PASSWORD)
        # confirm/enroll TOTP (enrollment session allowed)
        login = self._login("mfaadmin", ADMIN_PASSWORD)
        self.assertEqual(login.status_code, 200, login.get_json())
        token = login.get_json()["data"]["token"]
        csrf = login.get_json()["csrf_token"]
        verify = self._post("/api/auth/totp/verify", {"code": totp_code(secret, time.time())},
                            csrf_value=csrf, headers={"Authorization": "Bearer " + token})
        self.assertEqual(verify.status_code, 200, verify.get_json())

        # new login now requires MFA challenge
        login2 = self._post("/api/auth/login", {"username": "mfaadmin", "password": ADMIN_PASSWORD})
        self.assertEqual(login2.status_code, 200, login2.get_json())
        data = login2.get_json()["data"]
        self.assertTrue(data.get("mfa_required"))
        self.assertIn("mfa_token", data)

        step2 = self._post("/api/auth/login", {"mfa_token": data["mfa_token"], "code": totp_code(secret, time.time())})
        self.assertEqual(step2.status_code, 200, step2.get_json())
        token2 = step2.get_json()["data"]["token"]
        resp = self.client.get("/api/auth/admin/users", headers={"Authorization": "Bearer " + token2})
        self.assertEqual(resp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
