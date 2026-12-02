"""Comprehensive unittest coverage for the Phase 2 auth/RBAC backend.

All state is isolated in temporary directories selected via the
``SCS_PHASE2_STATE_DIR`` environment variable; no test touches the repository's
default auth database.  No real credentials or network access are involved.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import struct
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from flask import Flask, session

from phase2 import auth as auth_mod
from phase2.auth_api import phase2_auth_bp

PASSWORD = "Str0ng!Passphrase123"
ADMIN_PASSWORD = "Adm1n!Passphrase2026"
NEW_PASSWORD = "N3w!Passphrase9876"


def totp_code(secret: str, at_time: float) -> str:
    """Independently compute an RFC 6238 code for test assertions."""
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int(at_time // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 1000000).zfill(6)


class Phase2AuthTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._state_root = tempfile.mkdtemp(prefix="phase2-auth-env-")
        os.environ["SCS_PHASE2_STATE_DIR"] = cls._state_root
        os.environ["SCS_PHASE2_SECRET_KEY"] = "unit-test-signing-key-not-for-production"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="phase2-auth-test-")
        self.store = auth_mod.AuthStore(self.tmp.name)
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, PHASE2_AUTH_STORE=self.store)
        self.app.register_blueprint(phase2_auth_bp)
        self.client = self.app.test_client()
        self.csrf = self._fetch_csrf()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # -- helpers -------------------------------------------------------------

    def _fetch_csrf(self) -> str:
        response = self.client.get("/api/auth/me")
        payload = response.get_json()
        self.assertIsInstance(payload, dict)
        self.assertIn("csrf_token", payload)
        self.assertTrue(payload["csrf_token"])
        return payload["csrf_token"]

    def _post(
        self,
        path: str,
        payload=None,
        csrf: bool = True,
        csrf_value=None,
        headers=None,
        environ_base=None,
    ):
        request_headers = dict(headers or {})
        if csrf:
            request_headers["X-CSRF-Token"] = (
                self.csrf if csrf_value is None else csrf_value
            )
        extra = {"environ_base": environ_base} if environ_base is not None else {}
        return self.client.post(
            path,
            json=payload or {},
            headers=request_headers,
            **extra,
        )

    def _register(
        self,
        username: str = "alice",
        email: str = "alice@example.test",
        password: str = PASSWORD,
        csrf: bool = True,
        extra=None,
    ):
        payload = {"username": username, "email": email, "password": password}
        payload.update(extra or {})
        return self._post("/api/auth/register", payload, csrf=csrf)

    def _login(
        self, username: str, password: str, csrf: bool = True, environ_base=None
    ):
        response = self._post(
            "/api/auth/login",
            {"username": username, "password": password},
            csrf=csrf,
            environ_base=environ_base,
        )
        payload = response.get_json()
        if (
            response.status_code == 200
            and isinstance(payload, dict)
            and payload.get("data", {}).get("token")
        ):
            self.csrf = payload["csrf_token"]
        return response

    def _make_admin(self):
        user, secret = self.store.create_admin(
            "rootadmin", "root@example.test", ADMIN_PASSWORD
        )
        response = self._login("rootadmin", ADMIN_PASSWORD)
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        token = payload["data"]["token"]
        csrf = payload["csrf_token"]
        enrollment = self._bearer_post(
            token, csrf, "/api/auth/totp/verify",
            {"code": totp_code(secret, time.time())})
        self.assertEqual(enrollment.status_code, 200, enrollment.get_json())
        return {
            "user": user,
            "secret": secret,
            "token": token,
            "csrf": enrollment.get_json()["csrf_token"] or csrf,
        }

    def _admin_post(self, admin, path, payload=None):
        return self._post(
            path,
            payload,
            csrf_value=admin["csrf"],
            headers={"Authorization": "Bearer " + admin["token"]},
        )

    def _bearer_post(self, token, csrf, path, payload=None):
        return self._post(
            path,
            payload,
            csrf_value=csrf,
            headers={"Authorization": "Bearer " + token},
        )

    def _admin_get(self, admin, path):
        return self.client.get(
            path, headers={"Authorization": "Bearer " + admin["token"]}
        )

    def _failed_attempt_count(self, username):
        conn = sqlite3.connect(self.store.db_path)
        try:
            row = conn.execute(
                "SELECT count FROM login_attempts WHERE key = ?", ("user:" + username,)
            ).fetchone()
        finally:
            conn.close()
        return row[0] if row else 0

    def _approved_user(self, username="alice"):
        registered = self._register(username, username + "@example.test")
        self.assertEqual(registered.status_code, 201)
        user_id = registered.get_json()["data"]["user"]["id"]
        admin = self._make_admin()
        response = self._admin_post(admin, "/api/auth/admin/approve/%d" % user_id)
        self.assertEqual(response.status_code, 200, response.get_json())
        return user_id, admin

    # -- registration / approval --------------------------------------------

    def test_registration_creates_pending_unprivileged_user(self):
        response = self._register(extra={"role": "admin", "permissions": ["users:write"]})
        self.assertEqual(response.status_code, 201)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertIsNone(payload["error"])
        user = payload["data"]["user"]
        self.assertEqual(user["role"], "user")
        self.assertEqual(user["status"], "pending")
        self.assertEqual(user["permissions"], [])
        self.assertNotIn("password_hash", user)
        self.assertNotIn("totp_secret", user)

        events = {row["event"] for row in self.store.list_audit()}
        self.assertIn("registration", events)

    def test_registration_validation_and_duplicates(self):
        self.assertEqual(self._register().status_code, 201)
        duplicate = self._register()
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(duplicate.get_json()["error"], "user_exists")

        duplicate_email = self._register("bob", "alice@example.test")
        self.assertEqual(duplicate_email.status_code, 409)

        weak = self._register("carol", "carol@example.test", "shortpassword")
        self.assertEqual(weak.status_code, 400)
        self.assertEqual(weak.get_json()["error"], "weak_password")

        bad_username = self._register("a", "a@example.test")
        self.assertEqual(bad_username.status_code, 400)
        self.assertEqual(bad_username.get_json()["error"], "invalid_username")

    def test_update_profile_and_invalid_email_rejection(self):
        user = self.store.register_user("profileuser", "profile@example.test", PASSWORD)
        user_id = user["id"]

        updated = self.store.update_profile(
            user_id,
            email="New.Profile@Example.test",
            display_name="Security Analyst",
        )
        self.assertEqual(updated["email"], "new.profile@example.test")
        self.assertEqual(updated["display_name"], "Security Analyst")
        self.assertEqual(updated["role"], "user")
        self.assertEqual(updated["status"], "pending")
        self.assertEqual(updated["permissions"], [])
        self.assertEqual(self.store.get_user(user_id), updated)

        with self.assertRaises(ValueError) as rejected:
            self.store.update_profile(user_id, email="not-an-email")
        self.assertEqual(str(rejected.exception), "invalid_email")
        self.assertEqual(
            self.store.get_user(user_id)["email"], "new.profile@example.test"
        )

        for bad_name in ("x" * 81, "line\nbreak"):
            with self.assertRaises(ValueError) as rejected:
                self.store.update_profile(user_id, display_name=bad_name)
            self.assertEqual(str(rejected.exception), "invalid_display_name")

        with self.assertRaises(TypeError):
            self.store.update_profile(user_id, role="admin")
        self.assertEqual(self.store.get_user(user_id)["role"], "user")

        events = [
            row for row in self.store.list_audit()
            if row["event"] == "profile_updated"
        ]
        self.assertEqual(len(events), 1)
        self.assertEqual(
            json.loads(events[0]["detail"])["fields"],
            ["display_name", "email"],
        )

    def test_pending_user_cannot_login_and_approval_allows_login(self):
        self._register()
        denied = self._login("alice", PASSWORD)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.get_json()["error"], "account_pending")

        admin = self._make_admin()
        user_id = self.store.get_user_by_username("alice")["id"]
        approved = self._admin_post(admin, "/api/auth/admin/approve/%d" % user_id)
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.get_json()["data"]["user"]["status"], "active")

        granted = self._admin_post(
            admin,
            "/api/auth/admin/permissions/%d" % user_id,
            {"permissions": ["alerts:read", "metrics:read"]},
        )
        self.assertEqual(granted.status_code, 200)
        self.assertEqual(
            granted.get_json()["data"]["user"]["permissions"],
            ["alerts:read", "metrics:read"],
        )

        logged_in = self._login("alice", PASSWORD)
        self.assertEqual(logged_in.status_code, 200, logged_in.get_json())
        data = logged_in.get_json()["data"]
        self.assertEqual(data["user"]["role"], "user")
        self.assertFalse(data["is_admin"])
        self.assertEqual(data["landing"], "/dashboard")
        self.assertEqual(data["user"]["permissions"], ["alerts:read", "metrics:read"])

    def test_admin_login_is_role_aware(self):
        admin = self._make_admin()
        first = self._login("rootadmin", ADMIN_PASSWORD)
        self.assertTrue(first.get_json()["data"]["mfa_required"])
        response = self._post("/api/auth/login", {
            "mfa_token": first.get_json()["data"]["mfa_token"],
            "code": totp_code(admin["secret"], time.time()),
        })
        self.assertEqual(response.status_code, 200)
        data = response.get_json()["data"]
        self.assertEqual(data["user"]["role"], "admin")
        self.assertTrue(data["is_admin"])
        self.assertEqual(data["landing"], "/admin")

    def test_register_without_username_uses_email_local_part(self):
        response = self._post("/api/auth/register", {
            "email": "new.user@example.test", "password": PASSWORD})
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(response.get_json()["data"]["user"]["username"],
                         "new.user")

    def test_login_accepts_email_address(self):
        self._register()
        self.store.approve_user(
            self.store.get_user_by_username("alice")["id"])
        response = self._login("alice@example.test", PASSWORD)
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["data"]["user"]["username"],
                         "alice")

    # -- CSRF ----------------------------------------------------------------

    def test_csrf_required_for_public_and_authenticated_writes(self):
        missing = self._post("/api/auth/register", {"username": "alice", "email": "a@b.co", "password": PASSWORD}, csrf=False)
        self.assertEqual(missing.status_code, 403)
        self.assertEqual(missing.get_json()["error"], "csrf_invalid")

        wrong = self._register(csrf=True, extra={})
        self._post("/api/auth/register", {"username": "x1", "email": "x1@b.co", "password": PASSWORD}, csrf_value="not-the-token")
        self.assertEqual(wrong.status_code, 201)

        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        login = self._login("alice", PASSWORD)
        token = login.get_json()["data"]["token"]
        csrf = login.get_json()["csrf_token"]

        bad_csrf = self._bearer_post(token, "wrong", "/api/auth/logout")
        self.assertEqual(bad_csrf.status_code, 403)
        self.assertEqual(bad_csrf.get_json()["error"], "csrf_invalid")
        audit = self.store.list_audit()
        self.assertIn("csrf_rejected", {row["event"] for row in audit})

    def test_bearer_token_and_cookie_both_work(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        login = self._login("alice", PASSWORD)
        token = login.get_json()["data"]["token"]

        with_bearer = self.client.get(
            "/api/auth/me", headers={"Authorization": "Bearer " + token}
        )
        self.assertEqual(with_bearer.status_code, 200)
        with_cookie = self.client.get("/api/auth/me")
        self.assertEqual(with_cookie.status_code, 200)
        self.assertEqual(
            with_bearer.get_json()["data"]["user"]["id"],
            with_cookie.get_json()["data"]["user"]["id"],
        )

    def test_session_fixation_prevention_on_login(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        with self.client.session_transaction() as flask_session:
            flask_session["planted_value"] = "attacker-controlled"
            old_csrf = flask_session.get("csrf")

        response = self._login("alice", PASSWORD)
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as flask_session:
            self.assertNotIn("planted_value", flask_session)
            self.assertNotEqual(old_csrf, flask_session.get("csrf"))
        self.assertNotEqual(old_csrf, response.get_json()["csrf_token"])

    # -- RBAC / escalation ---------------------------------------------------

    def test_non_admin_cannot_access_admin_endpoints(self):
        user_id, admin = self._approved_user()
        login = self._login("alice", PASSWORD)
        token = login.get_json()["data"]["token"]
        csrf = login.get_json()["csrf_token"]

        listing = self.client.get(
            "/api/auth/admin/users",
            headers={"Authorization": "Bearer " + token},
        )
        self.assertEqual(listing.status_code, 403, listing.get_json())
        self.assertEqual(listing.get_json()["error"], "forbidden")

        for path in (
            "/api/auth/admin/approve/%d" % user_id,
            "/api/auth/admin/permissions/%d" % user_id,
        ):
            response = self._bearer_post(token, csrf, path, {"permissions": []})
            self.assertEqual(response.status_code, 403, response.get_json())
            self.assertEqual(response.get_json()["error"], "forbidden")

        denied_events = [
            row for row in self.store.list_audit()
            if row["event"] == "admin_access_denied"
        ]
        self.assertTrue(denied_events)

    def test_privilege_escalation_via_permissions_body_is_impossible(self):
        user_id, admin = self._approved_user()
        response = self._admin_post(
            admin,
            "/api/auth/admin/permissions/%d" % user_id,
            {"permissions": ["alerts:read"], "role": "admin", "status": "active"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        user = response.get_json()["data"]["user"]
        self.assertEqual(user["role"], "user")
        self.assertEqual(user["status"], "active")
        self.assertEqual(user["permissions"], ["alerts:read"])
        self.assertEqual(self.store.get_user(user_id)["role"], "user")

        invalid = self._admin_post(
            admin,
            "/api/auth/admin/permissions/%d" % user_id,
            {"permissions": ["role:admin"]},
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.get_json()["error"], "invalid_permissions")

    def test_admin_lifecycle_and_self_deactivation_guard(self):
        user_id, admin = self._approved_user()

        deactivated = self._admin_post(
            admin, "/api/auth/admin/deactivate/%d" % user_id
        )
        self.assertEqual(deactivated.status_code, 200)
        self.assertEqual(deactivated.get_json()["data"]["user"]["status"], "suspended")
        blocked = self._login("alice", PASSWORD)
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.get_json()["error"], "account_suspended")

        reactivated = self._admin_post(admin, "/api/auth/admin/activate/%d" % user_id)
        self.assertEqual(reactivated.status_code, 200)
        self.assertEqual(self._login("alice", PASSWORD).status_code, 200)

        own_id = admin["user"]["id"]
        self_deactivate = self._admin_post(
            admin, "/api/auth/admin/deactivate/%d" % own_id
        )
        self.assertEqual(self_deactivate.status_code, 403)
        self.assertEqual(self_deactivate.get_json()["error"], "forbidden_self")
        self.assertEqual(self.store.get_user(own_id)["status"], "active")

    def test_admin_user_listing_has_no_secrets(self):
        self._register()
        admin = self._make_admin()
        response = self._admin_get(admin, "/api/auth/admin/users?limit=10")
        self.assertEqual(response.status_code, 200)
        users = response.get_json()["data"]["users"]
        self.assertEqual(response.get_json()["data"]["count"], 2)
        for user in users:
            self.assertNotIn("password_hash", user)
            self.assertNotIn("totp_secret", user)
            self.assertNotIn("locked_until", user)

    # -- logout / sessions ---------------------------------------------------

    def test_logout_revokes_session(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        login = self._login("alice", PASSWORD)
        token = login.get_json()["data"]["token"]
        csrf = login.get_json()["csrf_token"]
        self.assertEqual(self.client.get("/api/auth/me").status_code, 200)

        logout = self._bearer_post(token, csrf, "/api/auth/logout")
        self.assertEqual(logout.status_code, 200)
        afterward = self.client.get(
            "/api/auth/me", headers={"Authorization": "Bearer " + token}
        )
        self.assertEqual(afterward.status_code, 401)
        self.assertEqual(afterward.get_json()["error"], "unauthorized")
        self.assertIn("logout", {row["event"] for row in self.store.list_audit()})

    def test_deactivation_revokes_all_sessions(self):
        self._register()
        admin = self._make_admin()
        user_id = self.store.get_user_by_username("alice")["id"]
        self.store.approve_user(user_id)
        login = self._login("alice", PASSWORD)
        token = login.get_json()["data"]["token"]
        self.assertEqual(self.client.get("/api/auth/me").status_code, 200)

        self.store.deactivate_user(user_id)
        blocked = self.client.get(
            "/api/auth/me", headers={"Authorization": "Bearer " + token}
        )
        self.assertEqual(blocked.status_code, 401)

    def test_expired_session_is_rejected(self):
        self._register()
        self._make_admin()
        user_id = self.store.get_user_by_username("alice")["id"]
        self.store.approve_user(user_id)
        created = self.store.create_session(user_id, "csrf-value", ttl_seconds=-1)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": "Bearer " + created["token"]},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["error"], "unauthorized")

    # -- password change / recovery -----------------------------------------

    def test_password_change_revokes_other_sessions(self):
        self._register()
        self._make_admin()
        user_id = self.store.get_user_by_username("alice")["id"]
        self.store.approve_user(user_id)
        first = self._login("alice", PASSWORD)
        token_a = first.get_json()["data"]["token"]
        csrf_a = first.get_json()["csrf_token"]
        second = self._login("alice", PASSWORD)
        token_b = second.get_json()["data"]["token"]
        csrf_b = second.get_json()["csrf_token"]

        wrong = self._bearer_post(
            token_a,
            csrf_a,
            "/api/auth/change-password",
            {"current_password": "WrongPassword123", "new_password": NEW_PASSWORD},
        )
        self.assertEqual(wrong.status_code, 400)
        self.assertEqual(wrong.get_json()["error"], "invalid_password")

        rotated = self._bearer_post(
            token_a,
            csrf_a,
            "/api/auth/change-password",
            {"current_password": PASSWORD, "new_password": NEW_PASSWORD},
        )
        self.assertEqual(rotated.status_code, 200, rotated.get_json())
        self.assertNotEqual(rotated.get_json()["csrf_token"], csrf_a)
        self.csrf = rotated.get_json()["csrf_token"]

        other = self.client.get(
            "/api/auth/me", headers={"Authorization": "Bearer " + token_b}
        )
        self.assertEqual(other.status_code, 401)
        current = self.client.get(
            "/api/auth/me", headers={"Authorization": "Bearer " + token_a}
        )
        self.assertEqual(current.status_code, 200)

        self.assertEqual(self._login("alice", PASSWORD).status_code, 401)
        self.assertEqual(self._login("alice", NEW_PASSWORD).status_code, 200)

    def test_password_recovery_flow(self):
        self._register()
        self._make_admin()
        user_id = self.store.get_user_by_username("alice")["id"]
        self.store.approve_user(user_id)
        login = self._login("alice", PASSWORD)
        token = login.get_json()["data"]["token"]

        with patch("phase2.delivery.delivery_status",
                   return_value={"configured": True}), \
             patch("phase2.delivery.send_recovery_email",
                   return_value=(True, "")) as send:
            requested = self._post(
                "/api/auth/request-reset", {"email": "alice@example.test"}
            )
        self.assertEqual(requested.status_code, 200, requested.get_json())
        self.assertTrue(requested.get_json()["ok"])
        self.assertTrue(send.called)

        # The raw token never appears in HTTP responses; tests obtain it from
        # the store, simulating the out-of-band delivery channel.
        reset_token = self.store.request_reset("alice@example.test")
        self.assertIsInstance(reset_token, str)

        invalid = self._post(
            "/api/auth/reset-password",
            {"token": "not-a-real-token", "new_password": NEW_PASSWORD},
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.get_json()["error"], "invalid_token")

        weak = self._post(
            "/api/auth/reset-password",
            {"token": reset_token, "new_password": "weakpass"},
        )
        self.assertEqual(weak.status_code, 400)
        self.assertEqual(weak.get_json()["error"], "weak_password")

        reset = self._post(
            "/api/auth/reset-password",
            {"token": reset_token, "new_password": NEW_PASSWORD},
        )
        self.assertEqual(reset.status_code, 200, reset.get_json())

        replay = self._post(
            "/api/auth/reset-password",
            {"token": reset_token, "new_password": "Another!Pass123"},
        )
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(replay.get_json()["error"], "invalid_token")

        revoked = self.client.get(
            "/api/auth/me", headers={"Authorization": "Bearer " + token}
        )
        self.assertEqual(revoked.status_code, 401)
        self.assertEqual(self._login("alice", PASSWORD).status_code, 401)
        self.assertEqual(self._login("alice", NEW_PASSWORD).status_code, 200)
        self.assertIn(
            "password_reset",
            {row["event"] for row in self.store.list_audit() if row["outcome"] == "success"},
        )

    def test_request_reset_does_not_reveal_unknown_emails(self):
        with patch("phase2.delivery.delivery_status",
                   return_value={"configured": True}), \
             patch("phase2.delivery.send_recovery_email",
                   return_value=(True, "")) as send:
            response = self._post(
                "/api/auth/request-reset", {"email": "nobody@example.test"}
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["ok"])
        self.assertFalse(send.called)
        self.assertIsNone(self.store.request_reset("nobody@example.test"))

    def test_request_reset_fails_closed_without_delivery_channel(self):
        response = self._post(
            "/api/auth/request-reset", {"email": "alice@example.test"}
        )
        self.assertEqual(response.status_code, 503, response.get_json())
        self.assertEqual(response.get_json()["error"], "delivery_unavailable")
        self.assertNotIn("issued", response.get_data(as_text=True).lower())

    def test_request_reset_revokes_undeliverable_token(self):
        self._register()
        user_id = self.store.get_user_by_username("alice")["id"]
        self.store.approve_user(user_id)
        with patch("phase2.delivery.delivery_status",
                   return_value={"configured": True}), \
             patch("phase2.delivery.send_recovery_email",
                   return_value=(False, "delivery_failed")):
            response = self._post(
                "/api/auth/request-reset", {"email": "alice@example.test"}
            )
        self.assertEqual(response.status_code, 503, response.get_json())
        rows = sqlite3.connect(
            os.path.join(self.tmp.name, "auth.sqlite3")
        ).execute("SELECT COUNT(*) FROM reset_tokens WHERE user_id = ?",
                  (user_id,)).fetchone()
        self.assertEqual(rows[0], 0)

    def test_recovery_status_never_exposes_secret_values(self):
        sentinel = "unit-test-smtp-secret-value"
        with patch.dict(os.environ, {"SCS_SMTP_PASSWORD": sentinel}):
            response = self.client.get("/api/auth/recovery-status")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(sentinel, response.get_data(as_text=True))
        self.assertIn("configured", response.get_json()["data"])

    # -- TOTP / MFA ----------------------------------------------------------

    def _enable_totp(self, username="alice", password=PASSWORD):
        login = self._login(username, password)
        self.assertEqual(login.status_code, 200, login.get_json())
        token = login.get_json()["data"]["token"]
        csrf = login.get_json()["csrf_token"]
        setup = self._bearer_post(token, csrf, "/api/auth/totp/setup")
        self.assertEqual(setup.status_code, 200, setup.get_json())
        secret = setup.get_json()["data"]["secret"]
        self.assertTrue(secret)
        wrong = self._bearer_post(
            token, csrf, "/api/auth/totp/verify", {"code": "000000"}
        )
        self.assertEqual(wrong.status_code, 400)
        self.assertEqual(wrong.get_json()["error"], "invalid_code")
        verified = self._bearer_post(
            token,
            csrf,
            "/api/auth/totp/verify",
            {"code": totp_code(secret, time.time())},
        )
        self.assertEqual(verified.status_code, 200, verified.get_json())
        return secret, token, csrf

    def test_totp_enrollment_and_two_step_login(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        secret, token, csrf = self._enable_totp()

        me = self.client.get("/api/auth/me")
        self.assertTrue(me.get_json()["data"]["totp_enabled"])

        first = self._login("alice", PASSWORD)
        self.assertEqual(first.status_code, 200, first.get_json())
        data = first.get_json()["data"]
        self.assertTrue(data["mfa_required"])
        self.assertNotIn("token", data)
        mfa_token = data["mfa_token"]

        bad = self._post(
            "/api/auth/login", {"mfa_token": mfa_token, "code": "000000"}
        )
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(bad.get_json()["error"], "invalid_code")

        good = self._post(
            "/api/auth/login",
            {
                "mfa_token": mfa_token,
                "code": totp_code(secret, time.time()),
            },
        )
        self.assertEqual(good.status_code, 200, good.get_json())
        self.assertIn("token", good.get_json()["data"])
        self.csrf = good.get_json()["csrf_token"]

        replay = self._post(
            "/api/auth/login",
            {"mfa_token": mfa_token, "code": totp_code(secret, time.time())},
        )
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(replay.get_json()["error"], "invalid_token")

    def test_recovery_codes_are_hashed_and_single_use(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        secret, token, csrf = self._enable_totp()
        # Regeneration returns codes exactly once and stores only digests.
        setup = self._bearer_post(
            token, csrf, "/api/auth/totp/recovery-codes/regenerate", {})
        self.assertEqual(setup.status_code, 200, setup.get_json())
        codes = setup.get_json()["data"]["codes"]
        self.assertEqual(len(codes), 10)
        stored = sqlite3.connect(self.store.db_path).execute(
            "SELECT code_enc FROM recovery_codes").fetchall()
        for row in stored:
            self.assertNotIn(codes[0], row[0])
            self.assertEqual(len(row[0]), 64)

        # The GET endpoint no longer exposes plaintext codes.
        count_response = self.client.get(
            "/api/auth/totp/recovery-codes",
            headers={"Authorization": "Bearer " + token})
        self.assertEqual(count_response.status_code, 200)
        self.assertFalse(count_response.get_json()["data"]["retrievable"])
        self.assertNotIn("codes", count_response.get_json()["data"])

        first = self._login("alice", PASSWORD)
        mfa_token = first.get_json()["data"]["mfa_token"]
        used = self._post(
            "/api/auth/login", {"mfa_token": mfa_token, "code": codes[0]})
        self.assertEqual(used.status_code, 200, used.get_json())
        self.csrf = used.get_json()["csrf_token"]

        replayed = self._login("alice", PASSWORD)
        self.assertEqual(replayed.status_code, 200, replayed.get_json())
        self.assertTrue(replayed.get_json()["data"].get("mfa_required"),
                        replayed.get_json())
        replay_code = replayed.get_json()["data"]["mfa_token"]
        rejected = self._post(
            "/api/auth/login", {"mfa_token": replay_code, "code": codes[0]})
        self.assertEqual(rejected.status_code, 400)
        self.assertEqual(rejected.get_json()["error"], "invalid_code")

    def test_encryption_uses_versioned_aes_gcm(self):
        blob = self.store._encrypt("sensitive-value")
        self.assertTrue(blob.startswith("v1."))
        self.assertEqual(self.store._decrypt(blob), "sensitive-value")
        tampered = blob[:-2] + ("AA" if not blob.endswith("AA") else "BB")
        with self.assertRaises(ValueError):
            self.store._decrypt(tampered)

    def test_admin_privileged_api_requires_mfa_enrollment(self):
        user, secret = self.store.create_admin(
            "enroll", "enroll@example.test", ADMIN_PASSWORD)
        response = self._login("enroll", ADMIN_PASSWORD)
        token = response.get_json()["data"]["token"]
        denied = self.client.get(
            "/api/auth/admin/users",
            headers={"Authorization": "Bearer " + token})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.get_json()["error"], "mfa_enrollment_required")

    def test_admin_can_set_user_workload_scope(self):
        admin = self._make_admin()
        self._register()
        user_id = self.store.get_user_by_username("alice")["id"]
        response = self._admin_post(
            admin, "/api/auth/admin/workloads/%d" % user_id,
            {"workloads": ["secure-container-sandbox"]})
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(
            response.get_json()["data"]["user"]["allowed_workloads"],
            ["secure-container-sandbox"])

    # -- rate limiting / audit / secrecy ------------------------------------

    def test_rate_limiting_and_temporary_lockout(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])

        for _ in range(auth_mod.MAX_FAILED_ATTEMPTS):
            response = self._login("alice", "WrongPassword123")
            self.assertEqual(response.status_code, 401)

        self.assertTrue(self.store.is_locked("alice"))
        limited = self._login("alice", PASSWORD)
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.get_json()["error"], "rate_limited")

        # A different source IP bypasses the IP window, but the account-level
        # lockout still applies.
        locked = self._login(
            "alice",
            PASSWORD,
            environ_base={"REMOTE_ADDR": "10.99.99.99"},
        )
        self.assertEqual(locked.status_code, 423)
        self.assertEqual(locked.get_json()["error"], "account_locked")

        events = {row["event"] for row in self.store.list_audit()}
        self.assertIn("login_failure", events)
        self.assertIn("login_rate_limited", events)
        self.assertIn("login_locked", events)

    def test_successful_login_clears_failure_counters(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        self._login("alice", "WrongPassword123")
        self._login("alice", "WrongPassword123")
        self.assertEqual(self._failed_attempt_count("alice"), 2)
        self.assertFalse(self.store.is_locked("alice"))
        self.assertEqual(self._login("alice", PASSWORD).status_code, 200)
        self.assertEqual(self._failed_attempt_count("alice"), 0)
        self.assertFalse(self.store.is_rate_limited("127.0.0.1", "alice"))
        self.assertFalse(self.store.is_locked("alice"))

    def test_audit_records_contain_no_secrets(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        self._login("alice", "WrongPassword123")
        self._login("alice", PASSWORD)
        self._post(
            "/api/auth/reset-password",
            {"token": "decoy-token", "new_password": NEW_PASSWORD},
        )

        rows = self.store.list_audit()
        events = {row["event"] for row in rows}
        self.assertTrue(
            {"registration", "login_success", "login_failure", "password_reset"}.issubset(events)
        )
        serialized = json.dumps(rows)
        for secret in (PASSWORD, ADMIN_PASSWORD, NEW_PASSWORD, "decoy-token"):
            self.assertNotIn(secret, serialized)
        self.assertNotIn("password_hash", serialized)

    def test_database_never_contains_plaintext_password_or_tokens(self):
        self._register()
        self._make_admin()
        self.store.approve_user(self.store.get_user_by_username("alice")["id"])
        login = self._login("alice", PASSWORD)
        with open(self.store.db_path, "rb") as handle:
            raw = handle.read()
        self.assertNotIn(PASSWORD.encode(), raw)
        self.assertNotIn(ADMIN_PASSWORD.encode(), raw)
        self.assertNotIn(
            login.get_json()["data"]["token"].encode(), raw
        )
        self.assertNotIn(self.csrf.encode(), raw)

    def test_totp_helpers_are_standard_rfc6238(self):
        secret = "JBSWY3DPEHPK3PXP"
        known_vector_time = 59
        # RFC 6238 SHA-1 test vector at T=59 with a 20-byte ASCII key.
        self.assertEqual(auth_mod.totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", known_vector_time), "287082")
        self.assertNotEqual(totp_code(secret, known_vector_time), "")


if __name__ == "__main__":
    unittest.main()
