"""Focused tests for the real SMTP password-recovery delivery channel.

No SMTP network traffic is generated: the smtplib client is mocked. These
tests verify configuration gating, fail-closed behavior, and that no secret
or token value is returned to callers.
"""

from __future__ import annotations

import os
import unittest
from unittest.mock import MagicMock, patch

from phase2 import delivery

CONFIG = {
    "SCS_SMTP_HOST": "smtp.example.test",
    "SCS_SMTP_PORT": "587",
    "SCS_SMTP_FROM": "security@example.test",
    "SCS_SMTP_USER": "smtp-user",
    "SCS_SMTP_PASSWORD": "smtp-secret-value",
    "SCS_PHASE2_RECOVERY_BASE_URL": "https://console.example.test/phase2",
    "SCS_SMTP_SECURITY": "starttls",
}


class DeliveryTests(unittest.TestCase):

    def test_status_is_fail_closed_without_configuration(self):
        with patch.dict(os.environ, {}, clear=True):
            status = delivery.delivery_status()
        self.assertFalse(status["configured"])
        self.assertTrue(status["missing_settings"])
        self.assertEqual(status["channel"], "smtp")

    def test_send_fails_closed_without_configuration(self):
        with patch.dict(os.environ, {}, clear=True):
            ok, code = delivery.send_recovery_email(
                "user@example.test", "one-time-token")
        self.assertFalse(ok)
        self.assertEqual(code, "delivery_unavailable")

    def test_send_uses_real_smtp_client_when_configured(self):
        client = MagicMock()
        with patch.dict(os.environ, CONFIG, clear=True), \
             patch("phase2.delivery.smtplib.SMTP", return_value=client):
            ok, code = delivery.send_recovery_email(
                "user@example.test", "one-time-token", "user")
        self.assertTrue(ok, code)
        self.assertEqual(code, "")
        client.starttls.assert_called_once()
        client.login.assert_called_once_with("smtp-user", "smtp-secret-value")
        client.send_message.assert_called_once()
        message = client.send_message.call_args[0][0]
        self.assertEqual(message["To"], "user@example.test")
        self.assertIn("one-time-token", message.get_content())

    def test_send_does_not_return_secret_or_token(self):
        client = MagicMock()
        with patch.dict(os.environ, CONFIG, clear=True), \
             patch("phase2.delivery.smtplib.SMTP", return_value=client):
            ok, code = delivery.send_recovery_email(
                "user@example.test", "super-secret-token")
        self.assertTrue(ok)
        self.assertNotIn("super-secret-token", code)
        self.assertNotIn("smtp-secret-value", code)

    def test_transport_failure_fails_closed(self):
        with patch.dict(os.environ, CONFIG, clear=True), \
             patch("phase2.delivery.smtplib.SMTP",
                   side_effect=OSError("network down")):
            ok, code = delivery.send_recovery_email(
                "user@example.test", "one-time-token")
        self.assertFalse(ok)
        self.assertEqual(code, "delivery_failed")

    def test_insecure_transport_requires_explicit_approval(self):
        settings = dict(CONFIG)
        settings["SCS_SMTP_SECURITY"] = "none"
        with patch.dict(os.environ, settings, clear=True):
            ok, code = delivery.send_recovery_email(
                "user@example.test", "one-time-token")
        self.assertFalse(ok)
        self.assertEqual(code, "delivery_unavailable")

    def test_recovery_link_uses_only_configured_base_url(self):
        with patch.dict(os.environ, CONFIG, clear=True):
            link = delivery.recovery_link("a token/with+symbols")
        self.assertTrue(link.startswith(CONFIG["SCS_PHASE2_RECOVERY_BASE_URL"]))
        self.assertIn("a%20token%2Fwith%2Bsymbols", link)
        self.assertNotIn("smtp-secret-value", link)


if __name__ == "__main__":
    unittest.main()
