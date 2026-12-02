"""Configuration validation and credential-redaction tests for R2."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from r2_archive.config import load_config

ACCOUNT = "0123456789abcdef0123456789abcdef"
ENDPOINT = "https://{}.r2.cloudflarestorage.com".format(ACCOUNT)


def _env(**overrides):
    env = {
        "R2_ENDPOINT": ENDPOINT,
        "R2_ACCESS_KEY_ID": "AKIAR2TESTACCESSKEY",
        "R2_SECRET_ACCESS_KEY": "r2-test-secret-value-0123456789",
        "R2_BUCKET": "secure-container-evidence",
        "R2_REGION": "auto",
    }
    env.update(overrides)
    return env


class ConfigTestCase(unittest.TestCase):
    def _config(self, env=None, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.env"
            return load_config(env=env or {}, config_file=path, **kwargs)

    def test_valid_cloudflare_endpoint(self):
        config = self._config(_env())
        self.assertTrue(config.configured, config.problems)
        self.assertEqual(config.bucket, "secure-container-evidence")
        self.assertEqual(config.region, "auto")
        self.assertEqual(config.endpoint_host, ENDPOINT.split("//", 1)[1])

    def test_endpoint_derived_from_account_id(self):
        env = _env()
        env.pop("R2_ENDPOINT")
        env["R2_ACCOUNT_ID"] = ACCOUNT
        config = self._config(env)
        self.assertTrue(config.configured, config.problems)
        self.assertEqual(config.endpoint, ENDPOINT)

    def test_missing_credentials_reported_not_raised(self):
        config = self._config({"R2_ENDPOINT": ENDPOINT})
        self.assertFalse(config.configured)
        self.assertIn("credentials_missing", config.problems)

    def test_insecure_endpoint_rejected(self):
        config = self._config(_env(R2_ENDPOINT="http://{}.r2.cloudflarestorage.com".format(ACCOUNT)))
        self.assertIn("endpoint_not_https", config.problems)

    def test_custom_endpoint_rejected_by_default(self):
        config = self._config(_env(R2_ENDPOINT="https://minio.example.test"))
        self.assertIn("endpoint_not_cloudflare_r2", config.problems)
        self.assertFalse(config.allow_custom_endpoint)

    def test_bucket_scoped_endpoint_rejected(self):
        config = self._config(_env(R2_ENDPOINT=ENDPOINT + "/secure-container-evidence"))
        self.assertIn("endpoint_has_bucket_path", config.problems)

    def test_account_mismatch_rejected(self):
        env = _env()
        env["R2_ACCOUNT_ID"] = "ffffffffffffffffffffffffffffffff"
        config = self._config(env)
        self.assertIn("endpoint_account_mismatch", config.problems)

    def test_disabled_config_is_valid_and_inert(self):
        config = self._config({"SCS_R2_ENABLED": "0"})
        self.assertFalse(config.enabled)
        self.assertFalse(config.configured)
        self.assertEqual(config.problems, [])
        self.assertFalse(config.redacted()["enabled"])

    def test_untrusted_env_file_values_are_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r2.env"
            path.write_text(
                "# comment\n"
                "R2_ENDPOINT={}\n"
                "R2_ACCESS_KEY_ID=file-access-key\n"
                "R2_SECRET_ACCESS_KEY=file-secret-key\n"
                "SCS_R2_BATCH_LIMIT=7\n".format(ENDPOINT),
                encoding="utf-8")
            config = load_config(env={}, config_file=path)
        self.assertTrue(config.configured, config.problems)
        self.assertEqual(config.access_key_id, "file-access-key")
        self.assertEqual(config.batch_limit, 7)
        self.assertTrue(config.config_file_present)

    def test_environment_wins_over_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r2.env"
            path.write_text(
                "R2_ENDPOINT={}\n"
                "R2_ACCESS_KEY_ID=file-access-key\n"
                "R2_SECRET_ACCESS_KEY=file-secret-key\n".format(ENDPOINT),
                encoding="utf-8")
            config = load_config(
                env={"R2_ACCESS_KEY_ID": "env-access-key"}, config_file=path)
        self.assertEqual(config.access_key_id, "env-access-key")

    def test_redacted_never_contains_secret_values(self):
        secret = "sentinel-secret-do-not-leak-123456"
        config = self._config(_env(R2_SECRET_ACCESS_KEY=secret))
        rendered = json.dumps(config.redacted())
        self.assertNotIn(secret, rendered)
        self.assertNotIn("sentinel", rendered)
        self.assertTrue(config.redacted()["credentials_configured"])

    def test_limits_are_bounded(self):
        config = self._config(_env(
            SCS_R2_INTERVAL_SECONDS="1",
            SCS_R2_MAX_ATTEMPTS="99",
            SCS_R2_TIMEOUT_SECONDS="0",
            SCS_R2_MAX_FILE_BYTES="0"))
        # Out-of-range values fall back to safe defaults rather than raising.
        self.assertGreaterEqual(config.interval_seconds, 5)
        self.assertLessEqual(config.max_attempts, 10)
        self.assertGreaterEqual(config.timeout_seconds, 1)
        self.assertGreater(config.max_file_bytes, 0)

    def test_category_selection(self):
        config = self._config(_env(
            SCS_R2_CATEGORIES="alerts,incidents",
            SCS_R2_EXCLUDE_CATEGORIES="incidents"))
        self.assertTrue(config.category_enabled("alerts"))
        self.assertFalse(config.category_enabled("incidents"))
        self.assertFalse(config.category_enabled("audit"))


if __name__ == "__main__":
    unittest.main()
