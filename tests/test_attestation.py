"""Tests for SLSA-style provenance attestation (stage 28)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from supply_chain import attestation as att

KEY = b"test-key"


def cli_env():
    """Environment for CLI subprocesses.

    Copies the real environment and only overrides the attestation key.
    Replacing the environment outright (e.g. a POSIX-only PATH) breaks
    Python startup on Windows, where the interpreter needs SystemRoot and
    friends to initialize.
    """
    env = dict(os.environ)
    env["SCS_ATTESTATION_KEY"] = "k"
    return env


class BuildStatementTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.artifact = self.root / "artifact.bin"
        self.artifact.write_bytes(b"hello artifact")

    def tearDown(self):
        self._tmp.cleanup()

    def test_subject_digest_matches_file(self):
        stmt = att.build_statement(self.artifact, reports_dir=self.root)
        self.assertEqual(
            stmt["subject"][0]["digest"]["sha256"], att.sha256_file(self.artifact)
        )
        self.assertEqual(stmt["_type"], att.STATEMENT_TYPE)
        self.assertEqual(stmt["predicateType"], att.PREDICATE_TYPE)

    def test_missing_artifact_raises(self):
        with self.assertRaises(FileNotFoundError):
            att.build_statement(self.root / "nope.bin", reports_dir=self.root)

    def test_cites_absent_reports_honestly(self):
        stmt = att.build_statement(self.artifact, reports_dir=self.root)
        checks = stmt["predicate"]["supply_chain_checks"]
        self.assertEqual(checks["sbom"], {"present": False})

    def test_cites_present_report_with_verdict(self):
        (self.root / "sbom.json").write_text(
            json.dumps({"verdict": "pass"}), encoding="utf-8"
        )
        stmt = att.build_statement(self.artifact, reports_dir=self.root)
        sbom = stmt["predicate"]["supply_chain_checks"]["sbom"]
        self.assertTrue(sbom["present"])
        self.assertEqual(sbom["verdict"], "pass")
        self.assertEqual(len(sbom["sha256"]), 64)


class SignVerifyTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.artifact = self.root / "artifact.bin"
        self.artifact.write_bytes(b"hello artifact")
        self.stmt = att.build_statement(self.artifact, reports_dir=self.root)

    def tearDown(self):
        self._tmp.cleanup()

    def test_signed_statement_verifies(self):
        doc = att.sign_statement(self.stmt, KEY)
        out = att.verify_statement(doc, artifact_path=self.artifact, key=KEY)
        self.assertEqual(out["result"], "verified")

    def test_unsigned_statement_reports_unsigned_not_verified(self):
        doc = dict(self.stmt)
        doc["signature"] = None
        out = att.verify_statement(doc, artifact_path=self.artifact, key=KEY)
        self.assertEqual(out["result"], "unsigned")

    def test_signed_without_key_is_unsigned_not_verified(self):
        doc = att.sign_statement(self.stmt, KEY)
        out = att.verify_statement(doc, artifact_path=self.artifact)
        self.assertEqual(out["result"], "unsigned")

    def test_tampered_artifact_is_digest_mismatch(self):
        doc = att.sign_statement(self.stmt, KEY)
        self.artifact.write_bytes(b"tampered")
        out = att.verify_statement(doc, artifact_path=self.artifact, key=KEY)
        self.assertEqual(out["result"], "digest_mismatch")

    def test_tampered_statement_is_signature_mismatch(self):
        doc = att.sign_statement(self.stmt, KEY)
        doc["predicate"]["builder"]["id"] = "evil-builder"
        out = att.verify_statement(doc, artifact_path=self.artifact, key=KEY)
        self.assertEqual(out["result"], "signature_mismatch")

    def test_wrong_key_is_signature_mismatch(self):
        doc = att.sign_statement(self.stmt, KEY)
        out = att.verify_statement(doc, artifact_path=self.artifact, key=b"other")
        self.assertEqual(out["result"], "signature_mismatch")

    def test_malformed_document(self):
        self.assertEqual(att.verify_statement({})["result"], "malformed")
        self.assertEqual(
            att.verify_statement({"_type": "other"})["result"], "malformed"
        )

    def test_signature_is_deterministic(self):
        self.assertEqual(
            att.sign_statement(self.stmt, KEY)["signature"]["hex"],
            att.sign_statement(self.stmt, KEY)["signature"]["hex"],
        )


class CliTestCase(unittest.TestCase):
    def test_generate_then_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            artifact = Path(td) / "a.bin"
            artifact.write_bytes(b"roundtrip")
            out = Path(td) / "att.json"
            gen = subprocess.run(
                [sys.executable, "-m", "supply_chain.attestation", "generate",
                 str(artifact), "--output", str(out)],
                capture_output=True, text=True,
                env=cli_env(),
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)
            ver = subprocess.run(
                [sys.executable, "-m", "supply_chain.attestation", "verify",
                 str(out), "--artifact", str(artifact)],
                capture_output=True, text=True,
                env=cli_env(),
            )
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertIn('"verified"', ver.stdout)

    def test_verify_failure_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            artifact = Path(td) / "a.bin"
            artifact.write_bytes(b"roundtrip")
            out = Path(td) / "att.json"
            subprocess.run(
                [sys.executable, "-m", "supply_chain.attestation", "generate",
                 str(artifact), "--output", str(out)],
                capture_output=True, text=True,
                env=cli_env(),
            )
            artifact.write_bytes(b"changed")
            ver = subprocess.run(
                [sys.executable, "-m", "supply_chain.attestation", "verify",
                 str(out), "--artifact", str(artifact)],
                capture_output=True, text=True,
                env=cli_env(),
            )
            self.assertEqual(ver.returncode, 1)
            self.assertIn("digest_mismatch", ver.stdout)


if __name__ == "__main__":
    unittest.main()
