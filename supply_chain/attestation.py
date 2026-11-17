"""SLSA-style provenance attestation for build artifacts (Layer 1, stage 28).

Produces and verifies an in-toto-inspired provenance statement for a
build artifact, fully offline, stdlib only. The statement records:

- the artifact's SHA-256 digest (subject)
- the builder identity (this repository / pipeline name)
- build metadata: source repo, commit/ref if known, UTC timestamp,
  the command that produced the artifact
- the supply-chain check results that were in force at build time
  (SBOM present, dependency scan verdict, Dockerfile checks, image
  integrity digest), so an attestation is only as strong as the checks
  it cites

Signing: an HMAC-SHA256 signature keyed by an attestation key the owner
supplies via the SCS_ATTESTATION_KEY environment variable (or --key-file).
Without a key the statement is still produced, but marked
``"signature": null`` and verification reports "unsigned" - never
"verified". This is honest provenance plumbing, not a fake KMS: the
owner generates and guards the key, verification is local, no external
service, no paid dependency.

Verification recomputes the artifact digest, the canonical payload and
the HMAC, and reports one of: verified / unsigned / digest_mismatch /
signature_mismatch / malformed.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "attestation.json"
REPORTS_DIR = PROJECT_ROOT / "security" / "reports"

STATEMENT_TYPE = "https://in-toto.io/Statement/v0.1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v0.2"
BUILDER_ID = "secure-container-sandbox/local-pipeline"
ENV_KEY = "SCS_ATTESTATION_KEY"

# Supply-chain reports the attestation cites when present.
CITED_REPORTS = {
    "sbom": "sbom.json",
    "dependency_scan": "dependency-scan.json",
    "dockerfile_checks": "dockerfile-checks.json",
    "image_integrity": "image-integrity.json",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _cite_reports(reports_dir):
    """Summarize which supply-chain reports exist and their verdicts."""
    citations = {}
    reports_dir = Path(reports_dir)
    for name, filename in CITED_REPORTS.items():
        path = reports_dir / filename
        if not path.exists():
            citations[name] = {"present": False}
            continue
        entry = {"present": True, "sha256": sha256_file(path)}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            for key in ("verdict", "status", "passed", "result"):
                if key in data:
                    entry["verdict"] = data[key]
                    break
        except (json.JSONDecodeError, OSError):
            entry["verdict"] = "unreadable"
        citations[name] = entry
    return citations


def build_statement(artifact_path, builder_id=BUILDER_ID, repo="",
                    ref="", build_command="", reports_dir=REPORTS_DIR):
    """Build the unsigned statement dict for *artifact_path*."""
    artifact_path = Path(artifact_path)
    if not artifact_path.exists():
        raise FileNotFoundError("artifact not found: %s" % artifact_path)
    return {
        "_type": STATEMENT_TYPE,
        "predicateType": PREDICATE_TYPE,
        "subject": [
            {"name": artifact_path.name,
             "digest": {"sha256": sha256_file(artifact_path)}}
        ],
        "predicate": {
            "builder": {"id": builder_id},
            "buildType": "secure-container-sandbox/local",
            "invocation": {
                "configSource": {"uri": repo, "digest": {"sha1": ref}},
                "parameters": {"build_command": build_command},
            },
            "metadata": {
                "buildStartedOn": _utc_now(),
                "completeness": {
                    "parameters": bool(build_command),
                    "environment": False,
                    "materials": bool(ref),
                },
                "reproducible": False,
            },
            "supply_chain_checks": _cite_reports(reports_dir),
        },
    }


def _canonical(payload: dict) -> bytes:
    """Canonical JSON for signing: sorted keys, no whitespace."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_statement(statement: dict, key: bytes) -> dict:
    """Attach an HMAC-SHA256 signature over the canonical statement."""
    sig = hmac.new(key, _canonical(statement), hashlib.sha256).hexdigest()
    signed = dict(statement)
    signed["signature"] = {"alg": "HMAC-SHA256", "hex": sig}
    return signed


def verify_statement(doc: dict, artifact_path=None, key: bytes | None = None) -> dict:
    """Verify an attestation document. Never raises for bad input.

    Returns {"result": one of verified|unsigned|digest_mismatch|
    signature_mismatch|malformed, "detail": str}.
    """
    if not isinstance(doc, dict) or doc.get("_type") != STATEMENT_TYPE:
        return {"result": "malformed", "detail": "not an in-toto statement"}
    subjects = doc.get("subject")
    if not subjects or not isinstance(subjects, list):
        return {"result": "malformed", "detail": "missing subject"}
    expected = subjects[0].get("digest", {}).get("sha256", "")

    if artifact_path is not None:
        path = Path(artifact_path)
        if not path.exists():
            return {"result": "malformed",
                    "detail": "artifact not found: %s" % path}
        actual = sha256_file(path)
        if actual != expected:
            return {"result": "digest_mismatch",
                    "detail": "artifact digest does not match attestation"}

    sig = doc.get("signature")
    if not sig:
        return {"result": "unsigned",
                "detail": "no signature; statement is attestable data only"}
    if key is None:
        return {"result": "unsigned",
                "detail": "signed but no key supplied for verification"}
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    recomputed = hmac.new(key, _canonical(unsigned), hashlib.sha256).hexdigest()
    if hmac.compare_digest(recomputed, sig.get("hex", "")):
        return {"result": "verified", "detail": "digest and signature match"}
    return {"result": "signature_mismatch",
            "detail": "signature does not match statement content"}


def _load_key(args) -> bytes | None:
    if getattr(args, "key_file", None):
        return Path(args.key_file).read_bytes().strip()
    env = os.environ.get(ENV_KEY)
    return env.encode("utf-8") if env else None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Create or verify a SLSA-style provenance attestation")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="attest an artifact")
    gen.add_argument("artifact")
    gen.add_argument("--repo", default="")
    gen.add_argument("--ref", default="")
    gen.add_argument("--build-command", default="")
    gen.add_argument("--reports-dir", default=str(REPORTS_DIR))
    gen.add_argument("--key-file", default=None)
    gen.add_argument("--output", default=str(DEFAULT_OUTPUT))

    ver = sub.add_parser("verify", help="verify an attestation")
    ver.add_argument("attestation")
    ver.add_argument("--artifact", default=None)
    ver.add_argument("--key-file", default=None)

    args = parser.parse_args(argv)
    key = _load_key(args)

    if args.command == "generate":
        statement = build_statement(
            args.artifact, repo=args.repo, ref=args.ref,
            build_command=args.build_command, reports_dir=args.reports_dir)
        doc = sign_statement(statement, key) if key else statement
        if not key:
            doc["signature"] = None
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                       encoding="utf-8")
        print("attestation written: %s (%s)" % (
            out, "signed" if key else "unsigned"))
        return 0

    doc = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    result = verify_statement(doc, artifact_path=args.artifact, key=key)
    print(json.dumps(result, indent=2))
    return 0 if result["result"] in ("verified", "unsigned") else 1


if __name__ == "__main__":
    raise SystemExit(main())
