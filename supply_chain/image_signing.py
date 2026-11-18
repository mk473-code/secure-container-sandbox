"""Image Signing and Verification (Layer 1 - Feature A).

Provides lightweight image signing and signature verification using
cosign when available, falling back to SHA-256 digest-based verification.
All operations are local and do not require a public key infrastructure.

Cosign integration is optional: when cosign is not installed or no keys are
configured, the module falls back to recording and verifying image digests
from `docker inspect`, which still provides integrity assurance.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_OUTPUT = Path("security/reports/image-signing.json")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _run(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out: {' '.join(cmd)}"


def _cosign_available() -> bool:
    rc, _, _ = _run(["cosign", "version"], timeout=10)
    return rc == 0


def sign_image(
    image: str,
    key: str | None = None,
    output_path: Path = DEFAULT_OUTPUT,
) -> dict[str, Any]:
    """Sign a container image.

    If cosign and a key are available, creates a real cosign signature.
    Otherwise records the image digest as a local integrity baseline.
    """
    result: dict[str, Any] = {
        "image": image,
        "signed_at": _utc_now(),
        "method": "none",
        "signed": False,
    }

    if _cosign_available() and key:
        rc, out, err = _run(["cosign", "sign", "--key", key, image])
        if rc == 0:
            result["method"] = "cosign"
            result["signed"] = True
            result["signature"] = out
        else:
            result["error"] = err
    else:
        # Fallback: record image digest as integrity baseline
        rc, out, err = _run(["docker", "inspect", image])
        if rc == 0 and out:
            try:
                data = json.loads(out)
                if isinstance(data, list) and len(data) > 0:
                    img = data[0]
                    result["method"] = "digest_baseline"
                    result["signed"] = True
                    result["digest"] = img.get("RepoDigests", [])
                    result["image_id"] = img.get("Id", "")
                    result["note"] = "Signed using image digest baseline (cosign not configured)"
            except json.JSONDecodeError:
                result["error"] = err or "failed to parse docker inspect"
        else:
            result["error"] = err or "docker inspect failed"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
        fh.write("\n")

    return result


def verify_image(
    image: str,
    key: str | None = None,
) -> dict[str, Any]:
    """Verify a container image signature or digest baseline."""
    result: dict[str, Any] = {
        "image": image,
        "verified_at": _utc_now(),
        "method": "none",
        "verified": False,
    }

    if _cosign_available() and key:
        rc, out, err = _run(["cosign", "verify", "--key", key, image])
        if rc == 0:
            result["method"] = "cosign"
            result["verified"] = True
            result["verification_output"] = out
        else:
            result["error"] = err
    else:
        # Fallback: compare current digest against baseline report
        baseline_path = DEFAULT_OUTPUT
        if baseline_path.exists():
            try:
                with open(baseline_path, encoding="utf-8") as fh:
                    baseline = json.load(fh)
                if baseline.get("image") == image and baseline.get("signed"):
                    rc, out, _ = _run(["docker", "inspect", image])
                    if rc == 0 and out:
                        data = json.loads(out)
                        if isinstance(data, list) and len(data) > 0:
                            img = data[0]
                            current_digests = img.get("RepoDigests", [])
                            baseline_digests = baseline.get("digest", [])
                            result["method"] = "digest_baseline"
                            result["verified"] = current_digests == baseline_digests
                            result["note"] = "Verified against digest baseline"
                            if not result["verified"]:
                                result["error"] = "digest mismatch"
                    else:
                        result["error"] = "docker inspect failed"
                else:
                    result["error"] = "no valid baseline found"
            except (json.JSONDecodeError, OSError) as exc:
                result["error"] = str(exc)
        else:
            result["error"] = "no baseline report found; run sign_image first"

    return result


def main() -> int:
    image = "secure-container-sandbox:v5"
    print(f"Image signing/verification for: {image}")
    sig = sign_image(image)
    print(f"Sign: method={sig.get('method')} signed={sig.get('signed')}")
    ver = verify_image(image)
    print(f"Verify: method={ver.get('method')} verified={ver.get('verified')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())