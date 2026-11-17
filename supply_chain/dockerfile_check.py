"""Static Dockerfile and runtime-config security checks (Layer 1).

Parses the project Dockerfile (no Docker required) and checks the
security properties the project spec cares about:

- base image is pinned to a tag or digest (not ``latest``)
- the container runs as a non-root user
- no secrets are baked into ENV/ARG instructions
- local files use COPY, not ADD
- remote ADD URLs are flagged when no ``--checksum`` verifies them
- HEALTHCHECK presence is reported as advisory (Kubernetes probes may
  cover it) and never fails the check

These are static checks: they validate the Dockerfile as written, not a
built image. Image-level checks live in image_integrity.py.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from supply_chain.secret_scan import SECRET_PATTERNS, PLACEHOLDER_MARKERS

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DOCKERFILE = PROJECT_ROOT / "Dockerfile"
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "dockerfile-check.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_instructions(text: str) -> list[tuple[int, str, str]]:
    """Parse a Dockerfile into (line_number, INSTRUCTION, argument) tuples.

    Handles line continuations and skips comments/blank lines.
    """
    instructions: list[tuple[int, str, str]] = []
    logical = ""
    start_line = 0
    for num, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not logical:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            start_line = num
            logical = stripped
        else:
            logical += line.strip()
        if logical.endswith("\\"):
            logical = logical[:-1] + " "
            continue
        parts = logical.split(None, 1)
        keyword = parts[0].upper()
        argument = parts[1] if len(parts) > 1 else ""
        instructions.append((start_line, keyword, argument.strip()))
        logical = ""
    if logical:
        parts = logical.split(None, 1)
        instructions.append((start_line, parts[0].upper(),
                             parts[1].strip() if len(parts) > 1 else ""))
    return instructions


def check_dockerfile(path: Path = DEFAULT_DOCKERFILE) -> dict[str, Any]:
    """Run all static checks against the Dockerfile at *path*."""
    path = Path(path)
    result: dict[str, Any] = {
        "scan_time": _utc_now(),
        "dockerfile": str(path),
        "available": path.exists(),
        "checks": {},
        "findings": [],
        "passed": False,
    }
    if not path.exists():
        result["error"] = "Dockerfile not found"
        return result

    instructions = parse_instructions(path.read_text(encoding="utf-8"))
    checks: dict[str, Any] = {}

    # --- Base image pinned ------------------------------------------------
    from_args = [arg for _, kw, arg in instructions if kw == "FROM"]
    if not from_args:
        checks["base_image_pinned"] = {
            "passed": False, "severity": "HIGH",
            "detail": "no FROM instruction found",
        }
    else:
        unpinned = []
        for base in from_args:
            ref = base.split()[0]
            if ref.lower() == "scratch" or "@" in ref:
                continue  # scratch or digest-pinned
            tag = ref.rsplit(":", 1)[-1] if ":" in ref else "latest"
            if tag == "latest":
                unpinned.append(ref)
        checks["base_image_pinned"] = {
            "passed": not unpinned,
            "severity": "HIGH",
            "detail": ("base images pinned: "
                       + ", ".join(from_args)) if not unpinned else
                      "unpinned base images (latest or no tag): "
                      + ", ".join(unpinned),
        }

    # --- Runs as non-root --------------------------------------------------
    users = [arg.strip() for _, kw, arg in instructions if kw == "USER"]
    final_user = users[-1].split()[0] if users else ""
    checks["non_root_user"] = {
        "passed": bool(final_user) and final_user not in ("0", "root"),
        "severity": "CRITICAL",
        "detail": (f"final USER is {final_user!r}"
                   if final_user else "no USER instruction; runs as root"),
    }

    # --- No secrets in ENV/ARG --------------------------------------------
    secret_findings = []
    for num, kw, arg in instructions:
        if kw not in ("ENV", "ARG"):
            continue
        for pattern, name, severity in SECRET_PATTERNS:
            for match in pattern.finditer(arg):
                matched = match.group(0)
                if any(m in matched.lower() for m in PLACEHOLDER_MARKERS):
                    continue
                secret_findings.append({
                    "line": num, "instruction": kw, "pattern": name,
                    "matched": matched[:2] + "..." if matched else "",
                })
    checks["no_secrets_in_env_arg"] = {
        "passed": not secret_findings,
        "severity": "CRITICAL",
        "detail": (f"{len(secret_findings)} possible secret(s) in ENV/ARG"
                   if secret_findings else "no secrets in ENV/ARG"),
    }

    # --- ADD usage ----------------------------------------------------------
    local_adds = []
    remote_adds_no_checksum = []
    for num, kw, arg in instructions:
        if kw != "ADD":
            continue
        has_checksum = "--checksum" in arg
        tokens = [t for t in arg.split() if not t.startswith("--")]
        sources = tokens[:-1] if len(tokens) > 1 else tokens
        is_remote = any(s.startswith(("http://", "https://"))
                        for s in sources)
        if is_remote:
            if not has_checksum:
                remote_adds_no_checksum.append(num)
        else:
            local_adds.append(num)
    checks["copy_for_local_files"] = {
        "passed": not local_adds,
        "severity": "MEDIUM",
        "detail": ("local files copied with COPY"
                   if not local_adds else
                   f"ADD used for local files at line(s) {local_adds}; "
                   "prefer COPY"),
    }
    checks["remote_add_verified"] = {
        "passed": not remote_adds_no_checksum,
        "severity": "MEDIUM",
        "detail": ("no unverified remote ADD"
                   if not remote_adds_no_checksum else
                   f"remote ADD without --checksum at line(s) "
                   f"{remote_adds_no_checksum}"),
    }

    # --- HEALTHCHECK (advisory, never fails) -------------------------------
    has_healthcheck = any(kw == "HEALTHCHECK" for _, kw, _ in instructions)
    checks["healthcheck_present"] = {
        "passed": True,  # advisory only
        "severity": "LOW",
        "detail": ("HEALTHCHECK instruction present"
                   if has_healthcheck else
                   "no HEALTHCHECK instruction; acceptable when Kubernetes "
                   "liveness/readiness probes cover this"),
    }

    failing = [name for name, c in checks.items()
               if not c["passed"] and c["severity"] in ("CRITICAL", "HIGH")]
    result["checks"] = checks
    result["findings"] = secret_findings
    result["passed"] = not failing
    return result


def save_report(report: dict[str, Any],
                output_path: Path = DEFAULT_OUTPUT) -> None:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static Dockerfile security checks.")
    parser.add_argument("dockerfile", type=Path, nargs="?",
                        default=DEFAULT_DOCKERFILE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    report = check_dockerfile(args.dockerfile)
    save_report(report, args.output)
    if not report.get("available"):
        print(f"Dockerfile check: {report.get('error')}")
        return 1
    passed = sum(1 for c in report["checks"].values() if c["passed"])
    total = len(report["checks"])
    print(f"Dockerfile check: {passed}/{total} checks passed "
          f"for {args.dockerfile}")
    print(f"Output: {args.output}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
