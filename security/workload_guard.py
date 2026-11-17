"""Unauthorized-deployment detection: allowlist evaluation.

Compares the deployments actually running in the cluster against an
operator-owned allowlist. This tool NEVER talks to the cluster itself:
the operator exports state (kubectl get deploy -A -o json) and this
evaluates it. Offline, deterministic, testable.

Allowlist (JSON):
    {
      "allowed_namespaces": ["secure-container-sandbox", "monitoring"],
      "allowed_images": ["secure-container-sandbox:v1", "falco"],
      "allowed_workloads": [{"namespace": "monitoring", "name": "falco"}]
    }

A deployment is UNAUTHORIZED when its namespace is not allowed, its
image matches no allowed image (exact or prefix-with-":" match), and it
is not explicitly listed as an allowed workload. Every violation names
the exact reason - no silent passes, no scoring theatre.

CLI:
    kubectl get deploy -A -o json > /tmp/deploy.json
    python -m security.workload_guard --state /tmp/deploy.json \
        --allowlist security/workloads.allowlist.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_ALLOWLIST = (Path(__file__).resolve().parent
                     / "workloads.allowlist.json")


def load_allowlist(path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("allowlist must be a JSON object")
    return {
        "allowed_namespaces": [str(x) for x in
                               data.get("allowed_namespaces") or []],
        "allowed_images": [str(x) for x in
                           data.get("allowed_images") or []],
        "allowed_workloads": [
            {"namespace": str(w.get("namespace", "")),
             "name": str(w.get("name", ""))}
            for w in data.get("allowed_workloads") or []
            if isinstance(w, dict)],
    }


def load_state(path) -> list[dict]:
    """Read a `kubectl get deploy -A -o json` export into flat records."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("items") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("state export must be a kubectl list or a JSON list")
    out = []
    for item in items:
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        tpl = (spec.get("template") or {}).get("spec") or {}
        images = [str(c.get("image", ""))
                  for c in tpl.get("containers") or [] if isinstance(c, dict)]
        out.append({"namespace": str(meta.get("namespace", "")),
                    "name": str(meta.get("name", "")),
                    "images": images})
    return out


def _image_allowed(image: str, allowed: list[str]) -> bool:
    for a in allowed:
        if image == a or image.startswith(a + ":") or \
                image.startswith(a + "@"):
            return True
    return False


def evaluate(deployments: list[dict], allowlist: dict) -> list[dict]:
    violations = []
    for dep in deployments:
        ns, name, images = dep["namespace"], dep["name"], dep["images"]
        reasons = []
        if ns not in allowlist["allowed_namespaces"]:
            reasons.append(f"namespace {ns!r} not in allowed_namespaces")
        for image in images:
            if not _image_allowed(image, allowlist["allowed_images"]):
                reasons.append(f"image {image!r} not in allowed_images")
        if reasons:
            listed = any(w["namespace"] == ns and w["name"] == name
                         for w in allowlist["allowed_workloads"])
            if listed:
                continue  # explicit operator exception
            violations.append({"namespace": ns, "name": name,
                               "images": images, "reasons": reasons})
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect unauthorized deployments against an allowlist.")
    parser.add_argument("--state", type=Path, required=True,
                        help="kubectl get deploy -A -o json export.")
    parser.add_argument("--allowlist", type=Path,
                        default=DEFAULT_ALLOWLIST)
    args = parser.parse_args(argv)
    violations = evaluate(load_state(args.state),
                          load_allowlist(args.allowlist))
    print(json.dumps({"deployments_checked": None,
                      "violations": violations,
                      "violation_count": len(violations)}, indent=2))
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
