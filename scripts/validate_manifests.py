#!/usr/bin/env python3
"""Offline Kubernetes manifest YAML validation (no cluster connection)."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FILES = ["namespace.yaml", "deployment.yaml", "service.yaml",
         "network-policy.yaml", "rbac.yaml"]


def main() -> int:
    errors = []
    for name in FILES:
        path = ROOT / "k8s" / name
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}: invalid YAML ({type(exc).__name__})")
            continue
        docs = [doc for doc in docs if isinstance(doc, dict)]
        if not docs:
            errors.append(f"{name}: no Kubernetes objects")
        for i, doc in enumerate(docs):
            if "apiVersion" not in doc or "kind" not in doc:
                errors.append(f"{name}[{i}]: missing apiVersion/kind")
            metadata = doc.get("metadata") or {}
            if not isinstance(metadata, dict) or not metadata.get("name"):
                errors.append(f"{name}[{i}]: missing metadata.name")
        print(f"{name}: {len(docs)} object(s) parsed")
    if errors:
        for error in errors:
            print("ERROR: " + error, file=sys.stderr)
        return 1
    print("All manifests parsed successfully (offline, no live validation).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
