"""Multi-workload detection/response configuration.

One operator-owned JSON file describes which namespaces the pipeline
watches, which deployments may be acted on, whether a namespace is
respond-to or observe-only, and any per-rule severity overrides:

    {
      "workloads": {
        "secure-container-sandbox": {
          "response": "respond",
          "deployments": ["secure-container-sandbox"],
          "severity_overrides": {}
        },
        "shop-staging": {
          "response": "observe",
          "deployments": ["shop-web"]
        }
      }
    }

Absent file -> exactly the historical single-workload behavior
(secure-container-sandbox, respond, default severities). Invalid shapes
fail loudly: a half-read security config is worse than none.
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_CONFIG_PATH = (Path(__file__).resolve().parent
                       / "workloads.config.json")

_DEFAULT_NAMESPACE = "secure-container-sandbox"
_VALID_POLICIES = {"respond", "observe"}
_VALID_SEVERITIES = {"CRITICAL", "ERROR", "WARNING", "NOTICE",
                     "INFORMATIONAL", "DEBUG"}


def default_config() -> dict:
    return {"workloads": {_DEFAULT_NAMESPACE: {
        "response": "respond",
        "deployments": [_DEFAULT_NAMESPACE],
        "severity_overrides": {},
    }}}


def load_config(path=None) -> dict:
    if path is None:
        path = DEFAULT_CONFIG_PATH
    path = Path(path)
    if not path.exists():
        return default_config()
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(
            data.get("workloads"), dict):
        raise ValueError("workload config must be an object with a "
                         "'workloads' object")
    workloads = {}
    for ns, spec in data["workloads"].items():
        if not isinstance(spec, dict):
            raise ValueError(f"workload {ns!r}: spec must be an object")
        policy = str(spec.get("response", "respond"))
        if policy not in _VALID_POLICIES:
            raise ValueError(
                f"workload {ns!r}: response must be one of "
                f"{sorted(_VALID_POLICIES)}")
        deployments = [str(d) for d in spec.get("deployments") or []]
        overrides = {}
        for rule, sev in (spec.get("severity_overrides") or {}).items():
            sev = str(sev).upper()
            if sev not in _VALID_SEVERITIES:
                raise ValueError(
                    f"workload {ns!r}: unknown severity {sev!r} for "
                    f"rule {rule!r}")
            overrides[str(rule)] = sev
        workloads[str(ns)] = {"response": policy,
                              "deployments": deployments,
                              "severity_overrides": overrides}
    if not workloads:
        raise ValueError("workload config defines no workloads")
    return {"workloads": workloads}


def policy_for(config: dict, namespace: str) -> dict | None:
    return (config or default_config())["workloads"].get(namespace)
