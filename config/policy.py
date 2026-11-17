"""Central policy file loader and validator (Phase 2, stage 26).

One user-editable JSON file, ``config/policy.json`` at the repo root,
holds the tunable policy knobs for the platform: the security gate's
severity threshold, response dry-run behaviour, notification enablement,
collection wiring, and provenance posture. Modules read their settings
through this loader instead of scattering constants.

Safety properties:
- When the file is absent, ``load_policy`` returns DEFAULTS, which are
  byte-identical to the behaviour each module already hard-codes. The
  platform therefore runs unchanged on a fresh checkout.
- Validation is strict: unknown severities, wrong types, or a
  schema_version we do not understand raise PolicyError and the caller
  keeps the defaults (fail-closed to known-good behaviour, never to
  a half-parsed file).

User workflow: copy ``config/policy.json``, edit values, run
``python -m config.policy --check`` to validate before committing.
"""

import copy
import json
import os
from pathlib import Path

SCHEMA_VERSION = 1

ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = PROJECT_ROOT / "config" / "policy.json"

# Defaults match the historical hard-coded behaviour in each module.
DEFAULTS = {
    "schema_version": SCHEMA_VERSION,
    "gate": {
        "severity_threshold": ["CRITICAL", "HIGH"],
    },
    "response": {
        "dry_run": True,
        "allowed_actions": [
            "alert",
            "quarantine_pod",
            "restart_pod",
            "network_isolate",
        ],
    },
    "notifications": {
        "enabled": False,
        "channels": [],
    },
    "collection": {
        "namespace": "monitoring",
        "feed": "falco",
    },
    "provenance": {
        "unknown_is_not_real": True,
    },
}

ENV_POLICY_PATH = "SCS_POLICY_FILE"


class PolicyError(ValueError):
    """Raised when a policy file is present but invalid."""


def _require(cond, msg):
    if not cond:
        raise PolicyError(msg)


def validate_policy(data):
    """Validate a parsed policy dict. Raises PolicyError on any problem.

    Returns the same dict on success so callers can chain.
    """
    _require(isinstance(data, dict), "policy root must be a JSON object")
    _require(
        data.get("schema_version") == SCHEMA_VERSION,
        "schema_version must be %d" % SCHEMA_VERSION,
    )

    gate = data.get("gate")
    if gate is not None:
        _require(isinstance(gate, dict), "gate must be an object")
        sev = gate.get("severity_threshold")
        if sev is not None:
            _require(
                isinstance(sev, list) and all(isinstance(s, str) for s in sev),
                "gate.severity_threshold must be a list of strings",
            )
            bad = [s for s in sev if s.upper() not in ALLOWED_SEVERITIES]
            _require(not bad, "unknown severities: %s" % ", ".join(bad))
            _require(len(sev) > 0, "gate.severity_threshold must not be empty")

    response = data.get("response")
    if response is not None:
        _require(isinstance(response, dict), "response must be an object")
        if "dry_run" in response:
            _require(
                isinstance(response["dry_run"], bool),
                "response.dry_run must be a boolean",
            )
        if "allowed_actions" in response:
            _require(
                isinstance(response["allowed_actions"], list)
                and all(isinstance(a, str) for a in response["allowed_actions"]),
                "response.allowed_actions must be a list of strings",
            )

    notifications = data.get("notifications")
    if notifications is not None:
        _require(isinstance(notifications, dict), "notifications must be an object")
        if "enabled" in notifications:
            _require(
                isinstance(notifications["enabled"], bool),
                "notifications.enabled must be a boolean",
            )

    return data


def _deep_merge(base, override):
    """Merge *override* onto *base*, recursing into dict values only."""
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = _deep_merge(out[key], value)
        elif key != "schema_version":
            out[key] = copy.deepcopy(value)
    return out


def load_policy(path=None, environ=None):
    """Load the central policy.

    Resolution order for the file path:
      1. explicit *path* argument
      2. $SCS_POLICY_FILE (or *environ* mapping's value)
      3. config/policy.json at the repo root

    Absent file -> DEFAULTS (unchanged historical behaviour).
    Present file -> validated, deep-merged over DEFAULTS so omitted
    sections keep their safe values.
    """
    if path is None:
        env = os.environ if environ is None else environ
        path = env.get(ENV_POLICY_PATH) or DEFAULT_POLICY_PATH
    path = Path(path)
    if not path.exists():
        return copy.deepcopy(DEFAULTS)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError("cannot parse %s: %s" % (path, exc))
    validate_policy(data)
    return _deep_merge(DEFAULTS, data)


def gate_severity(policy=None):
    """Return the gate severity threshold list from a loaded policy."""
    policy = load_policy() if policy is None else policy
    return list(policy["gate"]["severity_threshold"])


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Validate the central policy file")
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate the resolved policy file and print the merged result",
    )
    parser.add_argument("--file", default=None, help="policy file to check")
    args = parser.parse_args(argv)
    policy = load_policy(path=args.file)
    if args.check:
        print(json.dumps(policy, indent=2, sort_keys=True))
        print("policy OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
