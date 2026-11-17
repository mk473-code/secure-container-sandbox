"""Kubernetes security policy validation (Layer 3 - Policy-as-Code).

Validates Kubernetes manifests against the project's security policy.
Uses only Python stdlib with regex-based field extraction for YAML.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
K8S_DIR = PROJECT_ROOT / "k8s"
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "k8s-policy-validation.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_field(text: str, pattern: str) -> str | None:
    """Extract a single scalar value from YAML using regex."""
    m = re.search(pattern, text, re.MULTILINE)
    return m.group(1).strip() if m else None


def _extract_bool(text: str, pattern: str) -> bool | None:
    """Extract a boolean value from YAML."""
    val = _extract_field(text, pattern)
    if val is None:
        return None
    return val.lower() == "true"


def _extract_list_items(text: str, key_pattern: str) -> list[str]:
    """Extract list items following a key in YAML."""
    items = []
    # Find the key, then collect indented "- value" lines after it
    m = re.search(key_pattern, text, re.MULTILINE)
    if not m:
        return items
    start = m.end()
    # Get remaining text from that point
    remaining = text[start:]
    for line in remaining.splitlines():
        stripped = line.strip()
        if stripped.startswith("- "):
            items.append(stripped[2:].strip())
        elif stripped and not stripped.startswith(" ") and not stripped.startswith("\t"):
            # Reached a new top-level key
            break
    return items


def load_manifest_fields(path: Path) -> dict[str, Any] | None:
    """Extract key fields from a Kubernetes manifest using regex.

    Returns a dict with kind, name, namespace, labels, and
    security-relevant fields extracted via regex patterns.
    """
    if not path.exists():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None

    fields: dict[str, Any] = {}

    # Top-level fields
    fields["kind"] = _extract_field(text, r"^kind:\s*(\S+)")
    fields["name"] = _extract_field(text, r"^  name:\s*(\S+)")
    fields["namespace"] = _extract_field(text, r"^  namespace:\s*(\S+)")

    # Labels
    labels = {}
    label_matches = re.finditer(r"^(\s{4,})([\w-]+):\s*(\S+)", text, re.MULTILINE)
    for m in label_matches:
        labels[m.group(2)] = m.group(3)
    fields["labels"] = labels

    # Pod security labels (on namespace)
    fields["ps_enforce"] = _extract_field(
        text, r"pod-security\.kubernetes\.io/enforce:\s*(\S+)")
    fields["ps_audit"] = _extract_field(
        text, r"pod-security\.kubernetes\.io/audit:\s*(\S+)")
    fields["ps_warn"] = _extract_field(
        text, r"pod-security\.kubernetes\.io/warn:\s*(\S+)")

    # Security context fields (pod level)
    fields["run_as_non_root"] = _extract_bool(
        text, r"runAsNonRoot:\s*(true|false)")
    fields["run_as_user"] = _extract_field(text, r"runAsUser:\s*(\d+)")
    fields["run_as_group"] = _extract_field(text, r"runAsGroup:\s*(\d+)")
    fields["fs_group"] = _extract_field(text, r"fsGroup:\s*(\d+)")
    fields["seccomp_type"] = _extract_field(
        text, r"seccompProfile:\s*\n\s*type:\s*(\S+)")

    # Container security context fields
    fields["allow_privilege_escalation"] = _extract_bool(
        text, r"allowPrivilegeEscalation:\s*(true|false)")
    fields["read_only_root_filesystem"] = _extract_bool(
        text, r"readOnlyRootFilesystem:\s*(true|false)")

    # Capabilities
    fields["cap_drop_all"] = "ALL" in _extract_list_items(
        text, r"capabilities:\s*\n\s*drop:")

    # Host settings
    fields["host_network"] = _extract_bool(text, r"hostNetwork:\s*(true|false)")
    fields["host_pid"] = _extract_bool(text, r"hostPID:\s*(true|false)")
    fields["host_ipc"] = _extract_bool(text, r"hostIPC:\s*(true|false)")

    # NetworkPolicy
    fields["policy_types"] = _extract_list_items(
        text, r"policyTypes:")

    # Resource limits/requests (first container)
    fields["cpu_limit"] = _extract_field(text, r"cpu:\s*(\S+)")
    fields["memory_limit"] = _extract_field(text, r"memory:\s*(\S+)")

    # Readiness/liveness probes
    fields["has_readiness_probe"] = "readinessProbe:" in text
    fields["has_liveness_probe"] = "livenessProbe:" in text

    # Image
    fields["image"] = _extract_field(text, r"image:\s*(\S+)")
    fields["image_pull_policy"] = _extract_field(text, r"imagePullPolicy:\s*(\S+)")

    # Service account
    fields["service_account"] = _extract_field(
        text, r"serviceAccountName:\s*(\S+)")

    # Volumes
    fields["volume_count"] = len(re.findall(r"^\s+name:\s*(\S+)", text, re.MULTILINE))

    return fields


def validate_deployment(fields: dict) -> dict:
    checks = {}
    checks["run_as_non_root"] = {
        "passed": fields.get("run_as_non_root") is True,
        "detail": f"runAsNonRoot={fields.get('run_as_non_root')}",
        "severity": "HIGH",
    }
    checks["seccomp_profile"] = {
        "passed": fields.get("seccomp_type") == "RuntimeDefault",
        "detail": f"seccompProfile={fields.get('seccomp_type', 'missing')}",
        "severity": "HIGH",
    }
    checks["run_as_user"] = {
        "passed": fields.get("run_as_user") not in (None, "0", ""),
        "detail": f"runAsUser={fields.get('run_as_user', 'missing')}",
        "severity": "HIGH",
    }
    checks["no_privilege_escalation"] = {
        "passed": fields.get("allow_privilege_escalation") is False,
        "detail": f"allowPrivilegeEscalation={fields.get('allow_privilege_escalation')}",
        "severity": "CRITICAL",
    }
    checks["read_only_root_filesystem"] = {
        "passed": fields.get("read_only_root_filesystem") is True,
        "detail": f"readOnlyRootFilesystem={fields.get('read_only_root_filesystem')}",
        "severity": "HIGH",
    }
    checks["capabilities_dropped"] = {
        "passed": fields.get("cap_drop_all") is True,
        "detail": "capabilities.drop=ALL",
        "severity": "CRITICAL",
    }
    checks["no_host_network"] = {
        "passed": fields.get("host_network") is not True,
        "detail": f"hostNetwork={fields.get('host_network')}",
        "severity": "HIGH",
    }
    checks["no_host_pid"] = {
        "passed": fields.get("host_pid") is not True,
        "detail": f"hostPID={fields.get('host_pid')}",
        "severity": "HIGH",
    }
    checks["no_host_ipc"] = {
        "passed": fields.get("host_ipc") is not True,
        "detail": f"hostIPC={fields.get('host_ipc')}",
        "severity": "HIGH",
    }
    has_limits = fields.get("cpu_limit") is not None or fields.get("memory_limit") is not None
    checks["resource_limits"] = {
        "passed": has_limits,
        "detail": f"cpu={fields.get('cpu_limit', 'none')} memory={fields.get('memory_limit', 'none')}",
        "severity": "MEDIUM",
    }
    checks["has_probes"] = {
        "passed": fields.get("has_readiness_probe") and fields.get("has_liveness_probe"),
        "detail": f"readiness={fields.get('has_readiness_probe')} liveness={fields.get('has_liveness_probe')}",
        "severity": "MEDIUM",
    }
    passed = all(c["passed"] for c in checks.values())
    return {
        "kind": fields.get("kind", "Unknown"),
        "name": fields.get("name", "Unknown"),
        "namespace": fields.get("namespace", "default"),
        "checks": checks,
        "passed": passed,
        "check_count": len(checks),
        "passed_count": sum(1 for c in checks.values() if c["passed"]),
    }


def validate_namespace(fields: dict) -> dict:
    checks = {}
    checks["pod_security_enforce"] = {
        "passed": fields.get("ps_enforce") == "restricted",
        "detail": f"enforce={fields.get('ps_enforce', 'missing')}",
        "severity": "HIGH",
    }
    checks["pod_security_audit"] = {
        "passed": fields.get("ps_audit") == "restricted",
        "detail": f"audit={fields.get('ps_audit', 'missing')}",
        "severity": "MEDIUM",
    }
    checks["pod_security_warn"] = {
        "passed": fields.get("ps_warn") == "restricted",
        "detail": f"warn={fields.get('ps_warn', 'missing')}",
        "severity": "MEDIUM",
    }
    passed = all(c["passed"] for c in checks.values())
    return {
        "kind": fields.get("kind", "Unknown"),
        "name": fields.get("name", "Unknown"),
        "checks": checks,
        "passed": passed,
        "check_count": len(checks),
        "passed_count": sum(1 for c in checks.values() if c["passed"]),
    }


def validate_network_policy(fields: dict) -> dict:
    policy_types = fields.get("policy_types", [])
    checks = {
        "has_ingress_rules": {
            "passed": "Ingress" in policy_types,
            "detail": f"policyTypes={policy_types}",
            "severity": "MEDIUM",
        },
        "has_egress_rules": {
            "passed": "Egress" in policy_types,
            "detail": f"policyTypes={policy_types}",
            "severity": "MEDIUM",
        },
    }
    passed = all(c["passed"] for c in checks.values())
    return {
        "kind": fields.get("kind", "Unknown"),
        "name": fields.get("name", "Unknown"),
        "checks": checks,
        "passed": passed,
        "check_count": len(checks),
        "passed_count": sum(1 for c in checks.values() if c["passed"]),
    }


def validate_manifest(fields: dict) -> dict:
    kind = fields.get("kind", "")
    if kind == "Deployment":
        return validate_deployment(fields)
    elif kind == "Namespace":
        return validate_namespace(fields)
    elif kind == "NetworkPolicy":
        return validate_network_policy(fields)
    else:
        return {
            "kind": kind,
            "name": fields.get("name", "Unknown"),
            "checks": {
                "unsupported_kind": {
                    "passed": True,
                    "detail": f"No validator for kind {kind}",
                    "severity": "INFO",
                }
            },
            "passed": True,
            "check_count": 1,
            "passed_count": 1,
        }


def validate_all(manifest_dir: Path = K8S_DIR) -> dict:
    results = []
    if not manifest_dir.exists():
        return {
            "scan_time": _utc_now(),
            "directory": str(manifest_dir),
            "error": "directory not found",
            "results": [],
            "passed": False,
        }
    for yaml_file in sorted(manifest_dir.glob("*.yaml")):
        fields = load_manifest_fields(yaml_file)
        if fields is None:
            results.append({
                "file": yaml_file.name,
                "error": "failed to parse",
                "passed": False,
            })
            continue
        result = validate_manifest(fields)
        result["file"] = yaml_file.name
        results.append(result)
    all_passed = all(r.get("passed", False) for r in results)
    return {
        "scan_time": _utc_now(),
        "directory": str(manifest_dir),
        "manifests_validated": len(results),
        "all_passed": all_passed,
        "results": results,
        "passed": all_passed,
    }


def save_report(report: dict, output_path: Path = DEFAULT_OUTPUT) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


def main() -> int:
    report = validate_all()
    save_report(report)
    print(f"K8s policy validation: {report['manifests_validated']} manifests, "
          f"all_passed={report['all_passed']}")
    print(f"Output: {DEFAULT_OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())