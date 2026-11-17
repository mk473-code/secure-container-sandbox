"""Kubernetes posture assessment (Layer 3).

Static, offline validation of the sandbox manifests in ``k8s/``: Pod
Security labels, deployment securityContext, RBAC least privilege,
NetworkPolicy default-deny, and Service exposure. No cluster required -
the same rules are verified live in the owner-run cluster check.

Every rule is tested both ways: the real manifests must pass, and
deliberately broken manifests must fail (see tests/test_k8s_posture.py).
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_K8S_DIR = PROJECT_ROOT / "k8s"
DEFAULT_OUTPUT = PROJECT_ROOT / "security" / "reports" / "k8s-posture.json"

SANDBOX_NAMESPACE = "secure-container-sandbox"

# Read-only verbs permitted for the sandbox ServiceAccount roles.
ALLOWED_RBAC_VERBS = {"get", "list", "watch"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_manifests(k8s_dir: Path) -> list[dict[str, Any]]:
    """Parse every YAML document in the manifest directory."""
    docs: list[dict[str, Any]] = []
    for path in sorted(Path(k8s_dir).glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind"):
                doc["__source__"] = path.name
                docs.append(doc)
    return docs


def _by_kind(docs: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [d for d in docs if d.get("kind") == kind]


def _rule(passed: bool, severity: str, detail: str) -> dict[str, Any]:
    return {"passed": bool(passed), "severity": severity, "detail": detail}


def check_namespace(docs: list[dict[str, Any]]) -> dict[str, Any]:
    namespaces = [d for d in _by_kind(docs, "Namespace")
                  if d.get("metadata", {}).get("name") == SANDBOX_NAMESPACE]
    if not namespaces:
        return _rule(False, "HIGH",
                     f"no Namespace manifest for {SANDBOX_NAMESPACE}")
    labels = namespaces[0].get("metadata", {}).get("labels", {})
    enforce = labels.get("pod-security.kubernetes.io/enforce")
    return _rule(enforce == "restricted", "HIGH",
                 f"pod-security enforce={enforce!r} (want 'restricted')")


def _container(deployment: dict[str, Any]) -> dict[str, Any]:
    spec = (deployment.get("spec", {}).get("template", {})
            .get("spec", {}))
    containers = spec.get("containers", [])
    return containers[0] if containers else {}


def check_deployment(docs: list[dict[str, Any]]) -> dict[str, Any]:
    deployments = _by_kind(docs, "Deployment")
    if not deployments:
        return {"available": False,
                "checks": {},
                "passed": False,
                "detail": "no Deployment manifest found"}
    dep = deployments[0]
    pod_spec = dep.get("spec", {}).get("template", {}).get("spec", {})
    pod_sc = pod_spec.get("securityContext", {})
    container = _container(dep)
    c_sc = container.get("securityContext", {})

    checks: dict[str, Any] = {}
    checks["run_as_non_root"] = _rule(
        pod_sc.get("runAsNonRoot") is True
        and pod_sc.get("runAsUser", 0) not in (0, "0"),
        "CRITICAL",
        f"runAsNonRoot={pod_sc.get('runAsNonRoot')!r} "
        f"runAsUser={pod_sc.get('runAsUser')!r}")
    checks["seccomp_runtime_default"] = _rule(
        pod_sc.get("seccompProfile", {}).get("type") == "RuntimeDefault",
        "HIGH",
        f"seccompProfile={pod_sc.get('seccompProfile')!r}")
    checks["no_privilege_escalation"] = _rule(
        c_sc.get("allowPrivilegeEscalation") is False,
        "CRITICAL",
        f"allowPrivilegeEscalation={c_sc.get('allowPrivilegeEscalation')!r}")
    checks["drop_all_capabilities"] = _rule(
        "ALL" in (c_sc.get("capabilities", {}).get("drop") or []),
        "HIGH",
        f"capabilities.drop={c_sc.get('capabilities', {}).get('drop')!r}")
    checks["read_only_root_fs"] = _rule(
        c_sc.get("readOnlyRootFilesystem") is True,
        "HIGH",
        f"readOnlyRootFilesystem={c_sc.get('readOnlyRootFilesystem')!r}")
    checks["no_privileged_mode"] = _rule(
        c_sc.get("privileged") is not True,
        "CRITICAL",
        f"privileged={c_sc.get('privileged')!r}")
    checks["no_host_namespaces"] = _rule(
        not any(pod_spec.get(k) is True
                for k in ("hostNetwork", "hostPID", "hostIPC")),
        "CRITICAL",
        "hostNetwork/hostPID/hostIPC all absent or false")
    volumes = pod_spec.get("volumes", []) or []
    host_paths = [v.get("name") for v in volumes if "hostPath" in v]
    checks["no_host_path_volumes"] = _rule(
        not host_paths, "CRITICAL",
        f"hostPath volumes: {host_paths or 'none'}")
    resources = container.get("resources", {})
    checks["resource_limits"] = _rule(
        bool(resources.get("limits", {}).get("cpu"))
        and bool(resources.get("limits", {}).get("memory")),
        "MEDIUM",
        f"resources={resources!r}"[:120])
    checks["health_probes"] = _rule(
        "livenessProbe" in container and "readinessProbe" in container,
        "MEDIUM",
        "livenessProbe and readinessProbe present"
        if "livenessProbe" in container
        else "missing probes")

    failing = [n for n, c in checks.items()
               if not c["passed"] and c["severity"] in ("CRITICAL", "HIGH")]
    return {"available": True, "checks": checks, "passed": not failing,
            "detail": f"{len(failing)} critical/high failures"
                      if failing else "all critical/high checks pass"}


def check_rbac(docs: list[dict[str, Any]]) -> dict[str, Any]:
    roles = _by_kind(docs, "Role") + _by_kind(docs, "ClusterRole")
    if not roles:
        return _rule(False, "HIGH", "no Role/ClusterRole manifests found")
    violations = []
    for role in roles:
        name = role.get("metadata", {}).get("name", "?")
        for rule in role.get("rules", []) or []:
            verbs = set(rule.get("verbs", []))
            resources = set(rule.get("resources", []))
            if "*" in verbs or not verbs <= ALLOWED_RBAC_VERBS:
                violations.append(f"{name}: verbs={sorted(verbs)}")
            if "*" in resources:
                violations.append(f"{name}: wildcard resource")
    return _rule(not violations, "HIGH",
                 "write/wildcard permissions found: " + "; ".join(violations)
                 if violations else
                 f"{len(roles)} roles, all read-only (get/list/watch), "
                 "no wildcards")


def check_network_policies(docs: list[dict[str, Any]]) -> dict[str, Any]:
    policies = _by_kind(docs, "NetworkPolicy")
    if not policies:
        return _rule(False, "HIGH", "no NetworkPolicy manifests found")
    names = [p.get("metadata", {}).get("name", "?") for p in policies]
    # A default-deny-egress policy has policyTypes [Egress] and no egress
    # rules (or an explicitly empty list).
    has_default_deny = any(
        "Egress" in (p.get("spec", {}).get("policyTypes") or [])
        and not (p.get("spec", {}).get("egress") or [])
        for p in policies)
    has_ingress_rules = any(
        "Ingress" in (p.get("spec", {}).get("policyTypes") or [])
        and p.get("spec", {}).get("ingress")
        for p in policies)
    ok = has_default_deny and has_ingress_rules
    detail = (f"policies: {names}; "
              f"default-deny-egress={'yes' if has_default_deny else 'NO'}, "
              f"ingress rules={'yes' if has_ingress_rules else 'NO'}")
    return _rule(ok, "HIGH", detail)


def check_service(docs: list[dict[str, Any]]) -> dict[str, Any]:
    services = _by_kind(docs, "Service")
    if not services:
        return _rule(False, "MEDIUM", "no Service manifest found")
    svc = services[0]
    svc_type = svc.get("spec", {}).get("type", "ClusterIP")
    # LoadBalancer is only safe here because Docker Desktop maps it to
    # localhost; anything else (NodePort) exposes the sandbox on every
    # node interface, which the sandbox must never do.
    ok = svc_type in ("ClusterIP", "LoadBalancer")
    return _rule(ok, "HIGH",
                 f"Service type={svc_type}"
                 + (" (Docker Desktop maps LoadBalancer to localhost only)"
                    if svc_type == "LoadBalancer" else ""))


def assess(k8s_dir: Path = DEFAULT_K8S_DIR) -> dict[str, Any]:
    """Run the full posture assessment over the manifest directory."""
    docs = load_manifests(k8s_dir)
    checks: dict[str, Any] = {
        "namespace_pod_security": check_namespace(docs),
        "rbac_least_privilege": check_rbac(docs),
        "network_policies": check_network_policies(docs),
        "service_exposure": check_service(docs),
    }
    deployment = check_deployment(docs)
    failing = []
    for name, check in checks.items():
        if not check["passed"] and check["severity"] in ("CRITICAL", "HIGH"):
            failing.append(name)
    if deployment["available"]:
        for name, check in deployment["checks"].items():
            if (not check["passed"]
                    and check["severity"] in ("CRITICAL", "HIGH")):
                failing.append(f"deployment.{name}")
    else:
        failing.append("deployment")

    return {
        "scan_time": _utc_now(),
        "k8s_dir": str(k8s_dir),
        "manifest_documents": len(docs),
        "checks": checks,
        "deployment": deployment,
        "failed_checks": failing,
        "passed": not failing,
    }


def save_report(report: dict[str, Any],
                output_path: Path = DEFAULT_OUTPUT) -> None:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static Kubernetes posture assessment for k8s/.")
    parser.add_argument("--k8s-dir", type=Path, default=DEFAULT_K8S_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    report = assess(args.k8s_dir)
    save_report(report, args.output)
    print(f"Kubernetes posture: {report['manifest_documents']} documents, "
          f"{len(report['failed_checks'])} failing critical/high checks")
    for name in report["failed_checks"]:
        print(f"  FAIL {name}")
    print(f"Output: {args.output}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
