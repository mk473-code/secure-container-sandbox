#!/usr/bin/env bash
#
# verify-sandbox.sh — Verify the Module 3 Kubernetes sandbox deployment.
#
# Checks that the sandbox is deployed and hardened as designed:
#   namespace, deployment, running pod, service, health endpoint,
#   non-root user, no privilege escalation, dropped capabilities,
#   resource requests/limits, no privileged mode, no host networking.
#
# Usage:
#   ./scripts/verify-sandbox.sh
#
set -uo pipefail

NS="secure-container-sandbox"
DEPLOY="secure-container-sandbox"
FAIL=0

check() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo "  [PASS] $desc"
    else
        echo "  [FAIL] $desc"
        FAIL=1
    fi
}

echo "Verifying Module 3 — Secure Kubernetes Sandbox"
echo "==============================================="

echo "1. Cluster and namespace"
check "Kubernetes cluster is reachable" kubectl get nodes
check "Namespace '$NS' exists" kubectl get namespace "$NS"
check "Namespace enforces Pod Security 'restricted'" \
    bash -c "[ \"\$(kubectl get ns $NS -o jsonpath='{.metadata.labels.pod-security\\.kubernetes\\.io/enforce}')\" = 'restricted' ]"

echo "2. Workload"
check "Deployment exists" kubectl -n "$NS" get deploy "$DEPLOY"
check "Deployment is Available" \
    bash -c "kubectl -n $NS get deploy $DEPLOY -o jsonpath='{.status.conditions[?(@.type==\"Available\")].status}' | grep -q True"
check "Pod is Running" \
    bash -c "[ \"\$(kubectl -n $NS get pods -l app.kubernetes.io/name=$DEPLOY --field-selector=status.phase=Running --no-headers 2>/dev/null | wc -l)\" -ge 1 ]"

echo "3. Service and health"
check "Service exists" kubectl -n "$NS" get svc "$DEPLOY"
check "Health endpoint responds" \
    bash -c "curl -sf --max-time 5 http://localhost:5000/health | grep -q healthy"

echo "4. Security context (live pod configuration)"
DPATH="kubectl -n $NS get deploy $DEPLOY"
check "runAsNonRoot is set" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.securityContext.runAsNonRoot}')\" = 'true' ]"
check "runAsUser is non-root (100)" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.securityContext.runAsUser}')\" = '100' ]"
check "allowPrivilegeEscalation is false" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation}')\" = 'false' ]"
check "ALL Linux capabilities are dropped" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].securityContext.capabilities.drop[*]}')\" = 'ALL' ]"
check "Root filesystem is read-only" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem}')\" = 'true' ]"
check "seccompProfile is RuntimeDefault" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.securityContext.seccompProfile.type}')\" = 'RuntimeDefault' ]"
check "Not privileged" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].securityContext.privileged}')\" != 'true' ]"
check "hostNetwork is not used" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.hostNetwork}')\" != 'true' ]"
check "hostPID is not used" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.hostPID}')\" != 'true' ]"

echo "5. Resource controls"
check "CPU request is set" \
    bash -c "[ -n \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].resources.requests.cpu}')\" ]"
check "Memory request is set" \
    bash -c "[ -n \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].resources.requests.memory}')\" ]"
check "CPU limit is set" \
    bash -c "[ -n \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].resources.limits.cpu}')\" ]"
check "Memory limit is set" \
    bash -c "[ -n \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].resources.limits.memory}')\" ]"

echo "6. Health probes"
check "readinessProbe targets /health" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].readinessProbe.httpGet.path}')\" = '/health' ]"
check "livenessProbe targets /health" \
    bash -c "[ \"\$($DPATH -o jsonpath='{.spec.template.spec.containers[0].livenessProbe.httpGet.path}')\" = '/health' ]"

echo "==============================================="
if [ "$FAIL" -eq 0 ]; then
    echo "RESULT: ALL CHECKS PASSED"
else
    echo "RESULT: SOME CHECKS FAILED"
fi
exit "$FAIL"
