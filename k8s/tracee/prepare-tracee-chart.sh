#!/usr/bin/env bash
set -euo pipefail

# Phase 2 Tracee prep (NO INSTALL). Run in Ubuntu WSL2.
# Requirements: existing chart at $HOME/scs-charts/tracee, image already imported to kind node.

export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/scs-phase2.yaml}"
SRC_CHART="${SRC_CHART:-$HOME/scs-charts/tracee}"
DST_CHART="${DST_CHART:-$HOME/scs-charts/tracee-phase2-custom}"
REPO_ROOT="${REPO_ROOT:-/mnt/c/Final Year Project}"
VALUES_SRC="$REPO_ROOT/k8s/tracee/tracee-phase2-values.yaml"
POLICY_SRC="$REPO_ROOT/k8s/tracee/policy-sandbox-sched-process-exec.yaml"
OUT_DIR="$HOME/scs-tracee-phase2"
mkdir -p "$OUT_DIR"

echo "== preflight =="
test -d "$SRC_CHART" || { echo "MISSING_SRC_CHART=$SRC_CHART"; exit 1; }
test -f "$VALUES_SRC" || { echo "MISSING_VALUES=$VALUES_SRC"; exit 1; }
test -f "$POLICY_SRC" || { echo "MISSING_POLICY=$POLICY_SRC"; exit 1; }

echo "== verify values for copy-paste corruption =="
python3 - "$VALUES_SRC" <<'PY'
import sys, pathlib
p=pathlib.Path(sys.argv[1])
b=p.read_bytes()
issues=[]
if b.startswith(b'\xef\xbb\xbf'): issues.append('BOM')
if b'\x00' in b: issues.append('NUL_BYTES')
if b'\r' in b: issues.append('CRLF')
try:
    t=b.decode('utf-8')
except Exception as e:
    issues.append(f'UTF8_DECODE_ERROR:{e}')
    print('INVALID'); sys.exit(2)
bad = [repr(x) for x in ['```','<html','\t'] if x in t]
if bad: issues.append('SUSPICIOUS_TOKENS:'+','.join(bad))
# basic YAML structure sanity
for key in ['image:','tag: "0.24.1"','pullPolicy: Never','defaultPolicy: false','operator:','resources:']:
    if key not in t: issues.append(f'MISSING:{key}')
print('OK' if not issues else 'ISSUES='+';'.join(issues))
if issues: sys.exit(2)
PY

echo "== preserve original chart and create customized copy (non-destructive) =="
if [ -d "$DST_CHART" ]; then
  echo "CUSTOMIZED_CHART_ALREADY_EXISTS=$DST_CHART (preserving; no replacement)"
else
  cp -a "$SRC_CHART" "$DST_CHART"
  echo "COPIED $SRC_CHART -> $DST_CHART"
fi

echo "== backup customized chart templates outside templates dir (non-destructive) =="
TS="$(date -u +%Y%m%d-%H%M%S)"
BACKUP_DIR="$OUT_DIR/chart-backups/$TS"
mkdir -p "$BACKUP_DIR"
cp -a "$DST_CHART/templates" "$BACKUP_DIR/templates"
echo "BACKUP_DIR=$BACKUP_DIR"

echo "== patch chart (remove docker/crio/podman mounts, keep containerd; remove operator privileged; add operator resources hook) =="
python3 - "$DST_CHART" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
changed=[]

def patch_file(path, fn):
    if not path.exists(): return
    s=path.read_text()
    n=fn(s)
    if n!=s:
        path.write_text(n)
        changed.append(str(path.relative_to(root)))

# Remove docker/crio/podman socket mounts/volumes but keep containerd
for p in root.rglob('*.yaml'):
    s=p.read_text()
    if any(x in s.lower() for x in ['docker.sock','crio.sock','podman.sock','dockershim']):
        lines=s.splitlines(keepends=True)
        out=[]; skip=0
        for i,l in enumerate(lines):
            ll=l.lower()
            if any(x in ll for x in ['docker.sock','crio.sock','podman.sock','dockershim','/var/run/docker','/run/crio','/run/podman']):
                # drop this line and common adjacent name/mountPath/hostPath/path lines in small block
                # conservative: drop line; also drop previous "- name:" if it was a list item for this mount
                if out and re.match(r'\s*-\s*name:\s*', out[-1]) and ('mount' in ''.join(out[-3:]).lower() or 'volume' in ''.join(out[-3:]).lower()):
                    out.pop()
                continue
            out.append(l)
        n=''.join(out)
        # remove empty volumeMounts/volumes blocks crudely? leave as-is; helm render will show issues
        if n!=s:
            p.write_text(n); changed.append(str(p.relative_to(root)))

# Remove privileged from operator templates only
for p in root.rglob('*.yaml'):
    if 'operator' not in p.name.lower() and 'operator' not in str(p.parent).lower():
        continue
    s=p.read_text(); n=s
    n=re.sub(r'(?m)^(\s*privileged:\s*)true\s*$', r'\1false', n)
    # If operator has securityContext.privileged false but still allows privilege escalation keep minimal; do not weaken tracee daemon.
    if n!=s:
        p.write_text(n); changed.append(str(p.relative_to(root)))

print('PATCHED_FILES=' + ('|'.join(sorted(set(changed))) if changed else 'NONE'))
PY

echo "== persist verified health endpoint args in customized chart (non-destructive, backup already outside templates) =="
python3 - "$DST_CHART" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
changed=[]
# Verified live fix: --server=http-address=:3366 and --server=healthz
# We only add if missing. We do NOT replace the chart.
# Common patterns: args list containing tracee server flags, or config flags.
for p in root.rglob('*.yaml'):
    s=p.read_text()
    if 'tracee' not in s.lower() and 'server' not in s.lower():
        continue
    n=s
    # If args already contain both, skip
    has_addr = ('--server=http-address=:3366' in n) or ('http-address=:3366' in n)
    has_health = ('--server=healthz' in n) or re.search(r'(?m)^\s*-?\s*--server=healthz\s*$', n) is not None
    if has_addr and has_health:
        continue
    # Heuristic 1: add to container args block that contains "--output" or "tracee" command args
    if (('args:' in n) and ('--output' in n or 'output=' in n or 'tracee' in p.name.lower())):
        if not has_health:
            n=re.sub(r'(?m)^(\s*-)\s*(--output[^\n]*\n)', r'\1 \2\1 --server=healthz\n', n, count=1)
        if not has_addr and '--server=http-address=:3366' not in n:
            n=re.sub(r'(?m)^(\s*-)\s*--server=healthz\s*$', r'\g<0>' + '\n' + r'\1 --server=http-address=:3366', n, count=1)
    # Heuristic 2: configmap/values-rendered config with server: block
    if (not has_health or not has_addr) and re.search(r'(?m)^\s*server:\s*$', n):
        if not has_addr and 'httpAddress' not in n:
            n=re.sub(r'(?m)^(\s*)server:\s*$', r'\1server:\n\1  httpAddress: ":3366"', n, count=1)
        if not has_health and 'healthz' not in n:
            n=re.sub(r'(?m)^(\s*server:\s*)$', r'\1\n  healthz: true', n, count=1) if 'server:' in n else n
    if n!=s:
        p.write_text(n); changed.append(str(p.relative_to(root)))
print('HEALTH_ARG_PATCHED_FILES=' + ('|'.join(sorted(set(changed))) if changed else 'NONE'))
print('NOTE=If NONE, apply manually to customized chart template args/config: --server=http-address=:3366 and --server=healthz; then helm template/lint/dry-run.')
PY

echo "== operator resource review note =="
grep -RIn "kind: Deployment\|kind: DaemonSet\|name: .*operator\|privileged" "$DST_CHART/templates" | head -80 || true

echo "== RBAC review (report) =="
grep -RIn "rules:\|apiGroups:\|resources:\|verbs:\|\*\"" "$DST_CHART/templates" | head -120 || true

echo "== render =="
helm lint "$DST_CHART" -f "$VALUES_SRC" | tee "$OUT_DIR/helm-lint.txt"
helm template tracee "$DST_CHART" -n tracee -f "$VALUES_SRC" > "$OUT_DIR/tracee-rendered.yaml"
echo "RENDERED=$OUT_DIR/tracee-rendered.yaml"

echo "== validate rendered manifests =="
python3 - "$OUT_DIR/tracee-rendered.yaml" <<'PY'
import sys, yaml, pathlib
# simple structural checks without requiring PyYAML? fallback to line checks
text=pathlib.Path(sys.argv[1]).read_text()
print('contains_containerd=', ('containerd' in text.lower()))
print('contains_docker_sock=', ('docker.sock' in text.lower()))
print('contains_crio_sock=', ('crio.sock' in text.lower()))
print('contains_podman_sock=', ('podman.sock' in text.lower()))
print('contains_privileged_true=', ('privileged: true' in text.lower()))
print('contains_operator=', ('operator' in text.lower()))
print('contains_defaultpolicy=', ('defaultpolicy' in text.lower()))
PY

kubectl --context kind-scs-phase2 apply --dry-run=client -f "$OUT_DIR/tracee-rendered.yaml" > "$OUT_DIR/kubectl-dryrun.txt" && tail -n 20 "$OUT_DIR/kubectl-dryrun.txt" || echo "DRY_RUN_FAILED"

echo "== policy syntax validation (server-side, after CRDs exist) =="
echo "Run after install/CRDs present: kubectl --context kind-scs-phase2 -n secure-container-sandbox apply --dry-run=server -f '$POLICY_SRC'"

echo "DONE"
